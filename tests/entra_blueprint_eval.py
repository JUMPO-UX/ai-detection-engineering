"""Fixture transcription of the Entra blueprint-inheritance SPL.

This is not a SIEM. It applies the predicates in
``detections/entra_agent_blueprint_inheritance_abuse.spl`` to the labelled
sample logs. It was not executed in Splunk and not run against a tenant.
"""
from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from pathlib import Path

# Design parameter. Not a measured gap between a permission write and a child.
WINDOW_SECONDS = 3600

RULE_KEY = "r9"

PATH_MARK = "agentIdentityBlueprint/inheritablePermissions"


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _ts(event: dict) -> float:
    raw = event["timestamp"].replace("Z", "+00:00")
    return dt.datetime.fromisoformat(raw).timestamp()


def _present(value) -> bool:
    return value is not None and str(value).strip() != ""


def is_inheritable_write(event: dict) -> bool:
    """Successful blueprint update that names inheritablePermissions.

    activityDisplayName "Update application" and agentType agenticApp are the
    documented audit shape for a blueprint update. The property name and the
    Graph path segment are documented strings. The audit schema does not say
    the directory emits either string on this endpoint.
    """
    if event.get("source") != "directoryAudit":
        return False
    if event.get("category") != "ApplicationManagement":
        return False
    if event.get("activityDisplayName") != "Update application":
        return False
    if event.get("result") != "success":
        return False
    if event.get("target_agent_type") != "agenticApp":
        return False
    name = event.get("modified_property_name") or ""
    new_value = event.get("modified_property_new") or ""
    if name == "inheritablePermissions":
        return True
    return PATH_MARK in new_value


def is_child_create(event: dict) -> bool:
    """Add service principal for an agent identity, with a blueprint object id."""
    return (
        event.get("source") == "directoryAudit"
        and event.get("activityDisplayName") == "Add service principal"
        and event.get("result") == "success"
        and event.get("target_agent_type") == "agenticAppInstance"
        and _present(event.get("target_blueprint_id"))
    )


def parent_refs(event: dict) -> set[str]:
    """parentAppId, or the token claim if a collector copied it onto the row.

    Either value can match. The claim is not a signIn property.
    """
    refs = set()
    for key in ("agent_parent_app_id", "xms_par_app_azp"):
        if _present(event.get(key)):
            refs.add(event[key])
    return refs


def is_child_activity(event: dict) -> bool:
    return (
        event.get("source") == "signIn"
        and event.get("agent_agent_type") == "agenticAppInstance"
        and bool(parent_refs(event))
    )


def case_fires(events: list[dict]) -> bool:
    writes = [event for event in events if is_inheritable_write(event)]
    creates = [event for event in events if is_child_create(event)]
    activities = [event for event in events if is_child_activity(event)]
    for write in writes:
        write_time = _ts(write)
        object_id = write.get("target_id")
        app_id = write.get("target_app_id")
        for child in creates:
            if child.get("target_blueprint_id") != object_id:
                continue
            delta = _ts(child) - write_time
            if 0 < delta <= WINDOW_SECONDS:
                return True
        if not _present(app_id):
            continue
        for activity in activities:
            if app_id not in parent_refs(activity):
                continue
            delta = _ts(activity) - write_time
            if 0 < delta <= WINDOW_SECONDS:
                return True
    return False


def evaluate(fixture_dir: Path) -> dict[tuple[str, str], bool]:
    """Return ``(case_id, rule_key) -> fired`` for every labelled case."""
    labels = load_jsonl(fixture_dir / "labels.jsonl")
    grouped: dict[str, list[dict]] = defaultdict(list)
    for event in load_jsonl(fixture_dir / "events.jsonl"):
        grouped[event["case_id"]].append(event)
    results: dict[tuple[str, str], bool] = {}
    for label in labels:
        fired = case_fires(grouped[label["case_id"]])
        for key in label["expect_fire"]:
            results[(label["case_id"], key)] = fired
    return results
