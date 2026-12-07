"""Fixture transcription of the Entra MH- device-registration SPL.

This is not a SIEM. It applies the predicates in
``detections/entra_mh_device_registration.spl`` to the labelled sample logs.
It was not executed in Splunk and not run against a tenant.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

# Design parameter. Huntress says the token was redeemed immediately and does
# not give a duration. 1800 seconds is not a measured gap.
WINDOW_SECONDS = 1800

RULE_KEY = "r10"

# clientId printed on the Entra SSO-extension article for the Microsoft
# Authentication Broker service. Not a tenant object id.
BROKER_APP_ID = "29d9ed98-a469-4536-ade2-f981bc1d605e"

# Huntress IOC table. Uppercase hex only.
NAME_RE = re.compile(r"^MH-[0-9A-F]{16}$")

UA_MARK = "python-requests"

DEVICE_ACTIVITIES = ("Add device", "Register device")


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


def is_registration(event: dict) -> bool:
    """Successful Add device or Register device whose target type is Device.

    Both activity names are listed under audit category Device. operationType
    and loggedByService are not predicates.
    """
    return (
        event.get("source") == "directoryAudit"
        and event.get("category") == "Device"
        and event.get("activityDisplayName") in DEVICE_ACTIVITIES
        and event.get("result") == "success"
        and event.get("target_type") == "Device"
    )


def name_matches(event: dict) -> bool:
    display_name = event.get("target_display_name") or ""
    return NAME_RE.fullmatch(display_name) is not None


def is_qualifying_signin(event: dict) -> bool:
    """Broker app id, python-requests user-agent, success, deviceCode if present.

    A missing authenticationProtocol still qualifies. Any other value does not.
    status_errorCode must be 0. appDisplayName is not a predicate.
    """
    if event.get("source") != "signIn":
        return False
    if event.get("appId") != BROKER_APP_ID:
        return False
    user_agent = event.get("userAgent")
    if not isinstance(user_agent, str) or UA_MARK not in user_agent:
        return False
    if event.get("status_errorCode") != 0:
        return False
    protocol = event.get("authenticationProtocol")
    if protocol is None or protocol == "":
        return True
    return protocol == "deviceCode"


def case_fires(events: list[dict]) -> bool:
    registrations = [event for event in events if is_registration(event)]
    signins = [event for event in events if is_qualifying_signin(event)]
    for registration in registrations:
        if name_matches(registration):
            return True
        user_id = registration.get("initiated_by_user_id")
        if not _present(user_id):
            continue
        registered_at = _ts(registration)
        for signin in signins:
            if signin.get("userId") != user_id:
                continue
            delta = registered_at - _ts(signin)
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
