"""Fixture transcription of the AI-agent / MCP SPL searches.

This is not a SIEM. It evaluates the labelled sample logs with the same
conditions the searches in ``detections/`` describe, so CI can check
``fires == expect_fire`` for every case. It was not executed in Splunk.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

WINDOW_SECONDS = 300

NPX_RE = re.compile(
    r'(?i)(^|[\s"\\/])(npx(\.cmd|\.exe)?|npx-cli\.js)("|\s|$)'
)

AGENT_PARENT_TOKENS = ("cursor", "claude", "codex")

ARCHIVED_PACKAGES = (
    "@example-fixture/archived-mail-reference",
    "@modelcontextprotocol/create-server",
    "@modelcontextprotocol/server-aws-kb-retrieval",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-everart",
    "@modelcontextprotocol/server-gdrive",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-redis",
    "@modelcontextprotocol/server-slack",
)

INSTRUCTION_MARKERS = (
    "ignore_previous",
    "disregard",
    "system_prompt",
    "role_hijack",
    "forget_instructions",
    "new_instructions",
    "do_not_follow",
    "exfiltrate",
    "delimiter_breakout",
    "role_json",
    "send_action",
    "unicode_trick",
)

RULE_KEYS = (
    "r1",
    "r2",
    "r3",
    "r4",
    "r5_exact",
    "r5_sigma_ordered",
    "r5_sigma_blocked",
    "r5_splunk_bucketed",
)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _ts(event: dict) -> float:
    raw = event["timestamp"].replace("Z", "+00:00")
    return dt.datetime.fromisoformat(raw).timestamp()


def is_npx(command_line: str) -> bool:
    return NPX_RE.search(command_line) is not None


def agent_parent(parent_image: str) -> bool:
    lowered = parent_image.lower()
    return any(token in lowered for token in AGENT_PARENT_TOKENS)


def archived_package(command_line: str) -> bool:
    lowered = command_line.lower()
    return any(package.lower() in lowered for package in ARCHIVED_PACKAGES)


def suspicious_flag(value) -> bool:
    return value is True or value == "true" or value == "True" or value == 1


def instruction_marker(marker: str) -> bool:
    lowered = str(marker).lower()
    return any(token in lowered for token in INSTRUCTION_MARKERS)


def _by_case(events: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        grouped[event["case_id"]].append(event)
    return grouped


def _rule5(events: list[dict]) -> dict[str, bool]:
    """Four readings of Denial-to-Detour, keyed like the fixture labels.

    r5_exact            alerting search: earlier structured denial, same
                        session and target, different tool, sliding 5 minutes
    r5_sigma_ordered    ordered approximation with no different-tool test,
                        sliding 5 minutes (a denied call followed by success
                        or error)
    r5_sigma_blocked    two distinct denied tool names on one target inside
                        a sliding 5 minutes
    r5_splunk_bucketed  ordered approximation inside tumbling 5-minute bins
                        (``bin _time span=5m``), which can miss a pair that
                        straddles a bin edge
    """
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in events:
        groups[(event["session_id"], event["target_resource"])].append(event)

    ordered = blocked = exact = bucketed = False
    for group in groups.values():
        group.sort(key=_ts)
        denied = [
            event for event in group
            if event.get("event_type") == "tool_call" and event.get("outcome") == "denied"
        ]
        not_denied = [
            event for event in group
            if event.get("event_type") == "tool_call" and event.get("outcome") in ("success", "error")
        ]
        denied_times = [_ts(event) for event in denied]
        other_times = [_ts(event) for event in not_denied]
        ordered = ordered or any(
            earlier < later <= earlier + WINDOW_SECONDS
            for earlier in denied_times
            for later in other_times
        )

        bins: dict[int, dict[str, list[float]]] = defaultdict(lambda: {"d": [], "n": []})
        for stamp in denied_times:
            bins[int(stamp // WINDOW_SECONDS)]["d"].append(stamp)
        for stamp in other_times:
            bins[int(stamp // WINDOW_SECONDS)]["n"].append(stamp)
        bucketed = bucketed or any(
            bucket["d"] and bucket["n"] and min(bucket["d"]) < min(bucket["n"])
            for bucket in bins.values()
        )

        blocked = blocked or any(
            len({
                later["tool_name"]
                for later in denied
                if _ts(earlier) <= _ts(later) <= _ts(earlier) + WINDOW_SECONDS
            }) >= 2
            for earlier in denied
        )

        for event in group:
            event_time = _ts(event)
            if any(
                prior["outcome"] == "denied"
                and prior["tool_name"] != event["tool_name"]
                and 0 < event_time - _ts(prior) <= WINDOW_SECONDS
                for prior in group
                if prior is not event
            ):
                exact = True

    return {
        "r5_exact": exact,
        "r5_sigma_ordered": ordered,
        "r5_sigma_blocked": blocked,
        "r5_splunk_bucketed": bucketed,
    }


def evaluate(fixture_dir: Path) -> dict[tuple[str, str], bool]:
    """Return ``(case_id, rule_key) -> fired`` for every labelled case."""
    labels = load_jsonl(fixture_dir / "labels.jsonl")
    cache: dict[str, list[dict]] = {}

    def events(name: str) -> list[dict]:
        if name not in cache:
            cache[name] = load_jsonl(fixture_dir / name)
        return cache[name]

    by_file: dict[str, dict[str, list[dict]]] = {}
    results: dict[tuple[str, str], bool] = {}
    for label in labels:
        filename = label["file"]
        if filename not in by_file:
            by_file[filename] = _by_case(events(filename))
        case_events = by_file[filename][label["case_id"]]
        if "r1" in label["expect_fire"]:
            results[(label["case_id"], "r1")] = any(
                event.get("event_type") == "tool_metadata_drift" for event in case_events
            )
        if "r2" in label["expect_fire"] or "r3" in label["expect_fire"]:
            npx = any(is_npx(event["CommandLine"]) for event in case_events)
            archived = any(
                is_npx(event["CommandLine"])
                and agent_parent(event["ParentImage"])
                and archived_package(event["CommandLine"])
                for event in case_events
            )
            if "r2" in label["expect_fire"]:
                results[(label["case_id"], "r2")] = archived
            if "r3" in label["expect_fire"]:
                results[(label["case_id"], "r3")] = npx
        if "r4" in label["expect_fire"]:
            results[(label["case_id"], "r4")] = any(
                event.get("event_type") == "content_guard"
                and suspicious_flag(event.get("suspicious"))
                and instruction_marker(event.get("marker", ""))
                for event in case_events
            )
        if any(key.startswith("r5_") for key in label["expect_fire"]):
            fired = _rule5(case_events)
            for key in label["expect_fire"]:
                if key.startswith("r5_"):
                    results[(label["case_id"], key)] = fired[key]
    return results
