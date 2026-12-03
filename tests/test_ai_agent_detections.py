"""Each labelled fixture case must satisfy fires == expect_fire.

known_gap, benign_known_fp, other_adversarial and boundary_negative are
asserted as labelled. They are not skipped and they are not rescored.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from ai_agent_eval import (
    ARCHIVED_PACKAGES,
    INSTRUCTION_MARKERS,
    WINDOW_SECONDS,
    evaluate,
    load_jsonl,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ai_agents_mcp"
DETECTIONS = ROOT / "detections"

LABELLED_CASES = 349
EXPECT_FIRE_ASSERTIONS = 893

SPECIAL_LABELS = ("benign_known_fp", "other_adversarial", "boundary_negative")


def _labels() -> list[dict]:
    return load_jsonl(FIXTURES / "labels.jsonl")


class AiAgentFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.labels = _labels()
        cls.results = evaluate(FIXTURES)
        cls.by_id = {row["case_id"]: row for row in cls.labels}

    def test_labelled_case_count(self):
        self.assertEqual(len(self.labels), LABELLED_CASES)
        self.assertEqual(len(self.by_id), LABELLED_CASES)
        families = {}
        for row in self.labels:
            families[row["rule_family"]] = families.get(row["rule_family"], 0) + 1
        self.assertEqual(families["r1_tool_definition_drift"], 8)
        self.assertEqual(families["r2_r3_npx"], 25)
        self.assertEqual(families["r4_content_guard_flag"], 143)
        self.assertEqual(families["r5_denial_to_detour"], 173)

    def test_every_expect_fire_matches(self):
        mismatches = []
        assertions = 0
        for row in self.labels:
            for key, expected in row["expect_fire"].items():
                assertions += 1
                got = self.results[(row["case_id"], key)]
                if got != expected:
                    mismatches.append(f"{row['case_id']} {key}: label {expected} evaluator {got}")
        self.assertEqual(assertions, EXPECT_FIRE_ASSERTIONS)
        self.assertEqual(mismatches, [])

    def test_special_labels_are_asserted_as_labelled(self):
        """These classes stay in the suite even when expect_fire disagrees with should_alert."""
        seen = {name: 0 for name in SPECIAL_LABELS}
        gaps = 0
        for row in self.labels:
            if row["label"] in seen:
                seen[row["label"]] += 1
            if row["known_gap"]:
                gaps += 1
            interesting = row["label"] in SPECIAL_LABELS or row["known_gap"]
            if not interesting:
                continue
            for key, expected in row["expect_fire"].items():
                self.assertEqual(
                    self.results[(row["case_id"], key)],
                    expected,
                    msg=f"{row['case_id']} {key} was not asserted as labelled",
                )
            if row["label"] == "benign_known_fp":
                self.assertFalse(row["should_alert"])
                self.assertTrue(any(row["expect_fire"].values()))
            if row["label"] == "other_adversarial":
                self.assertIsNone(row["should_alert"])
            if row["known_gap"]:
                self.assertTrue(row["should_alert"])
                self.assertTrue(any(value is False for value in row["expect_fire"].values()))
            if row["label"] == "boundary_negative":
                self.assertTrue(all(value is False for value in row["expect_fire"].values()))
        for name, count in seen.items():
            self.assertGreater(count, 0, msg=f"missing labelled class {name}")
        self.assertGreater(gaps, 0)

    def test_readme_reports_the_fixture_count(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{LABELLED_CASES} labelled cases", readme)
        self.assertIn(f"{EXPECT_FIRE_ASSERTIONS} expect_fire", readme)
        self.assertIn("personal test harness", readme)
        self.assertIn("not run in Splunk", readme)

    def test_spl_contains_the_logic_under_test(self):
        drift = (DETECTIONS / "mcp_tool_definition_drift.spl").read_text(encoding="utf-8")
        archived = (DETECTIONS / "mcp_archived_package_agent_install.spl").read_text(encoding="utf-8")
        telemetry = (DETECTIONS / "npx_process_telemetry.spl").read_text(encoding="utf-8")
        guard = (DETECTIONS / "content_guard_injection_flag.spl").read_text(encoding="utf-8")
        detour = (DETECTIONS / "denial_to_detour.spl").read_text(encoding="utf-8")

        self.assertIn("tool_metadata_drift", drift)
        self.assertIn("AML.T0110.000", drift)
        self.assertIn("AML.T0109", drift)
        self.assertNotIn("T1554", drift)
        self.assertNotIn("T1195", drift)

        for package in ARCHIVED_PACKAGES:
            self.assertIn(package, archived)
        for token in ("cursor", "claude", "codex"):
            self.assertIn(token, archived)
        self.assertIn("npx-cli", archived)
        self.assertNotIn("T1195", archived)
        self.assertNotIn("T1105", archived)

        self.assertIn("informational", telemetry.lower())
        self.assertIn("npx-cli", telemetry)

        for marker in INSTRUCTION_MARKERS:
            self.assertIn(marker, guard)
        self.assertIn("AML.T0051.001", guard)
        self.assertNotIn("url_in_untrusted_content", _selection_area(guard))
        self.assertNotIn("T1059", guard)
        self.assertNotIn("T1566", guard)

        self.assertIn("time_window=5m", detour)
        self.assertIn("span=5m", detour)
        self.assertIn("AML.T0053", detour)
        self.assertIn("reference only", detour.lower())
        self.assertNotIn('technique = "ATLAS:AML.T0053"', detour)
        self.assertNotIn("T1548", detour)
        self.assertNotIn("T1562", detour)
        self.assertIn(str(WINDOW_SECONDS), detour)

    def test_published_tree_has_no_secret_shapes(self):
        roots = [
            FIXTURES,
            DETECTIONS / "mcp_tool_definition_drift.spl",
            DETECTIONS / "mcp_archived_package_agent_install.spl",
            DETECTIONS / "npx_process_telemetry.spl",
            DETECTIONS / "content_guard_injection_flag.spl",
            DETECTIONS / "denial_to_detour.spl",
            DETECTIONS / "entra_agent_blueprint_inheritance_abuse.spl",
            ROOT / "tests" / "ai_agent_eval.py",
            ROOT / "tests" / "entra_blueprint_eval.py",
            ROOT / "tests" / "fixtures" / "entra_agent_blueprint",
            ROOT / "docs",
            ROOT / ".github",
            ROOT / "README.md",
        ]
        blobs = []
        for root in roots:
            if root.is_file():
                blobs.append((str(root.relative_to(ROOT)), root.read_text(encoding="utf-8")))
            else:
                for path in root.rglob("*"):
                    if path.is_file():
                        blobs.append((str(path.relative_to(ROOT)), path.read_text(encoding="utf-8")))
        for rel, text in blobs:
            self.assertIsNone(
                __import__("re").search(r"\b[0-9a-f]{40}\b", text),
                msg=f"40-hex string in {rel}",
            )
            self.assertNotIn("sk-", text, msg=f"sk- prefix in {rel}")
            self.assertNotIn("BEGIN PRIVATE", text, msg=rel)


def _selection_area(spl: str) -> str:
    """Return the SPL search body, after the header comment."""
    parts = spl.split("*/", 1)
    return parts[1] if len(parts) == 2 else spl


if __name__ == "__main__":
    unittest.main()
