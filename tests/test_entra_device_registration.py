"""MH- device-registration fixtures: fires == expect_fire.

Known gaps stay misses. Known false positives stay fires.
Benign and boundary cases do not fire. Counts are asserted, not skipped.
"""
from __future__ import annotations

import importlib.metadata as metadata
import re
import unittest
from pathlib import Path

from entra_device_registration_eval import (
    BROKER_APP_ID,
    RULE_KEY,
    WINDOW_SECONDS,
    evaluate,
    load_jsonl,
)
from sigma.backends.splunk import SplunkBackend
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "entra_device_registration"
DETECTION = ROOT / "detections" / "entra_mh_device_registration.spl"
README = ROOT / "README.md"
SIGMA_AUDIT = ROOT / "sigma" / "entra_mh_device_name_registration.yml"
SIGMA_SIGNIN = ROOT / "sigma" / "entra_broker_python_requests_signin.yml"

LABELLED_CASES = 54
EVENT_ROWS = 87
EXPECT_FIRE_ASSERTIONS = 54
MALICIOUS_FIRES = 13
KNOWN_GAPS = 7
BENIGN = 4
BOUNDARY = 28
KNOWN_FP = 2

GAP_IDS = (
    "gap_category_not_device",
    "gap_target_type_not_device",
    "gap_split_sequence",
    "gap_missing_user_id",
    "gap_dsreg_user_agent",
    "gap_python_httpx_user_agent",
    "gap_signin_error_code_absent",
)

FP_IDS = (
    "fp_lab_device_campaign_name",
    "fp_ua_contains_python_requests_text",
)


def _selection_area(spl: str) -> str:
    parts = spl.split("*/", 1)
    return parts[1] if len(parts) == 2 else spl


class DeviceRegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.labels = load_jsonl(FIXTURES / "labels.jsonl")
        cls.events = load_jsonl(FIXTURES / "events.jsonl")
        cls.results = evaluate(FIXTURES)
        cls.by_id = {row["case_id"]: row for row in cls.labels}
        cls.spl = DETECTION.read_text(encoding="utf-8")
        cls.readme = README.read_text(encoding="utf-8")
        cls.sigma_audit = SIGMA_AUDIT.read_text(encoding="utf-8")
        cls.sigma_signin = SIGMA_SIGNIN.read_text(encoding="utf-8")

    def test_counts_match_the_run(self):
        self.assertEqual(len(self.labels), LABELLED_CASES)
        self.assertEqual(len(self.by_id), LABELLED_CASES)
        self.assertEqual(len(self.events), EVENT_ROWS)
        families = {}
        labels = {}
        gaps = 0
        for row in self.labels:
            families[row["rule_family"]] = families.get(row["rule_family"], 0) + 1
            labels[row["label"]] = labels.get(row["label"], 0) + 1
            if row["known_gap"]:
                gaps += 1
        self.assertEqual(families, {"r10_mh_device_registration": LABELLED_CASES})
        self.assertEqual(labels["malicious"], MALICIOUS_FIRES + KNOWN_GAPS)
        self.assertEqual(labels["benign"], BENIGN)
        self.assertEqual(labels["boundary_negative"], BOUNDARY)
        self.assertEqual(labels["benign_known_fp"], KNOWN_FP)
        self.assertEqual(gaps, KNOWN_GAPS)
        self.assertEqual(
            MALICIOUS_FIRES + KNOWN_GAPS + BENIGN + BOUNDARY + KNOWN_FP,
            LABELLED_CASES,
        )

    def test_every_expect_fire_matches(self):
        mismatches = []
        assertions = 0
        for row in self.labels:
            self.assertEqual(set(row["expect_fire"]), {RULE_KEY})
            for key, expected in row["expect_fire"].items():
                assertions += 1
                got = self.results[(row["case_id"], key)]
                if got != expected:
                    mismatches.append(
                        f"{row['case_id']} {key}: label {expected} evaluator {got}"
                    )
        self.assertEqual(assertions, EXPECT_FIRE_ASSERTIONS)
        self.assertEqual(mismatches, [])

    def test_malicious_fires_and_legitimate_does_not(self):
        """Benign and boundary cases do not fire. Gaps are not reclassified."""
        for row in self.labels:
            got = self.results[(row["case_id"], RULE_KEY)]
            if row["label"] == "malicious" and not row["known_gap"]:
                self.assertTrue(row["should_alert"])
                self.assertTrue(row["expect_fire"][RULE_KEY])
                self.assertTrue(got, msg=row["case_id"])
            elif row["label"] in ("benign", "boundary_negative"):
                self.assertFalse(row["known_gap"])
                self.assertFalse(row["should_alert"])
                self.assertFalse(row["expect_fire"][RULE_KEY])
                self.assertFalse(got, msg=row["case_id"])
            elif row["label"] == "benign_known_fp":
                self.assertFalse(row["should_alert"])
                self.assertFalse(row["known_gap"])
                self.assertTrue(row["expect_fire"][RULE_KEY])
                self.assertTrue(got, msg=row["case_id"])
            elif row["known_gap"]:
                self.assertEqual(row["label"], "malicious")
                self.assertTrue(row["should_alert"])
                self.assertFalse(row["expect_fire"][RULE_KEY])
                self.assertFalse(got, msg=row["case_id"])
            else:
                self.fail(f"unclassified {row['case_id']}")

    def test_known_gaps_and_false_positives_are_named(self):
        gap_ids = {row["case_id"] for row in self.labels if row["known_gap"]}
        self.assertEqual(gap_ids, set(GAP_IDS))
        fp_ids = {row["case_id"] for row in self.labels if row["label"] == "benign_known_fp"}
        self.assertEqual(fp_ids, set(FP_IDS))
        for case_id in GAP_IDS + FP_IDS:
            self.assertIn(case_id, self.readme)

    def test_window_edges(self):
        self.assertEqual(WINDOW_SECONDS, 1800)
        self.assertTrue(self.results[("mal_correlation_edge_1800", RULE_KEY)])
        self.assertTrue(self.results[("mal_correlation_one_second", RULE_KEY)])
        self.assertTrue(self.results[("mal_register_name_only", RULE_KEY)])
        self.assertFalse(self.results[("bnd_outside_1801", RULE_KEY)])
        self.assertFalse(self.results[("bnd_outside_7200", RULE_KEY)])
        self.assertFalse(self.results[("bnd_equal_timestamp", RULE_KEY)])
        self.assertFalse(self.results[("bnd_signin_after", RULE_KEY)])
        self.assertFalse(self.results[("ben_ordinary_desktop_add", RULE_KEY)])
        self.assertFalse(self.results[("bnd_signin_only", RULE_KEY)])
        self.assertFalse(self.results[("bnd_lowercase_hex", RULE_KEY)])
        self.assertFalse(self.results[("bnd_broker_browser_ua", RULE_KEY)])
        self.assertFalse(self.results[("bnd_python_requests_other_app", RULE_KEY)])

    def test_spl_contains_the_logic_under_test(self):
        body = _selection_area(self.spl)
        self.assertIn('category="Device"', body)
        self.assertIn('activityDisplayName="Add device"', body)
        self.assertIn('activityDisplayName="Register device"', body)
        self.assertIn('result="success"', body)
        self.assertIn('target_type="Device"', body)
        self.assertIn('match(target_display_name, "^MH-[0-9A-F]{16}$")', body)
        self.assertIn(BROKER_APP_ID, body)
        self.assertIn('match(userAgent, "python-requests")', body)
        self.assertIn('authenticationProtocol="deviceCode"', body)
        self.assertIn("isnull(authenticationProtocol)", body)
        self.assertIn("status_errorCode=0", body)
        self.assertIn(str(WINDOW_SECONDS), body)
        self.assertIn('time_window="30m"', body)
        self.assertIn('time_window="none"', body)
        self.assertIn('technique="T1098.005"', body)
        self.assertIn('correlation="device_name"', body)
        self.assertIn('correlation="broker_signin"', body)
        self.assertIn("join type=inner max=0", body)
        self.assertIn("hand-written", self.spl.lower())
        self.assertIn("design parameter", self.spl.lower())
        self.assertIn("T1528 is not set", self.spl)
        self.assertIn("T1566 is not set", self.spl)
        self.assertNotIn("T1550", self.spl)
        self.assertNotIn("T1078", self.spl)

    def test_pysigma_splunk_backend_converts_the_selections(self):
        """Single-event Sigma rules convert. The join is not part of that output."""
        self.assertEqual(metadata.version("pysigma"), "2.4.0")
        self.assertEqual(metadata.version("pysigma-backend-splunk"), "3.1.0")
        backend = SplunkBackend()
        audit = SigmaRule.from_yaml(self.sigma_audit)
        signin = SigmaRule.from_yaml(self.sigma_signin)
        audit_query = backend.convert_rule(audit)[0]
        signin_query = backend.convert_rule(signin)[0]
        self.assertIn('category="Device"', audit_query)
        self.assertIn('"Add device"', audit_query)
        self.assertIn('"Register device"', audit_query)
        self.assertIn('result="success"', audit_query)
        self.assertIn('target_type="Device"', audit_query)
        self.assertIn("^MH-[0-9A-F]{16}$", audit_query)
        self.assertNotIn("join", audit_query.lower())
        self.assertIn(BROKER_APP_ID, signin_query)
        self.assertIn("python-requests", signin_query)
        self.assertIn("deviceCode", signin_query)
        self.assertIn("status_errorCode=0", signin_query)
        self.assertNotIn("isnull", signin_query.lower())
        self.assertNotIn("join", signin_query.lower())
        self.assertIn("attack.t1098.005", self.sigma_audit)
        self.assertNotIn("attack.t1528", self.sigma_signin)
        self.assertNotIn("attack.t1566", self.sigma_signin)
        self.assertNotIn("attack.t1098", self.sigma_signin)

    def test_readme_uses_the_fixture_counts(self):
        self.assertIn(f"{LABELLED_CASES} labelled cases", self.readme)
        self.assertIn(f"{EVENT_ROWS} event rows", self.readme)
        self.assertIn(f"{EXPECT_FIRE_ASSERTIONS} expect_fire", self.readme)
        self.assertIn("never run on a real tenant", self.readme.lower())
        self.assertIn("not run in Splunk", self.readme)
        self.assertIn("synthetic", self.readme.lower())
        self.assertIn("trivially changeable", self.readme.lower())
        self.assertIn("design parameter", self.readme.lower())
        self.assertIn("Microsoft Learn", self.readme)
        self.assertIn(
            "https://www.huntress.com/blog/device-code-phishing-m365-registrations",
            self.readme,
        )
        self.assertIn("468 rogue device registrations", self.readme)
        self.assertIn("326 identities in 305 organizations", self.readme)
        self.assertIn("pysigma 2.4.0", self.readme)
        self.assertIn("pysigma-backend-splunk 3.1.0", self.readme)
        self.assertIn("hand-written", self.readme.lower())
        self.assertIn("does not say that python-requests was the user-agent", self.readme)

    def test_published_tree_has_no_secret_shapes(self):
        blobs = []
        for root in (
            FIXTURES,
            DETECTION,
            ROOT / "tests" / "entra_device_registration_eval.py",
            ROOT / "sigma",
            README,
        ):
            if root.is_file():
                blobs.append((str(root.relative_to(ROOT)), root.read_text(encoding="utf-8")))
            else:
                for path in root.rglob("*"):
                    if path.is_file():
                        blobs.append((str(path.relative_to(ROOT)), path.read_text(encoding="utf-8")))
        for rel, text in blobs:
            self.assertIsNone(re.search(r"\b[0-9a-f]{40}\b", text), msg=f"40-hex string in {rel}")
            self.assertIsNone(
                re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text),
                msg=f"email-like string in {rel}",
            )
            self.assertNotIn("sk-", text, msg=rel)
            self.assertNotIn("BEGIN PRIVATE", text, msg=rel)


if __name__ == "__main__":
    unittest.main()
