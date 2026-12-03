"""Blueprint-inheritance fixtures: fires == expect_fire.

Known gaps stay misses. The one known false positive stays a fire.
Benign and boundary cases do not fire. Counts are asserted, not skipped.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from entra_blueprint_eval import RULE_KEY, WINDOW_SECONDS, evaluate, load_jsonl

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "entra_agent_blueprint"
DETECTION = ROOT / "detections" / "entra_agent_blueprint_inheritance_abuse.spl"
README = ROOT / "README.md"
ARTICLE = ROOT / "docs" / "drafts" / "follow-the-grant-not-the-identity.md"

LABELLED_CASES = 41
EVENT_ROWS = 78
EXPECT_FIRE_ASSERTIONS = 41
MALICIOUS_FIRES = 13
KNOWN_GAPS = 7
BENIGN = 3
BOUNDARY = 17
KNOWN_FP = 1

GAP_IDS = (
    "gap_empty_modified_then_child",
    "gap_directory_management_category",
    "gap_subject_parent_id_only",
    "gap_write_missing_app_id_signin",
    "gap_update_service_principal_name",
    "gap_child_missing_blueprint_id",
    "gap_property_name_case",
)


def _selection_area(spl: str) -> str:
    parts = spl.split("*/", 1)
    return parts[1] if len(parts) == 2 else spl


class BlueprintInheritanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.labels = load_jsonl(FIXTURES / "labels.jsonl")
        cls.events = load_jsonl(FIXTURES / "events.jsonl")
        cls.results = evaluate(FIXTURES)
        cls.by_id = {row["case_id"]: row for row in cls.labels}
        cls.spl = DETECTION.read_text(encoding="utf-8")
        cls.readme = README.read_text(encoding="utf-8")
        cls.article = ARTICLE.read_text(encoding="utf-8")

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
        self.assertEqual(families, {"r9_blueprint_inheritance": LABELLED_CASES})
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

    def test_known_gaps_are_named(self):
        gap_ids = {row["case_id"] for row in self.labels if row["known_gap"]}
        self.assertEqual(gap_ids, set(GAP_IDS))
        for case_id in GAP_IDS:
            self.assertIn(case_id, self.readme)

    def test_window_edges(self):
        self.assertEqual(WINDOW_SECONDS, 3600)
        self.assertTrue(self.results[("mal_signin_edge_3600", RULE_KEY)])
        self.assertTrue(self.results[("mal_directory_read_all_child_3599", RULE_KEY)])
        self.assertTrue(self.results[("mal_child_one_second", RULE_KEY)])
        self.assertFalse(self.results[("bnd_outside_3601", RULE_KEY)])
        self.assertFalse(self.results[("bnd_outside_7200", RULE_KEY)])
        self.assertFalse(self.results[("bnd_equal_timestamp", RULE_KEY)])
        self.assertFalse(self.results[("ben_admin_mail_read_no_child", RULE_KEY)])
        self.assertFalse(self.results[("bnd_child_no_prior_write", RULE_KEY)])
        self.assertFalse(self.results[("bnd_signin_no_prior_write", RULE_KEY)])
        self.assertFalse(self.results[("bnd_different_blueprint_child", RULE_KEY)])
        self.assertFalse(self.results[("bnd_different_blueprint_signin", RULE_KEY)])

    def test_spl_contains_the_logic_under_test(self):
        body = _selection_area(self.spl)
        self.assertIn("inheritablePermissions", body)
        self.assertIn("agentIdentityBlueprint/inheritablePermissions", body)
        self.assertIn('activityDisplayName="Update application"', body)
        self.assertIn('activityDisplayName="Add service principal"', body)
        self.assertIn('target_agent_type="agenticApp"', body)
        self.assertIn('target_agent_type="agenticAppInstance"', body)
        self.assertIn('agent_agent_type="agenticAppInstance"', body)
        self.assertIn("xms_par_app_azp", body)
        self.assertIn("agent_parent_app_id", body)
        self.assertIn("target_blueprint_id", body)
        self.assertIn("target_app_id", body)
        self.assertIn(str(WINDOW_SECONDS), body)
        self.assertIn('time_window="60m"', body)
        self.assertIn('technique="none"', body)
        self.assertIn('result="success"', body)
        self.assertNotIn("AgentIdentity", body)
        self.assertNotIn("T1098", self.spl)
        self.assertNotIn("T1550", self.spl)
        self.assertNotIn("T1078", self.spl)
        self.assertIn("design parameter", self.spl.lower())
        self.assertIn("not a signIn", self.spl)
        self.assertIn("no activity name containing", self.spl.lower())

    def test_readme_and_article_use_the_fixture_counts(self):
        self.assertIn(f"{LABELLED_CASES} labelled cases", self.readme)
        self.assertIn(f"{EVENT_ROWS} event rows", self.readme)
        self.assertIn(f"{EXPECT_FIRE_ASSERTIONS} expect_fire", self.readme)
        self.assertIn("never tested on a real tenant", self.readme.lower())
        self.assertIn("synthetic", self.readme.lower())
        self.assertIn("field names may differ", self.readme.lower())
        self.assertIn("not run in Splunk", self.readme)
        self.assertIn("fp_admin_provision_after_user_read", self.readme)
        self.assertIn("Microsoft Learn", self.readme)
        self.assertIn("design parameter", self.readme.lower())

        self.assertTrue(self.article.startswith("# Follow the grant, not the identity"))
        self.assertIn("DRAFT", self.article)
        self.assertIn("Not published", self.article)
        self.assertIn(f"{LABELLED_CASES} labelled cases", self.article)
        self.assertIn(f"{EVENT_ROWS} event rows", self.article)
        self.assertIn(f"{EXPECT_FIRE_ASSERTIONS} `expect_fire`", self.article)
        self.assertIn(
            "https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface",
            self.article,
        )
        self.assertIn(
            "https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/",
            self.article,
        )
        self.assertIn("https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims", self.article)
        words = self.article.split()
        self.assertGreaterEqual(len(words), 600, msg=f"article words {len(words)}")
        self.assertLessEqual(len(words), 1000, msg=f"article words {len(words)}")

    def test_published_tree_has_no_secret_shapes(self):
        import re

        blobs = []
        for root in (FIXTURES, DETECTION, ROOT / "tests" / "entra_blueprint_eval.py", ARTICLE, README):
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
