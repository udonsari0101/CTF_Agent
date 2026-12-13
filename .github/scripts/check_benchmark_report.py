"""Offline contract checks for the paired benchmark report."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.benchmark_report import BenchmarkError, build_report  # noqa: E402
from scripts.benchmark_plan import build_plan  # noqa: E402


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def sample(count=1):
    manifest = {"schema_version": 1, "benchmark_id": "pilot-01", "cases": []}
    rows = []
    controls = {
        "provider": "codex", "model": "gpt-example", "runtime_version": "1.2.3",
        "runtime_sha256": digest("runtime"), "account_ref": digest("account-ref"),
        "reasoning_effort": "high", "service_tier": None, "ultracode": False,
        "image_digest": "sha256:" + digest("image"),
        "network_policy_sha256": digest("network"),
        "tool_policy_sha256": digest("tools"),
        "wall_budget_seconds": 600, "token_budget": None,
        "price_table_sha256": None,
    }
    for index in range(count):
        case_id = f"case-{index}"
        input_digest = digest(f"input-{index}")
        manifest["cases"].append({
            "case_id": case_id,
            "split": "development" if index < 3 else "holdout",
            "category": "web", "input_sha256": input_digest,
            "oracle_kind": "private_judge",
        })
        for arm, order in (("baseline", 1), ("harness", 2)):
            accepted = arm == "harness"
            rows.append({
                "schema_version": 1, "benchmark_id": "pilot-01",
                "case_id": case_id, "input_sha256": input_digest,
                "repetition": 1, "arm": arm, "order": order,
                "controls": copy.deepcopy(controls),
                "run_status": "completed", "solve_wall_seconds": 25.0,
                "oracle": {
                    "verdict": "accepted" if accepted else "not_submitted",
                    "source": "private_judge" if accepted else None,
                    "evidence_sha256": digest(case_id) if accepted else None,
                },
                "flag_provenance": "remote" if accepted else "none",
                "input_tokens": None, "output_tokens": None,
                "cost_usd": None, "cost_source": None,
                "interventions": 0, "failure_code": None,
            })
    return manifest, rows


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.manifest, self.rows = sample()

    def reject(self, rows=None, manifest=None):
        with self.assertRaises(BenchmarkError):
            build_report(manifest if manifest is not None else self.manifest,
                         rows if rows is not None else self.rows)

    def test_verified_success_and_missing_measurements(self):
        report = build_report(self.manifest, self.rows)
        self.assertEqual(report["schema_version"], 2)
        self.assertTrue(any("not a paired speed comparison" in note
                            for note in report["limitations"]))
        split = report["splits"]["development"]
        self.assertEqual(split["paired_task_success_difference"], 1.0)
        self.assertEqual(split["baseline"]["oracle_accepted"], 0)
        self.assertEqual(split["harness"]["oracle_accepted"], 1)
        self.assertIsNone(split["paired_task_success_95pct_interval"])
        self.assertIsNone(split["harness"]["tokens_median"])

    def test_no_evidence_no_verified_success(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["oracle"]["evidence_sha256"] = None
        self.reject(rows)

    def test_raw_result_fields_rejected(self):
        for field in ("flag", "api_key", "transcript", "success"):
            rows = copy.deepcopy(self.rows)
            rows[1][field] = "secret"
            self.reject(rows)

    def test_pair_must_have_same_input_controls_and_opposite_order(self):
        for field, changed in (("model", "other"), ("account_ref", digest("other"))):
            rows = copy.deepcopy(self.rows)
            rows[1]["controls"][field] = changed
            self.reject(rows)
        rows = copy.deepcopy(self.rows)
        rows[1]["input_sha256"] = digest("other")
        self.reject(rows)
        rows = copy.deepcopy(self.rows)
        rows[1]["order"] = 1
        self.reject(rows)
        rows = copy.deepcopy(self.rows)
        rows[0]["order"] = 1.0
        self.reject(rows)

    def test_repeated_case_must_counterbalance_arm_order(self):
        second = copy.deepcopy(self.rows)
        for row in second:
            row["repetition"] = 2
        # Each pair has opposite positions, but both repetitions put the
        # baseline first. This violates the frozen AB/BA schedule.
        self.reject(self.rows + second)
        second[0]["order"], second[1]["order"] = 2, 1
        report = build_report(self.manifest, self.rows + second)
        self.assertEqual(report["splits"]["development"]["pairs"], 2)
        self.assertEqual(report["splits"]["development"]["baseline_first_pairs"], 1)

    def test_timeout_requires_elapsed_wall_budget(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["run_status"] = "timeout"
        rows[1]["solve_wall_seconds"] = 599.999
        with self.assertRaisesRegex(BenchmarkError, "timeout before wall budget elapsed"):
            build_report(self.manifest, rows)
        rows[1]["solve_wall_seconds"] = 600.0
        self.assertEqual(build_report(self.manifest, rows)["splits"]["development"]
                         ["harness"]["runtime_failures"], 1)

    def test_cancelled_trial_cannot_support_a_paired_claim(self):
        rows = self.audited(self.rows)
        rows[0]["run_status"] = "cancelled"
        rows[0]["solve_wall_seconds"] = 0.5
        with self.assertRaisesRegex(BenchmarkError, "cancelled trial cannot support"):
            build_report(self.manifest, rows)

    def test_superseded_attempts_are_preserved_but_not_scored(self):
        superseded = self.audited(self.rows)
        for row in superseded:
            row["superseded"] = True
        superseded[1]["run_status"] = "cancelled"
        replacement = self.audited(self.rows)
        report = build_report(self.manifest, superseded + replacement)
        split = report["splits"]["development"]
        self.assertEqual(split["pairs"], 1)
        self.assertEqual(split["harness"]["oracle_accepted"], 1)
        self.assertEqual(len(report["superseded_attempts"]), 2)
        self.assertEqual(report["superseded_attempts"][0]["run_status"], "completed")
        self.assertEqual(report["superseded_attempts"][1]["run_status"], "cancelled")
        self.assertTrue(report["superseded_attempts"][1]["oracle_accepted"])
        self.assertFalse(split["blind"]["claim_supported"])
        with self.assertRaisesRegex(BenchmarkError, "replacement"):
            build_report(self.manifest, superseded)
        with self.assertRaisesRegex(BenchmarkError, "replacement"):
            build_report(self.manifest, replacement + superseded)
        changed_order = copy.deepcopy(superseded + replacement)
        changed_order[0]["order"] = 2
        with self.assertRaisesRegex(BenchmarkError, "scheduled order"):
            build_report(self.manifest, changed_order)
        bad_type = copy.deepcopy(superseded + replacement)
        bad_type[0]["superseded"] = 1
        with self.assertRaisesRegex(BenchmarkError, "superseded"):
            build_report(self.manifest, bad_type)

    def test_frozen_plan_rejects_reordered_but_alternating_trials(self):
        second = copy.deepcopy(self.rows)
        for row in second:
            row["repetition"] = 2
            row["order"] = 3 - row["order"]
        rows = self.rows + second
        plan = build_plan(self.manifest, self.rows[0]["controls"], 2)
        self.assertTrue(build_report(self.manifest, rows, plan=plan)["frozen_plan_verified"])
        flipped = copy.deepcopy(rows)
        for row in flipped:
            row["order"] = 3 - row["order"]
        self.assertEqual(build_report(self.manifest, flipped)["splits"]["development"]["pairs"], 2)
        with self.assertRaisesRegex(BenchmarkError, "frozen plan"):
            build_report(self.manifest, flipped, plan=plan)
        incomplete = copy.deepcopy(plan)
        incomplete["runs"].pop()
        with self.assertRaisesRegex(BenchmarkError, "frozen plan"):
            build_report(self.manifest, rows, plan=incomplete)
        changed_controls = copy.deepcopy(plan)
        changed_controls["controls"]["model"] = "different"
        with self.assertRaisesRegex(BenchmarkError, "frozen plan"):
            build_report(self.manifest, rows, plan=changed_controls)

    def test_plan_freezes_distinct_arm_images(self):
        second = copy.deepcopy(self.rows)
        for row in second:
            row["repetition"] = 2
            row["order"] = 3 - row["order"]
        rows = self.rows + second
        harness_image = "sha256:" + digest("harness-image")
        for row in rows:
            if row["arm"] == "harness":
                row["controls"]["image_digest"] = harness_image
        plan = build_plan(self.manifest, self.rows[0]["controls"], 2,
                          harness_image_digest=harness_image)
        self.assertTrue(build_report(self.manifest, rows, plan=plan)["frozen_plan_verified"])
        wrong = copy.deepcopy(plan)
        wrong["arm_image_digests"]["harness"] = "sha256:" + digest("wrong-image")
        with self.assertRaisesRegex(BenchmarkError, "frozen plan"):
            build_report(self.manifest, rows, plan=wrong)

    def test_report_cli_accepts_and_checks_supplied_plan(self):
        second = copy.deepcopy(self.rows)
        for row in second:
            row["repetition"] = 2
            row["order"] = 3 - row["order"]
        rows = self.rows + second
        plan = build_plan(self.manifest, self.rows[0]["controls"], 2)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")
            (root / "trials.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            (root / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/benchmark_report.py"),
                 str(root / "manifest.json"), str(root / "trials.jsonl"),
                 "--plan", str(root / "plan.json")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)["frozen_plan_verified"])

    def test_accepted_wall_time_excludes_fast_failed_attempt(self):
        manifest, rows = sample(2)
        rows[1]["solve_wall_seconds"] = 100.0
        rows[3]["run_status"] = "failed"
        rows[3]["solve_wall_seconds"] = 0.5
        rows[3]["oracle"] = {"verdict": "not_submitted", "source": None,
                             "evidence_sha256": None}
        rows[3]["flag_provenance"] = "none"
        rows[3]["failure_code"] = "runtime_error"
        metrics = build_report(manifest, rows)["splits"]["development"]["harness"]
        self.assertEqual(metrics["accepted_wall_trials"], 1)
        self.assertEqual(metrics["accepted_wall_median_seconds"], 100.0)
        self.assertEqual(metrics["trial_wall_median_seconds"], 50.25)
        self.assertNotIn("solve_wall_median_seconds", metrics)
        self.assertEqual(metrics["runtime_failures"], 1)

    def test_no_accepted_attempt_has_no_accepted_wall_time(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["oracle"] = {"verdict": "not_submitted", "source": None,
                             "evidence_sha256": None}
        rows[1]["flag_provenance"] = "none"
        metrics = build_report(self.manifest, rows)["splits"]["development"]["harness"]
        self.assertEqual(metrics["accepted_wall_trials"], 0)
        self.assertIsNone(metrics["accepted_wall_median_seconds"])

    def test_independently_accepted_timeout_is_counted_with_full_run_time(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["run_status"] = "timeout"
        rows[1]["solve_wall_seconds"] = 600.0
        report = build_report(self.manifest, rows)
        metrics = report["splits"]["development"]["harness"]
        self.assertEqual(metrics["oracle_accepted"], 1)
        self.assertEqual(metrics["runtime_failures"], 1)
        self.assertEqual(metrics["accepted_wall_median_seconds"], 600.0)
        self.assertTrue(any("full run duration" in note for note in report["limitations"]))

    def test_incomplete_duplicate_and_nonconsecutive_repetitions(self):
        self.reject(self.rows[:1])
        self.reject(self.rows + [copy.deepcopy(self.rows[1])])
        rows = copy.deepcopy(self.rows)
        for row in rows:
            row["repetition"] = 2
        self.reject(rows)

    def test_global_model_change_rejected(self):
        manifest, rows = sample(2)
        for row in rows[2:]:
            row["controls"]["model"] = "other"
        self.reject(rows, manifest)

    def test_arm_images_may_differ_but_are_frozen_per_arm(self):
        manifest, rows = sample(2)
        same_image_controls = build_report(manifest, copy.deepcopy(rows))["common_controls_sha256"]
        baseline_image = "sha256:" + digest("image")
        harness_image = "sha256:" + digest("harness-image")
        for row in rows:
            if row["arm"] == "harness":
                row["controls"]["image_digest"] = harness_image
        report = build_report(manifest, rows)
        self.assertEqual(report["arm_image_digests"],
                         {"baseline": baseline_image, "harness": harness_image})
        self.assertEqual(report["common_controls_sha256"], same_image_controls)
        rows[3]["controls"]["image_digest"] = "sha256:" + digest("third-image")
        self.reject(rows, manifest)

    def test_splits_remain_separate(self):
        manifest, rows = sample(5)
        report = build_report(manifest, rows)
        self.assertEqual(report["splits"]["development"]["cases"], 3)
        self.assertEqual(report["splits"]["holdout"]["cases"], 2)
        self.assertNotIn("overall_success_rate", report)

    def test_ctfd_category_labels_are_not_forced_into_a_fixed_taxonomy(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["cases"][0]["category"] = "커스텀 분야"
        report = build_report(manifest, self.rows)
        self.assertEqual(report["splits"]["development"]["category_case_counts"],
                         {"커스텀 분야": 1})

    def test_found_candidate_without_oracle_verdict_is_not_counted_as_success(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["flag_provenance"] = "artifact"
        report = build_report(self.manifest, rows)
        baseline = report["splits"]["development"]["baseline"]
        self.assertEqual(baseline["unverified_candidates"], 1)
        self.assertEqual(baseline["oracle_accepted"], 0)

    def test_duplicate_challenge_input_cannot_inflate_case_count(self):
        manifest, rows = sample(2)
        manifest["cases"][1]["input_sha256"] = manifest["cases"][0]["input_sha256"]
        for row in rows[2:]:
            row["input_sha256"] = manifest["cases"][0]["input_sha256"]
        self.reject(rows, manifest)

    def test_deterministic_interval_when_sample_is_sufficient(self):
        manifest, rows = sample(24)
        for case in manifest["cases"]:
            case["split"] = "holdout"
        for row in rows:
            if row["arm"] == "harness" and int(row["case_id"].split("-")[1]) % 3 == 0:
                row["oracle"] = {"verdict": "not_submitted", "source": None,
                                 "evidence_sha256": None}
                row["flag_provenance"] = "none"
        first = build_report(manifest, rows)["splits"]["holdout"]
        second = build_report(manifest, rows)["splits"]["holdout"]
        self.assertEqual(first["paired_task_success_95pct_interval"],
                         second["paired_task_success_95pct_interval"])
        self.assertIsNotNone(first["paired_task_success_95pct_interval"])

    def test_partial_tokens_and_nonfinite_time_rejected(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["input_tokens"] = 1
        self.reject(rows)
        rows = copy.deepcopy(self.rows)
        rows[1]["solve_wall_seconds"] = float("nan")
        self.reject(rows)

    def test_cost_requires_source_and_versioned_price_digest(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["cost_usd"] = 0.1
        self.reject(rows)
        rows[1]["cost_source"] = "versioned_price_table"
        self.reject(rows)

    def audited(self, rows, verdict="clean"):
        rows = copy.deepcopy(rows)
        for row in rows:
            row["solution_lookup_audit"] = {
                "verdict": verdict,
                "evidence_sha256": None if verdict == "unaudited" else digest("audit"),
            }
        return rows

    def test_historical_trials_without_audit_are_unaudited_not_blind(self):
        split = build_report(self.manifest, self.rows)["splits"]["development"]
        self.assertEqual(split["harness"]["oracle_accepted"], 1)
        self.assertEqual(split["harness"]["solution_lookup_unaudited"], 1)
        self.assertEqual(split["harness"]["solution_lookup_contaminated"], 0)
        self.assertEqual(split["blind"]["pairs"], 0)
        self.assertEqual(split["blind"]["excluded_pairs"], {"contaminated": 0, "unaudited": 1})
        self.assertIsNone(split["blind"]["paired_task_success_difference"])
        self.assertFalse(split["blind"]["claim_supported"])
        explicit = build_report(self.manifest, self.audited(self.rows, "unaudited"))
        self.assertEqual(explicit["splits"]["development"]["blind"], split["blind"])

    def test_clean_audits_support_blind_metrics(self):
        split = build_report(self.manifest, self.audited(self.rows))["splits"]["development"]
        self.assertEqual(split["harness"]["solution_lookup_unaudited"], 0)
        self.assertEqual(split["blind"]["pairs"], 1)
        self.assertEqual(split["blind"]["cases"], 1)
        self.assertEqual(split["blind"]["harness_oracle_accepted"], 1)
        self.assertEqual(split["blind"]["baseline_oracle_accepted"], 0)
        self.assertEqual(split["blind"]["paired_task_success_difference"], 1.0)
        self.assertTrue(split["blind"]["claim_supported"])

    def test_solution_lookup_excludes_the_whole_pair_from_blind_metrics(self):
        manifest, rows = sample(2)
        rows = self.audited(rows)
        # case-0's accepted harness run looked up the challenge's solution.
        rows[1]["solution_lookup_audit"]["verdict"] = "contaminated"
        rows[1]["flag_provenance"] = "web_search"
        split = build_report(manifest, rows)["splits"]["development"]
        self.assertEqual(split["harness"]["oracle_accepted"], 2)
        self.assertEqual(split["harness"]["solution_lookup_contaminated"], 1)
        self.assertEqual(split["blind"]["pairs"], 1)
        self.assertEqual(split["blind"]["cases"], 1)
        self.assertEqual(split["blind"]["harness_oracle_accepted"], 1)
        self.assertEqual(split["blind"]["excluded_pairs"], {"contaminated": 1, "unaudited": 0})
        self.assertFalse(split["blind"]["claim_supported"])

    def test_malformed_or_contradictory_audit_rejected(self):
        for audit in (
            "clean",
            {"verdict": "clean"},
            {"verdict": "clean", "evidence_sha256": None},
            {"verdict": "needs_review", "evidence_sha256": digest("audit")},
            {"verdict": "unaudited", "evidence_sha256": digest("audit")},
            {"verdict": "clean", "evidence_sha256": digest("audit"), "query": "text"},
        ):
            rows = copy.deepcopy(self.rows)
            rows[1]["solution_lookup_audit"] = audit
            self.reject(rows)
        # A Flag attributed to web search cannot come from a lookup-free run.
        rows = self.audited(self.rows)
        rows[1]["flag_provenance"] = "web_search"
        self.reject(rows)
        rows[1]["solution_lookup_audit"]["verdict"] = "contaminated"
        build_report(self.manifest, rows)

    def test_cli_does_not_echo_bad_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")
            (root / "trials.jsonl").write_text(
                json.dumps({**self.rows[0], "api_key": "SECRET_MARKER"}) + "\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/benchmark_report.py"),
                 str(root / "manifest.json"), str(root / "trials.jsonl")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("SECRET_MARKER", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
