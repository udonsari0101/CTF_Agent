"""Validate paired CTF benchmark observations and emit an aggregate report.

This module never starts a solver or reads account credentials. Expected flags and
raw transcripts belong in the private oracle, not in either input file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


class BenchmarkError(ValueError):
    """An input cannot support a trustworthy paired comparison."""


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_SPLITS = ("development", "holdout", "live")
_ARMS = ("baseline", "harness")
_ORACLES = ("official", "ctfd", "private_judge")
_STATUSES = ("completed", "failed", "timeout", "cancelled")
_PROVENANCE = ("remote", "artifact", "web_search", "unknown", "none")
_AUDITS = ("clean", "contaminated", "unaudited")


def _fail(message: str) -> None:
    raise BenchmarkError(message)


def _object(value: Any, allowed: set[str], required: set[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{where}: expected object")
    if missing := required - value.keys():
        _fail(f"{where}: missing {','.join(sorted(missing))}")
    if extra := value.keys() - allowed:
        _fail(f"{where}: unexpected {','.join(sorted(extra))}")
    return value


def _choice(value: Any, choices: tuple[str, ...], where: str) -> str:
    if not isinstance(value, str) or value not in choices:
        _fail(f"{where}: invalid value")
    return value


def _match(value: Any, pattern: re.Pattern[str], where: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        _fail(f"{where}: invalid value")
    return value


def _number(value: Any, where: str, *, positive: bool = False) -> float:
    try:
        finite = math.isfinite(value) if isinstance(value, (int, float)) else False
    except OverflowError:
        finite = False
    if isinstance(value, bool) or not finite:
        _fail(f"{where}: expected finite number")
    if (value <= 0) if positive else (value < 0):
        _fail(f"{where}: out of range")
    return float(value)


def _integer(value: Any, where: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < (1 if positive else 0):
        _fail(f"{where}: expected non-negative integer")
    return value


def _digest(value: Any, where: str) -> str:
    return _match(value, _SHA, where)


def _category(value: Any, where: str) -> str:
    # CTFd categories are user-defined, may be localized, and may be absent.
    if (not isinstance(value, str) or not 1 <= len(value) <= 100
            or value != value.strip() or any(ord(char) < 32 for char in value)):
        _fail(f"{where}: expected a nonempty category label")
    return value


def _validate_manifest(raw: Any) -> tuple[str, dict[str, dict[str, Any]]]:
    manifest = _object(raw, {"schema_version", "benchmark_id", "cases"},
                       {"schema_version", "benchmark_id", "cases"}, "manifest")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        _fail("manifest: unsupported schema_version")
    benchmark_id = _match(manifest["benchmark_id"], _ID, "manifest.benchmark_id")
    values = manifest["cases"]
    if not isinstance(values, list) or not values:
        _fail("manifest.cases: expected non-empty array")
    cases: dict[str, dict[str, Any]] = {}
    digests: set[str] = set()
    for index, raw_case in enumerate(values, 1):
        where = f"manifest.cases[{index}]"
        case = _object(raw_case,
                       {"case_id", "split", "category", "input_sha256", "oracle_kind"},
                       {"case_id", "split", "category", "input_sha256", "oracle_kind"}, where)
        case_id = _match(case["case_id"], _ID, f"{where}.case_id")
        if case_id in cases:
            _fail(f"manifest: duplicate case_id {case_id}")
        _choice(case["split"], _SPLITS, f"{where}.split")
        _category(case["category"], f"{where}.category")
        _digest(case["input_sha256"], f"{where}.input_sha256")
        if case["input_sha256"] in digests:
            _fail(f"{where}: duplicate frozen challenge input")
        digests.add(case["input_sha256"])
        _choice(case["oracle_kind"], _ORACLES, f"{where}.oracle_kind")
        cases[case_id] = case
    return benchmark_id, cases


_CONTROL_FIELDS = {
    "provider", "model", "runtime_version", "runtime_sha256", "account_ref",
    "reasoning_effort", "service_tier", "ultracode", "image_digest", "network_policy_sha256",
    "tool_policy_sha256", "wall_budget_seconds", "token_budget", "price_table_sha256",
}


def _validate_controls(raw: Any, where: str) -> dict[str, Any]:
    value = _object(raw, _CONTROL_FIELDS, _CONTROL_FIELDS, where)
    _choice(value["provider"], ("codex", "claude"), f"{where}.provider")
    _match(value["model"], _SLUG, f"{where}.model")
    _match(value["runtime_version"], _SLUG, f"{where}.runtime_version")
    _digest(value["runtime_sha256"], f"{where}.runtime_sha256")
    _digest(value["account_ref"], f"{where}.account_ref")
    _match(value["reasoning_effort"], _SLUG, f"{where}.reasoning_effort")
    if type(value["ultracode"]) is not bool:
        _fail(f"{where}.ultracode: expected boolean")
    if value["service_tier"] is not None:
        _match(value["service_tier"], _SLUG, f"{where}.service_tier")
    _match(value["image_digest"], _IMAGE, f"{where}.image_digest")
    _digest(value["network_policy_sha256"], f"{where}.network_policy_sha256")
    _digest(value["tool_policy_sha256"], f"{where}.tool_policy_sha256")
    _integer(value["wall_budget_seconds"], f"{where}.wall_budget_seconds", positive=True)
    if value["token_budget"] is not None:
        _integer(value["token_budget"], f"{where}.token_budget", positive=True)
    if value["price_table_sha256"] is not None:
        _digest(value["price_table_sha256"], f"{where}.price_table_sha256")
    return value


def _validate_oracle(raw: Any, case: dict[str, Any], where: str) -> dict[str, Any]:
    oracle = _object(raw, {"verdict", "source", "evidence_sha256"},
                     {"verdict", "source", "evidence_sha256"}, where)
    verdict = _choice(oracle["verdict"], ("accepted", "rejected", "not_submitted"),
                      f"{where}.verdict")
    if verdict == "not_submitted":
        if oracle["source"] is not None or oracle["evidence_sha256"] is not None:
            _fail(f"{where}: not_submitted must not claim verification")
    elif (oracle["source"] != case["oracle_kind"]
          or not isinstance(oracle["evidence_sha256"], str)):
        _fail(f"{where}: verdict requires the declared external oracle and evidence")
    else:
        _digest(oracle["evidence_sha256"], f"{where}.evidence_sha256")
    return oracle


def _audit_verdict(row: dict[str, Any]) -> str:
    """Solution-lookup audit of one validated trial; absent means unaudited."""
    audit = row.get("solution_lookup_audit")
    return "unaudited" if audit is None else audit["verdict"]


def _validate_audit(raw: Any, where: str) -> None:
    audit = _object(raw, {"verdict", "evidence_sha256"}, {"verdict", "evidence_sha256"}, where)
    verdict = _choice(audit["verdict"], _AUDITS, f"{where}.verdict")
    if verdict == "unaudited":
        if audit["evidence_sha256"] is not None:
            _fail(f"{where}: unaudited must not claim audit evidence")
    else:
        _digest(audit["evidence_sha256"], f"{where}.evidence_sha256")


def _validate_trial(raw: Any, benchmark_id: str, cases: dict[str, dict[str, Any]],
                    line: int) -> dict[str, Any]:
    where = f"trial line {line}"
    required = {
        "schema_version", "benchmark_id", "case_id", "input_sha256", "repetition",
        "arm", "order", "controls", "run_status", "solve_wall_seconds", "oracle",
        "flag_provenance", "input_tokens", "output_tokens", "cost_usd", "cost_source",
        "interventions", "failure_code",
    }
    # Records written before the audit existed stay valid and count as unaudited.
    row = _object(raw, required | {"solution_lookup_audit", "superseded"}, required, where)
    if type(row.get("superseded", False)) is not bool:
        _fail(f"{where}.superseded: expected boolean")
    if "solution_lookup_audit" in row:
        _validate_audit(row["solution_lookup_audit"], f"{where}.solution_lookup_audit")
    if type(row["schema_version"]) is not int or row["schema_version"] != 1:
        _fail(f"{where}: unsupported schema_version")
    if row["benchmark_id"] != benchmark_id:
        _fail(f"{where}: benchmark_id mismatch")
    case_id = _match(row["case_id"], _ID, f"{where}.case_id")
    if case_id not in cases:
        _fail(f"{where}: undeclared case_id {case_id}")
    if row["input_sha256"] != cases[case_id]["input_sha256"]:
        _fail(f"{where}: input digest mismatch")
    _integer(row["repetition"], f"{where}.repetition", positive=True)
    _choice(row["arm"], _ARMS, f"{where}.arm")
    if type(row["order"]) is not int or row["order"] not in (1, 2):
        _fail(f"{where}.order: expected 1 or 2")
    _validate_controls(row["controls"], f"{where}.controls")
    _choice(row["run_status"], _STATUSES, f"{where}.run_status")
    _number(row["solve_wall_seconds"], f"{where}.solve_wall_seconds")
    wall_budget = row["controls"]["wall_budget_seconds"]
    if row["solve_wall_seconds"] > wall_budget + 30:
        _fail(f"{where}: wall time exceeds budget plus shutdown grace")
    if row["run_status"] == "timeout" and row["solve_wall_seconds"] < wall_budget:
        _fail(f"{where}: timeout before wall budget elapsed")
    if row["run_status"] == "cancelled" and not row.get("superseded", False):
        _fail(f"{where}: cancelled trial cannot support a paired comparison")
    oracle = _validate_oracle(row["oracle"], cases[case_id], f"{where}.oracle")
    provenance = _choice(row["flag_provenance"], _PROVENANCE, f"{where}.flag_provenance")
    if oracle["verdict"] != "not_submitted" and provenance == "none":
        _fail(f"{where}: submitted result requires candidate provenance")
    if provenance == "web_search" and _audit_verdict(row) == "clean":
        _fail(f"{where}: a web-search Flag contradicts a clean solution-lookup audit")
    for name in ("input_tokens", "output_tokens"):
        if row[name] is not None:
            _integer(row[name], f"{where}.{name}")
    if (row["input_tokens"] is None) != (row["output_tokens"] is None):
        _fail(f"{where}: token counts must both be present or absent")
    if row["cost_usd"] is None:
        if row["cost_source"] is not None:
            _fail(f"{where}: cost source without cost")
    else:
        _number(row["cost_usd"], f"{where}.cost_usd")
        _choice(row["cost_source"], ("provider", "versioned_price_table"),
                f"{where}.cost_source")
        if row["cost_source"] == "versioned_price_table" and row["controls"]["price_table_sha256"] is None:
            _fail(f"{where}: versioned cost requires price table digest")
    _integer(row["interventions"], f"{where}.interventions")
    if row["failure_code"] is not None:
        _match(row["failure_code"], _SLUG, f"{where}.failure_code")
    return row


def _quantile(values: list[float], percentile: float) -> float:
    values = sorted(values)
    if len(values) == 1:
        return values[0]
    position = (len(values) - 1) * percentile
    low = int(position)
    fraction = position - low
    return values[low] * (1 - fraction) + values[min(low + 1, len(values) - 1)] * fraction


def _cluster_interval(differences: list[float], *, seed: int = 0,
                      samples: int = 10_000) -> list[float] | None:
    # Percentile bootstrap cannot estimate variance from a tiny or completely
    # homogeneous set of tasks. Returning [1, 1] for five wins is misleading.
    if len(differences) < 20 or len(set(differences)) < 2:
        return None
    rng = random.Random(seed)
    n = len(differences)
    means = [sum(differences[rng.randrange(n)] for _ in range(n)) / n
             for _ in range(samples)]
    return [round(_quantile(means, 0.025), 6), round(_quantile(means, 0.975), 6)]


def _arm_metrics(rows: list[dict[str, Any]], arm: str) -> dict[str, Any]:
    selected = [row for row in rows if row["arm"] == arm]
    times = [float(row["solve_wall_seconds"]) for row in selected]
    accepted_times = [float(row["solve_wall_seconds"]) for row in selected
                      if row["oracle"]["verdict"] == "accepted"]
    tokens = [row["input_tokens"] + row["output_tokens"] for row in selected
              if row["input_tokens"] is not None]
    costs = [float(row["cost_usd"]) for row in selected if row["cost_usd"] is not None]
    cost_sources = {row["cost_source"] for row in selected if row["cost_usd"] is not None}
    return {
        "trials": len(selected),
        "oracle_accepted": sum(row["oracle"]["verdict"] == "accepted" for row in selected),
        "trial_wall_median_seconds": round(statistics.median(times), 3),
        "trial_wall_p90_seconds": round(_quantile(times, 0.9), 3),
        "accepted_wall_trials": len(accepted_times),
        "accepted_wall_median_seconds": (
            round(statistics.median(accepted_times), 3) if accepted_times else None
        ),
        "tokens_reported_trials": len(tokens),
        "tokens_median": statistics.median(tokens) if len(tokens) == len(selected) else None,
        "cost_reported_trials": len(costs),
        "cost_median_usd": (
            round(statistics.median(costs), 6)
            if len(costs) == len(selected) and len(cost_sources) == 1 else None
        ),
        "cost_source": next(iter(cost_sources)) if len(cost_sources) == 1 else None,
        "interventions": sum(row["interventions"] for row in selected),
        "runtime_failures": sum(row["run_status"] in {"failed", "timeout"} for row in selected),
        "accepted_unknown_provenance": sum(
            row["oracle"]["verdict"] == "accepted" and row["flag_provenance"] == "unknown"
            for row in selected
        ),
        "unverified_candidates": sum(
            row["oracle"]["verdict"] == "not_submitted" and row["flag_provenance"] != "none"
            for row in selected
        ),
        "solution_lookup_contaminated": sum(
            _audit_verdict(row) == "contaminated" for row in selected
        ),
        "solution_lookup_unaudited": sum(
            _audit_verdict(row) == "unaudited" for row in selected
        ),
    }


def _accepted(pair: dict[str, dict[str, Any]], arm: str) -> int:
    return int(pair[arm]["oracle"]["verdict"] == "accepted")


def _blind_metrics(split_cases: list[str],
                   grouped: dict[tuple[str, int], dict[str, dict[str, Any]]]) -> dict[str, Any]:
    """Outcomes restricted to pairs whose two runs both passed the lookup audit."""
    excluded = {"contaminated": 0, "unaudited": 0}
    blind: dict[str, list[dict[str, dict[str, Any]]]] = defaultdict(list)
    total = 0
    for (case_id, _repetition), pair in sorted(grouped.items()):
        if case_id not in split_cases:
            continue
        total += 1
        verdicts = {_audit_verdict(row) for row in pair.values()}
        if "contaminated" in verdicts:
            excluded["contaminated"] += 1
        elif "unaudited" in verdicts:
            excluded["unaudited"] += 1
        else:
            blind[case_id].append(pair)
    pairs = [pair for case_pairs in blind.values() for pair in case_pairs]
    differences = [
        statistics.mean(_accepted(pair, "harness") - _accepted(pair, "baseline")
                        for pair in case_pairs)
        for case_pairs in blind.values()
    ]
    return {
        "pairs": len(pairs),
        "cases": len(blind),
        "excluded_pairs": excluded,
        "baseline_oracle_accepted": sum(_accepted(pair, "baseline") for pair in pairs),
        "harness_oracle_accepted": sum(_accepted(pair, "harness") for pair in pairs),
        "paired_task_success_difference": (
            round(statistics.mean(differences), 6) if differences else None
        ),
        # Only a split with no excluded pair describes blind performance.
        "claim_supported": bool(pairs) and len(pairs) == total,
    }


def _planned_baseline_order(benchmark_id: str, case_id: str, repetition: int) -> int:
    first_arm = hashlib.sha256((benchmark_id + "\0" + case_id).encode("utf-8")).digest()[0] & 1
    return 1 if (first_arm + repetition) % 2 else 2


def _validate_plan(raw: Any, benchmark_id: str,
                   cases: dict[str, dict[str, Any]]) -> tuple[dict[tuple[str, int, str], int],
                                                                dict[str, Any], dict[str, str]]:
    plan = _object(raw,
                   {"schema_version", "benchmark_id", "repetitions", "controls", "runs",
                    "arm_image_digests"},
                   {"schema_version", "benchmark_id", "repetitions", "controls", "runs"},
                   "frozen plan")
    version = plan["schema_version"]
    if type(version) is not int or version not in (1, 2):
        _fail("frozen plan: unsupported schema_version")
    if ((version == 1 and "arm_image_digests" in plan)
            or (version == 2 and "arm_image_digests" not in plan)):
        _fail("frozen plan: image contract does not match schema_version")
    if plan["benchmark_id"] != benchmark_id:
        _fail("frozen plan: benchmark_id mismatch")
    repetitions = plan["repetitions"]
    if type(repetitions) is not int or not 2 <= repetitions <= 100:
        _fail("frozen plan: invalid repetitions")
    controls = _validate_controls(plan["controls"], "frozen plan.controls")
    images = {arm: controls["image_digest"] for arm in _ARMS}
    if version == 2:
        images = _object(plan["arm_image_digests"], set(_ARMS), set(_ARMS),
                         "frozen plan.arm_image_digests")
        for arm in _ARMS:
            _match(images[arm], _IMAGE, f"frozen plan.arm_image_digests.{arm}")
        if images["baseline"] != controls["image_digest"]:
            _fail("frozen plan: baseline image differs from controls.image_digest")
    if not isinstance(plan["runs"], list):
        _fail("frozen plan.runs: expected array")
    orders: dict[tuple[str, int, str], int] = {}
    run_fields = {"case_id", "split", "input_sha256", "repetition", "order", "arm"}
    for index, raw_run in enumerate(plan["runs"], 1):
        where = f"frozen plan.runs[{index}]"
        run = _object(raw_run, run_fields, run_fields, where)
        case_id = _match(run["case_id"], _ID, f"{where}.case_id")
        if case_id not in cases or run["split"] != cases[case_id]["split"]:
            _fail(f"{where}: undeclared case or split mismatch")
        if run["input_sha256"] != cases[case_id]["input_sha256"]:
            _fail(f"{where}: challenge input mismatch")
        repetition = run["repetition"]
        if type(repetition) is not int or not 1 <= repetition <= repetitions:
            _fail(f"{where}: invalid repetition")
        arm = _choice(run["arm"], _ARMS, f"{where}.arm")
        order = run["order"]
        baseline_order = _planned_baseline_order(benchmark_id, case_id, repetition)
        if type(order) is not int or order != (baseline_order if arm == "baseline"
                                                 else 3 - baseline_order):
            _fail(f"{where}: order differs from the frozen plan schedule")
        key = case_id, repetition, arm
        if key in orders:
            _fail(f"{where}: duplicate frozen plan run")
        orders[key] = order
    expected = {(case_id, repetition, arm) for case_id in cases
                for repetition in range(1, repetitions + 1) for arm in _ARMS}
    if orders.keys() != expected:
        _fail("frozen plan: incomplete or extra run schedule")
    return orders, controls, images


def build_report(manifest: Any, trials: list[Any], *, plan: Any = None) -> dict[str, Any]:
    benchmark_id, cases = _validate_manifest(manifest)
    if not isinstance(trials, list) or not trials:
        _fail("trials: expected non-empty list")
    grouped: dict[tuple[str, int], dict[str, dict[str, Any]]] = defaultdict(dict)
    common_controls: dict[str, Any] | None = None
    case_network_policy: dict[str, str] = {}
    arm_image_digests: dict[str, str] = {}
    superseded: list[dict[str, Any]] = []
    superseded_rows: list[tuple[int, dict[str, Any]]] = []
    active_lines: dict[tuple[str, int, str], int] = {}
    for line, raw in enumerate(trials, 1):
        row = _validate_trial(raw, benchmark_id, cases, line)
        controls = {key: value for key, value in row["controls"].items()
                    if key not in {"network_policy_sha256", "image_digest"}}
        if common_controls is None:
            common_controls = controls
        elif controls != common_controls:
            _fail(f"trial line {line}: execution controls differ across the experiment")
        arm = row["arm"]
        image = row["controls"]["image_digest"]
        if arm in arm_image_digests and arm_image_digests[arm] != image:
            _fail(f"trial line {line}: image digest changed within the {arm} arm")
        arm_image_digests[arm] = image
        network = row["controls"]["network_policy_sha256"]
        prior_network = case_network_policy.setdefault(row["case_id"], network)
        if prior_network != network:
            _fail(f"trial line {line}: network policy changed for a case")
        key = row["case_id"], row["repetition"]
        if row.get("superseded", False):
            superseded_rows.append((line, row))
            superseded.append({
                "line": line, "case_id": row["case_id"],
                "repetition": row["repetition"], "arm": row["arm"],
                "run_status": row["run_status"],
                "oracle_accepted": row["oracle"]["verdict"] == "accepted",
            })
            continue
        if row["arm"] in grouped[key]:
            _fail(f"trial line {line}: duplicate case/repetition/arm")
        grouped[key][row["arm"]] = row
        active_lines[key + (row["arm"],)] = line
    for line, row in superseded_rows:
        key = row["case_id"], row["repetition"], row["arm"]
        replacement_line = active_lines.get(key)
        if replacement_line is None or replacement_line <= line:
            _fail(f"trial line {line}: superseded trial needs a later replacement")
        if row["order"] != grouped[key[:2]][key[2]]["order"]:
            _fail(f"trial line {line}: replacement changed the scheduled order")
    if set(cases) != {case_id for case_id, _ in grouped}:
        _fail("trials: every declared case needs a complete pair")
    for case_id in cases:
        repetitions = sorted(rep for name, rep in grouped if name == case_id)
        if repetitions != list(range(1, len(repetitions) + 1)):
            _fail(f"case {case_id}: repetitions must be consecutive from 1")
    for split in _SPLITS:
        counts = {
            sum(name == case_id for name, _ in grouped)
            for case_id, case in cases.items() if case["split"] == split
        }
        if len(counts) > 1:
            _fail(f"split {split}: cases require equal repetition counts")
    for (case_id, repetition), pair in grouped.items():
        if set(pair) != set(_ARMS):
            _fail(f"case {case_id} repetition {repetition}: incomplete pair")
        baseline, harness = pair["baseline"], pair["harness"]
        if {baseline["order"], harness["order"]} != {1, 2}:
            _fail(f"case {case_id} repetition {repetition}: invalid paired order")
        baseline_shared = {key: value for key, value in baseline["controls"].items()
                           if key != "image_digest"}
        harness_shared = {key: value for key, value in harness["controls"].items()
                          if key != "image_digest"}
        if baseline_shared != harness_shared:
            _fail(f"case {case_id} repetition {repetition}: unmatched execution controls")
        if baseline["input_sha256"] != harness["input_sha256"]:
            _fail(f"case {case_id} repetition {repetition}: mismatched challenge input")
    for case_id in cases:
        repetitions = sorted(rep for name, rep in grouped if name == case_id)
        baseline_orders = [grouped[(case_id, rep)]["baseline"]["order"] for rep in repetitions]
        if any(left == right for left, right in zip(baseline_orders, baseline_orders[1:])):
            _fail(f"case {case_id}: arm order must alternate across repetitions")
    if plan is not None:
        planned_orders, planned_controls, planned_images = _validate_plan(plan, benchmark_id, cases)
        actual = {(case_id, repetition, arm): row for (case_id, repetition), pair in grouped.items()
                  for arm, row in pair.items()}
        if actual.keys() != planned_orders.keys():
            _fail("trials deviate from the frozen plan: missing or extra run")
        for key, row in actual.items():
            if row["order"] != planned_orders[key]:
                _fail("trials deviate from the frozen plan: changed arm order")
            if row["controls"]["network_policy_sha256"] != planned_controls["network_policy_sha256"]:
                _fail("trials deviate from the frozen plan: changed network policy")
        planned_shared = {key: value for key, value in planned_controls.items()
                          if key not in {"network_policy_sha256", "image_digest"}}
        if common_controls != planned_shared or arm_image_digests != planned_images:
            _fail("trials deviate from the frozen plan: changed execution controls")
    split_reports: dict[str, Any] = {}
    for split in _SPLITS:
        split_cases = sorted(case_id for case_id, case in cases.items() if case["split"] == split)
        if not split_cases:
            continue
        split_pairs = [pair for (case_id, _), pair in grouped.items() if case_id in split_cases]
        rows = [row for pair in split_pairs for row in pair.values()]
        differences = [
            statistics.mean(
                int(grouped[(case_id, repetition)]["harness"]["oracle"]["verdict"] == "accepted")
                - int(grouped[(case_id, repetition)]["baseline"]["oracle"]["verdict"] == "accepted")
                for repetition in sorted(rep for name, rep in grouped if name == case_id)
            )
            for case_id in split_cases
        ]
        interval = _cluster_interval(differences)
        blind = _blind_metrics(split_cases, grouped)
        if any(row["case_id"] in split_cases for row in superseded):
            blind["claim_supported"] = False
        split_reports[split] = {
            "cases": len(split_cases),
            "pairs": len(split_pairs),
            "baseline_first_pairs": sum(pair["baseline"]["order"] == 1 for pair in split_pairs),
            "category_case_counts": {
                category: sum(cases[case_id]["category"] == category for case_id in split_cases)
                for category in sorted({cases[case_id]["category"] for case_id in split_cases})
            },
            "baseline": _arm_metrics(rows, "baseline"),
            "harness": _arm_metrics(rows, "harness"),
            "paired_task_success_difference": round(statistics.mean(differences), 6),
            "paired_task_success_95pct_interval": interval,
            "blind": blind,
            "uncertainty_method": "case-cluster bootstrap, 10000 resamples, seed 0",
            "uncertainty_note": (
                "insufficient or homogeneous task sample; interval withheld"
                if interval is None else "exploratory interval"
            ),
            "interpretation": "exploratory; no superiority claim",
        }
    return {
        "schema_version": 2,
        "benchmark_id": benchmark_id,
        "comparison": "paired baseline versus harness",
        "frozen_plan_verified": plan is not None,
        "superseded_attempts": superseded,
        "arm_image_digests": {arm: arm_image_digests[arm] for arm in _ARMS},
        "common_controls_sha256": hashlib.sha256(
            json.dumps(common_controls, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "splits": split_reports,
        "limitations": [
            "The reporter checks oracle evidence metadata, not the private oracle artifact itself.",
            "Public problems can be contaminated by training data or web search.",
            "Arm metrics outside the blind section include runs that looked up the "
            "challenge's solution or were never audited.",
            "Missing token or cost measurements remain null; account quota is not a substitute.",
            "Trial wall time includes failed and timed-out attempts; accepted wall time is the "
            "full run duration for accepted attempts, not the timestamp of oracle acceptance.",
            "Accepted wall medians use each arm's own accepted attempts; the task sets can differ, "
            "so those medians are not a paired speed comparison.",
            "A split with superseded attempts is exploratory even when replacement pairs pass the audit.",
            "Matching a supplied plan does not prove that the plan was saved before outcomes were seen.",
            "Quoted arm costs and times exclude superseded attempts; inspect the retained trial rows "
            "for total experimental resource use.",
            "A three-repeat pilot does not establish an improvement.",
        ],
    }


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            _fail("JSON: duplicate object key")
        value[key] = item
    return value


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys,
                      parse_constant=lambda _value: _fail("JSON: non-finite number"))


def _load_jsonl(path: Path) -> list[Any]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                _fail("JSONL: blank line")
            rows.append(json.loads(line, object_pairs_hook=_no_duplicate_keys,
                                   parse_constant=lambda _value: _fail("JSONL: non-finite number")))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("trials", type=Path, help="one strict JSON trial per line")
    parser.add_argument("--plan", type=Path, help="frozen benchmark_plan.py output")
    parser.add_argument("--output", type=Path, help="write aggregate JSON here")
    args = parser.parse_args(argv)
    try:
        report = build_report(_load_json(args.manifest), _load_jsonl(args.trials),
                              plan=_load_json(args.plan) if args.plan is not None else None)
    except (BenchmarkError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        # Never print input bytes: a malformed record might contain credentials.
        print(f"benchmark report rejected: {type(exc).__name__}", file=sys.stderr)
        return 2
    output = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        sys.stdout.write(output)
    else:
        args.output.write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
