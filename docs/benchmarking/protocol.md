# CTF Agent benchmark protocol

This document describes a paired comparison of a minimal-prompt provider CLI arm (`baseline`) and the current CTF Agent harness (`harness`). The production Codex app-server transport, credential handoff, and external container isolation are shared plumbing; the baseline omits the CTF Agent solve prompt, skills, notes, checkpoint, flag watcher, write-up, retries, and interventions. It is therefore a minimal provider-app-server control, **not** a pristine standalone CLI installation. The public scripts validate a schedule and a report; they do **not** start solvers, submit flags, read credentials, or prove that a solver is better. Keep the private oracle and raw transcripts outside the public repository.

Prepared handouts and judge metadata are not actual model trials. The current planner/reporter use a **two-arm format**, not a runner or a three-arm candidate evaluator.

## Freeze the experiment before any run

Use the same frozen problem statement, files, reachable endpoints, provider account, model, reasoning level, CLI version, network/tool policy, wall-time limit, and token budget in both arms of each pair. Pin and record the image digest **within each arm** for the full experiment; baseline and harness images may differ when they contain different code. The baseline receives only the problem, files, and a neutral structured-answer request. The harness receives the same challenge input plus its normal instructions and tools. Do not leak prior solves or expected flags into either arm.

Preserve the challenge's original handout format. If a public task normally ships source code, withholding that source creates an ablation or stress test; label and report it separately instead of counting its failure as evidence about natural source-free web tasks. Likewise, do not add hints discovered after a trial to a later comparison without declaring a new input version.

Partition cases into `development`, `holdout`, and `live` before looking at results. Tune only on development cases. Keep categories exactly as supplied, including localized or unusual CTFd labels. For an unclassified case, assign a neutral label such as `unknown`; do not infer an oracle answer from the category. Keep a private, dated oracle record from the official checker, CTFd, or another independent judge. A candidate flag without a verdict is unverified.

The manifest is JSON with `schema_version: 1`, a stable `benchmark_id`, and nonempty `cases`. Each case has `case_id`, `split`, `category`, `input_sha256`, and `oracle_kind` (`official`, `ctfd`, or `private_judge`). `input_sha256` covers the frozen challenge input bundle. The controls JSON has every field checked by `scripts/benchmark_report.py`: `provider`, `model`, `runtime_version`, `runtime_sha256`, `account_ref` (a digest, never a secret), `reasoning_effort`, `service_tier`, `ultracode`, `image_digest`, `network_policy_sha256`, `tool_policy_sha256`, `wall_budget_seconds`, `token_budget`, and `price_table_sha256` (nullable). Keep actual credentials out of both files.

Create a deterministic AB/BA schedule before observing outcomes:

```text
python scripts/benchmark_plan.py manifest.json controls.json --repetitions 3 --output plan.json
```

`controls.image_digest` pins the baseline image. If the harness uses a different image, add `--harness-image-digest sha256:<64 lowercase hex>` to the planning command. A plan without that option remains version 1; a plan created with the option is version 2 and carries `arm_image_digests`. The planner alternates arm order within each case and freezes the input digest, repetition, and order. Three repetitions are a pilot for checking the apparatus, not enough to establish a performance gain. Record both outcomes even if one arm fails or times out. Prevent run-order effects by maintaining the scheduled order, using fresh isolated workspaces, and recording external service changes.

For this report format, `timeout` means that the **experiment's wall budget** elapsed. An earlier provider or tool timeout is `failed` with an appropriate `failure_code`. If the experiment cap is enforced by sending a cancel request after the wall budget, record it as `timeout` with the actual elapsed time. An independently accepted oracle verdict may coexist with a later timeout, but the accepted wall metric then reflects the full run duration, not when the Flag was accepted.

## Record and validate outcomes

Write one JSON object per trial to a JSONL file. Fields required by the reporter are `schema_version`, `benchmark_id`, `case_id`, `input_sha256`, `repetition`, `arm`, `order`, `controls`, `run_status`, `solve_wall_seconds`, `oracle`, `flag_provenance`, `input_tokens`, `output_tokens`, `cost_usd`, `cost_source`, `interventions`, and `failure_code`. The `oracle` object contains `verdict`, `source`, and `evidence_sha256`; `not_submitted` uses null source/evidence. Flag provenance is `remote`, `artifact`, `web_search`, `unknown`, or `none`. Measure wall-clock from the same start boundary in both arms and count manual steering. If token/cost numbers are unavailable, use null rather than account quota or an estimate without a versioned price table.

```text
python scripts/benchmark_report.py manifest.json trials.jsonl --output report.json
```

Pass the plan to the reporter with `--plan plan.json` to compare every recorded case, repetition, arm, order, input, common control, network policy and arm image against the deterministic schedule. Without `--plan`, `frozen_plan_verified` is false; alternating order alone does not prove that records match a previously saved plan. A matching plan also does not prove it was saved before outcomes were seen, so archive it before any run.

If an attempt is manually cancelled, retain its original JSONL row with `"superseded": true` and append a replacement row with the same case, repetition, arm and order. Mark the other arm's earlier run as superseded too if the whole pair is rerun. The reporter requires each superseded attempt to precede its replacement, excludes superseded attempts from the paired metrics, lists their case/repetition/arm/status/accepted verdict in `superseded_attempts`, and marks the affected split's blind claim unsupported. An unmarked cancellation is rejected. Keep the raw rows: the aggregate cost and time fields exclude superseded attempts and do not describe total experiment resource use.

The reporter emits `schema_version: 2` while the input manifest and trial records remain at version 1. The validator rejects duplicate active trial arms, mismatched digests/controls, image changes within an arm, missing pairs, repeated arm order within a case, unmarked cancellations, timeouts before the wall budget, inconsistent repetition counts, unsupported oracle claims, malformed numbers, and unsupported cost provenance. The aggregate includes accepted results, `trial_wall_median_seconds` and `trial_wall_p90_seconds` over **active** attempts, `accepted_wall_trials` and `accepted_wall_median_seconds` over accepted active attempts, token/cost coverage, interventions, runtime failures, unknown flag provenance, and unverified candidates. Each arm's accepted median uses its own successful task set, so the two medians are not a paired speed comparison. The report shows `baseline_first_pairs` and `arm_image_digests` to make execution order and image provenance visible; `common_controls_sha256` covers the controls that must match across arms and excludes the per-case network digest and per-arm image digest. It computes a task-level paired success difference per split. It withholds the case-cluster bootstrap interval for fewer than 20 varied tasks; even an interval is exploratory until a preregistered independent holdout/live evaluation supports a claim.

The reporter checks the **metadata** for oracle evidence, not the private evidence itself. Audit those records separately. Public CTF cases may be contaminated by training data or web search. For post-event cases, record the exact search policy and audit challenge-name solution lookups; if the agent searches for this case's write-up, count the run as exploratory rather than blind even when the final Flag is later obtained from the target. Technology documentation and advisories remain available under the frozen network policy. Preserve versioned tool and model identifiers so a later rerun can explain changes.

Audit every trial's saved job events, with all event pages concatenated, before reporting:

```text
python scripts/benchmark_search_audit.py job.json --title "Original Title" --alias "Event Name" --target-host target.example --output audit.json
```

Pass the challenge's original title rather than a clone label, each event or series name as an alias, and each target host. The audit reads web searches, opened pages, and URLs fetched from the shell. It reports `contaminated` when a query names the challenge together with a solution term or its event, asks for the event's write-ups, or fetches a solution URL. It reports `needs_review` when a query names the challenge alone, the title has no distinctive word, or a search's text was truncated; inspect those with `--show-queries` and resolve each to `clean` or `contaminated`. The audit cannot see pages reached by other means or knowledge from training data, so `clean` means only that no lookup was observed.

Record the result in the optional trial field `solution_lookup_audit`: `{"verdict": "clean" | "contaminated" | "unaudited", "evidence_sha256": ...}`, using the audit's `evidence_sha256` (null for `unaudited`). A trial without the field counts as `unaudited`. Each split's `blind` section counts only pairs whose two runs are both `clean`, lists the excluded pairs, and sets `claim_supported` only when no pair was excluded. Every other arm metric still includes contaminated and unaudited runs, so quote blind performance from the `blind` section alone.

Before calling this a performance benchmark, run a no-model fixture through both arm wrappers and prove that input/answer mounts are separated, the CLI process actually starts in the frozen image, the same judge scores both arms, every remote service resets between attempts, and failure/timeout paths still yield complete paired records. Then run a small **development** pilot to validate the apparatus. Static cases alone do not support broad all-field claims; include runnable services and live tasks when those claims require them. Do not silently expand a holdout after inspecting its outcomes.

Offline checks: `python .github/scripts/check_benchmark_plan.py`, `python .github/scripts/check_benchmark_report.py`, and `python .github/scripts/check_benchmark_search_audit.py`.
