"""Offline fake-clock and exchange-contract checks for private turn timing."""

from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.provider_timing import ProviderTurnTiming  # noqa: E402
from ctf_agent.solver_exchange import ExchangeError, _validate_event  # noqa: E402
from ctf_agent.solver_worker import AppServerFailure, ClaudePrintDriver, CodexAppServer, EXCHANGE_PROTOCOL  # noqa: E402


class Clock:
    def __init__(self) -> None:
        self.ns = 0

    def __call__(self) -> int:
        return self.ns

    def at(self, seconds: int) -> None:
        self.ns = seconds * 1_000_000_000


class ProviderTimingTests(unittest.TestCase):
    def test_dispatch_boundary_splits_setup_and_first_event_wait(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(3)
        ledger.request_dispatched()
        clock.at(10)
        ledger.provider_event()
        clock.at(12)
        result = ledger.finish("completed")
        self.assertEqual(result["setup_ms"], 3_000)
        self.assertEqual(result["await_first_event_ms"], 7_000)
        self.assertEqual(result["first_event_ms"], 10_000)
        self.assertEqual(result["provider_gap_ms"], 2_000)
        self.assertEqual(result["total_ms"], 12_000)

    def test_cancellation_before_provider_event_is_partitioned(self) -> None:
        for dispatch_at, expected_setup, expected_wait in (
            (None, 8_000, 0),
            (3, 3_000, 5_000),
        ):
            clock = Clock()
            ledger = ProviderTurnTiming(clock)
            if dispatch_at is not None:
                clock.at(dispatch_at)
                ledger.request_dispatched()
            clock.at(8)
            result = ledger.finish("cancelled")
            self.assertIsNone(result["first_event_ms"])
            self.assertEqual(result["setup_ms"], expected_setup)
            self.assertEqual(result["await_first_event_ms"], expected_wait)
            self.assertEqual(result["total_ms"], 8_000)
            self.assertEqual(sum(result[key] for key in (
                "setup_ms", "await_first_event_ms", "tool_ms", "tool_inflight_ms",
                "retry_ms", "retry_inflight_ms", "provider_gap_ms",
                "unknown_identity_ms", "unattributed_ms",
            )), result["total_ms"])

    def test_second_attempt_setup_before_first_event_is_not_model_wait(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(3)
        ledger.request_dispatched()
        clock.at(5)
        ledger.request_preparing()
        clock.at(9)
        ledger.request_dispatched()
        clock.at(10)
        ledger.provider_event()
        result = ledger.finish("completed")
        self.assertEqual(result["setup_ms"], 7_000)
        self.assertEqual(result["await_first_event_ms"], 3_000)
        self.assertEqual(result["first_event_ms"], 10_000)

        cancelled_clock = Clock()
        cancelled = ProviderTurnTiming(cancelled_clock)
        cancelled_clock.at(3)
        cancelled.request_dispatched()
        cancelled_clock.at(5)
        cancelled.request_preparing()
        cancelled_clock.at(8)
        interrupted = cancelled.finish("cancelled")
        self.assertIsNone(interrupted["first_event_ms"])
        self.assertEqual(interrupted["setup_ms"], 6_000)
        self.assertEqual(interrupted["await_first_event_ms"], 2_000)
        self.assertEqual(interrupted["total_ms"], 8_000)
        self.assertEqual(sum(interrupted[key] for key in (
            "setup_ms", "await_first_event_ms", "tool_ms", "tool_inflight_ms",
            "retry_ms", "retry_inflight_ms", "provider_gap_ms",
            "unknown_identity_ms", "unattributed_ms",
        )), interrupted["total_ms"])

    def test_cancelled_turn_clips_overlapping_tool_and_retry_time(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        ledger.tool_started("first")
        clock.at(3)
        ledger.tool_started("second")
        clock.at(6)
        ledger.tool_completed("first")
        clock.at(8)
        ledger.provider_event()
        clock.at(10)
        ledger.retry_started()
        clock.at(12)
        result = ledger.finish("cancelled")
        self.assertEqual(result["tool_inflight_ms"], 8_000)
        self.assertEqual(result["retry_inflight_ms"], 2_000)
        self.assertEqual(result["unknown_identity_ms"], 0)
        self.assertEqual(result["unattributed_ms"], 0)
        self.assertEqual(result["unpaired_tool_count"], 1)
        self.assertFalse(result["timing_complete"])
        self.assertEqual(sum(result[key] for key in (
            "setup_ms", "await_first_event_ms", "tool_ms", "tool_inflight_ms",
            "retry_ms", "retry_inflight_ms", "provider_gap_ms",
            "unknown_identity_ms", "unattributed_ms",
        )), result["total_ms"])

    def test_unknown_tool_identity_does_not_become_inflight_tool_time(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        ledger.tool_started("first")
        clock.at(4)
        ledger.tool_completed("never-started")
        clock.at(10)
        result = ledger.finish("cancelled")
        self.assertEqual(result["tool_inflight_ms"], 0)
        self.assertEqual(result["unknown_identity_ms"], 8_000)
        self.assertEqual(result["unattributed_ms"], 0)
        self.assertFalse(result["timing_complete"])

    def test_retry_and_tool_buckets_account_for_full_turn(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(5)
        ledger.provider_event()
        clock.at(12)
        private_content = "FLAG{private} token=secret prompt body"
        ledger.tool_started(private_content)
        clock.at(20)
        ledger.tool_completed(private_content)
        clock.at(22)
        ledger.retry_started()
        clock.at(40)
        ledger.provider_event()
        ledger.retry_recovered()
        clock.at(46)
        ledger.provider_event()
        snapshot = ledger.finish("completed")
        self.assertEqual(snapshot["total_ms"], 46_000)
        self.assertEqual(snapshot["first_event_ms"], 5_000)
        self.assertEqual(snapshot["setup_ms"], 5_000)
        self.assertEqual(snapshot["await_first_event_ms"], 0)
        self.assertEqual(snapshot["tool_ms"], 8_000)
        self.assertEqual(snapshot["retry_ms"], 18_000)
        self.assertEqual(snapshot["provider_gap_ms"], 15_000)
        self.assertEqual(snapshot["max_provider_gap_ms"], 7_000)
        self.assertEqual(snapshot["unattributed_ms"], 0)
        self.assertEqual(snapshot["event_count"], 3)
        self.assertEqual(snapshot["provider_events_during_tool"], 0)
        self.assertEqual(snapshot["retry_count"], 1)
        self.assertTrue(snapshot["timing_complete"])
        self.assertNotIn(private_content, repr(snapshot))

    def test_unfinished_tool_is_clipped_and_overlap_not_double_counted(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        ledger.tool_started("a")
        clock.at(3)
        ledger.tool_started("b")
        clock.at(6)
        ledger.tool_completed("a")
        clock.at(7)
        ledger.tool_completed("b")
        clock.at(9)
        result = ledger.finish("completed")
        self.assertEqual(result["tool_ms"], 5_000)
        self.assertEqual(result["provider_gap_ms"], 3_000)
        self.assertEqual(result["unattributed_ms"], 0)

        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        ledger.tool_started("unfinished")
        clock.at(10)
        result = ledger.finish("provider_failed")
        self.assertEqual(result["tool_ms"], 0)
        self.assertEqual(result["tool_inflight_ms"], 8_000)
        self.assertEqual(result["unattributed_ms"], 0)
        self.assertEqual(result["unpaired_tool_count"], 1)
        self.assertFalse(result["timing_complete"])

    def test_provider_events_during_tool_record_overlap_without_rebucketing(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        ledger.tool_started("listener")
        clock.at(3)
        ledger.provider_event()
        clock.at(4)
        ledger.tool_started("poll")
        clock.at(5)
        ledger.provider_event()
        clock.at(6)
        ledger.tool_completed("poll")
        clock.at(7)
        ledger.provider_event()
        clock.at(8)
        ledger.tool_completed("listener")
        clock.at(9)
        ledger.provider_event()
        result = ledger.finish("completed")
        self.assertEqual(result["provider_events_during_tool"], 3)
        self.assertEqual(result["event_count"], 5)
        self.assertEqual(result["tool_ms"], 6_000)
        self.assertEqual(result["provider_gap_ms"], 2_000)
        self.assertEqual(result["unattributed_ms"], 0)
        self.assertTrue(result["timing_complete"])

        # A still-active tool does not change the existing completion rule.
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        ledger.tool_started("listener")
        clock.at(1)
        ledger.provider_event()
        self.assertEqual(ledger.finish("cancelled")["provider_events_during_tool"], 1)

    def test_provider_overlap_counter_is_capped(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        ledger.tool_started("listener")
        ledger.event_count = 2**31 - 2
        ledger.provider_events_during_tool = 2**31 - 2
        ledger.provider_event()
        ledger.provider_event()
        result = ledger.finish("completed")
        self.assertEqual(result["event_count"], 2**31 - 1)
        self.assertEqual(result["provider_events_during_tool"], 2**31 - 1)

    def test_no_event_and_rollback_clock_are_bounded(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(3)
        result = ledger.finish("cancelled")
        self.assertEqual(result["first_event_ms"], None)
        self.assertEqual(result["setup_ms"], 3_000)
        self.assertEqual(result["await_first_event_ms"], 0)
        self.assertEqual(result["event_count"], 0)

        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(2)
        ledger.provider_event()
        clock.at(1)
        result = ledger.finish("completed")
        self.assertEqual(result["total_ms"], 2_000)

    def test_tool_identity_overflow_is_conservatively_unknown(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        for index in range(65):
            ledger.tool_started(f"private-{index}")
        clock.at(10)
        result = ledger.finish("completed")
        self.assertEqual(result["tool_count"], 64)
        self.assertEqual(result["unknown_identity_ms"], 8_000)
        self.assertEqual(result["tool_inflight_ms"], 0)
        self.assertEqual(result["unattributed_ms"], 0)
        self.assertTrue(result["tool_overflow"])
        self.assertFalse(result["timing_complete"])

    def test_missing_or_unmatched_tool_identity_cannot_report_complete(self) -> None:
        for operation in ("start_missing", "end_missing", "end_unmatched"):
            clock = Clock()
            ledger = ProviderTurnTiming(clock)
            clock.at(1)
            ledger.provider_event()
            clock.at(2)
            if operation == "start_missing":
                ledger.tool_started(None)
            elif operation == "end_missing":
                ledger.tool_completed(None)
            else:
                ledger.tool_completed("never-started")
            clock.at(10)
            result = ledger.finish("completed")
            self.assertTrue(result["tool_identity_incomplete"], operation)
            self.assertFalse(result["timing_complete"], operation)
            self.assertEqual(result["unknown_identity_ms"], 8_000, operation)
            self.assertEqual(result["unattributed_ms"], 0, operation)

    def test_private_exchange_record_rejects_content_and_bad_totals(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(1)
        ledger.provider_event()
        clock.at(2)
        details = ledger.finish("completed")
        event = {
            "protocol": EXCHANGE_PROTOCOL, "job_id": "j" * 32,
            "sequence": 1, "kind": "provider_timing", "created_at": 1.0,
            "provider": "codex", "turn_index": 1, **details,
        }
        self.assertEqual(_validate_event(event, "j" * 32, 1), event)
        advisory = {
            **event,
            "credential_detected": 1,
            "credential_hint_eligible": 1,
            "credential_steer_attempted": 1,
            "credential_steer_accepted": 1,
            "credential_steer_rejected": 0,
            "credential_next_turn_accepted": 0,
            "credential_followup_eligible": 1,
            "credential_followup_steer_attempted": 1,
            "credential_followup_steer_accepted": 1,
            "credential_followup_steer_rejected": 0,
            "credential_followup_next_turn_accepted": 0,
        }
        self.assertEqual(_validate_event(advisory, "j" * 32, 1), advisory)
        legacy_setup = {key: value for key, value in event.items() if key != "setup_ms"}
        legacy_setup["await_first_event_ms"] += event["setup_ms"]
        self.assertEqual(_validate_event(legacy_setup, "j" * 32, 1), legacy_setup)
        true_legacy = {key: value for key, value in legacy_setup.items()
                       if key not in {"tool_inflight_ms", "retry_inflight_ms",
                                      "unknown_identity_ms", "provider_events_during_tool"}}
        true_legacy["unattributed_ms"] += sum(event[key] for key in (
            "tool_inflight_ms", "retry_inflight_ms", "unknown_identity_ms",
        ))
        self.assertEqual(_validate_event(true_legacy, "j" * 32, 1), true_legacy)
        legacy = {key: value for key, value in event.items()
                  if key != "provider_events_during_tool"}
        self.assertEqual(_validate_event(legacy, "j" * 32, 1), legacy)
        old_buckets = {key: value for key, value in legacy_setup.items()
                       if key not in {"tool_inflight_ms", "retry_inflight_ms", "unknown_identity_ms"}}
        old_buckets["unattributed_ms"] += sum(event[key] for key in (
            "tool_inflight_ms", "retry_inflight_ms", "unknown_identity_ms",
        ))
        self.assertEqual(_validate_event(old_buckets, "j" * 32, 1), old_buckets)
        oldest = {key: value for key, value in old_buckets.items()
                  if key != "provider_events_during_tool"}
        self.assertEqual(_validate_event(oldest, "j" * 32, 1), oldest)
        private_fields = ("prompt", "body", "token", "flag", "command", "output")
        bad_events = [{**event, field: "secret"} for field in private_fields]
        bad_events.append({**advisory, "credential_detected": "secret"})
        bad_events.append({**advisory, "credential_steer_attempted": True})
        bad_events.append({**advisory, "credential_steer_rejected": 1})
        bad_events.append({**advisory, "credential_followup_steer_attempted": True})
        bad_events.append({**advisory, "credential_followup_steer_rejected": 1})
        bad_events.append({**event, "total_ms": 3_000})
        bad_events.append({**event, "tool_identity_incomplete": True})
        bad_events.append({**event, "provider_events_during_tool": True})
        bad_events.append({**event, "provider_events_during_tool": 2})
        bad_events.append({key: value for key, value in event.items()
                           if key != "tool_inflight_ms"})
        bad_events.append({**event, "unknown_identity_ms": 1})
        bad_events.append({**event, "setup_ms": True})
        bad_events.append({**event, "setup_ms": "1"})
        bad_events.append({**event, "setup_ms": None})
        bad_events.append({key: value for key, value in event.items()
                           if key not in {"tool_inflight_ms", "retry_inflight_ms",
                                          "unknown_identity_ms"}})
        bad_events.append({**event, "await_first_event_ms": 1,
                           "provider_gap_ms": event["provider_gap_ms"] - 1,
                           "max_provider_gap_ms": event["max_provider_gap_ms"] - 1})
        bad_events.append({**event, "setup_ms": event["first_event_ms"] + 1,
                           "provider_gap_ms": event["provider_gap_ms"] - 1})
        bad_events.append({key: value for key, value in event.items() if key != "setup_ms"})
        bad_events.append({**legacy, "retry_count": None})
        bad_events.append({key: value for key, value in legacy.items()
                           if key != "retry_count"})
        for bad in bad_events:
            with self.assertRaises(ExchangeError):
                _validate_event(bad, "j" * 32, 1)

    def test_instrumentation_does_not_change_provider_prompt(self) -> None:
        prompt = "exact prompt\nwith symbols $() and `ticks`"

        async def scenario(enabled: bool):
            driver = CodexAppServer(Path("/tmp/codex-home"), Path("/tmp/challenge"))
            observed: list[str] = []
            records: list[dict] = []

            async def implementation(_manifest, value, _schema, _cancelled, _progress):
                observed.append(value)
                return {}

            driver._turn_impl = implementation
            if enabled:
                driver.timing_reporter = lambda **value: records.append(value)
            manifest = SimpleNamespace()
            await driver._turn(manifest, prompt, None, asyncio.Event(), lambda _: None)
            return observed, records

        plain, no_records = asyncio.run(scenario(False))
        measured, records = asyncio.run(scenario(True))
        self.assertEqual(plain, measured)
        self.assertEqual(measured, [prompt])
        self.assertEqual(no_records, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["outcome"], "completed")

    def test_codex_dispatch_boundary_excludes_thread_setup(self) -> None:
        async def scenario() -> dict:
            clock = Clock()
            ledger = ProviderTurnTiming(clock)
            driver = CodexAppServer(Path("/tmp/codex-home"), Path("/tmp/challenge"))
            driver._provider_timing = ledger

            async def thread(_manifest):
                clock.at(3)
                return "thread"

            async def request(method, _params):
                self.assertEqual(method, "turn/start")
                self.assertTrue(ledger.request_dispatched_flag)
                clock.at(10)
                ledger.provider_event()
                raise AppServerFailure({"code": "test_stop"})

            driver._thread = thread
            driver.request = request
            driver._provider_model = lambda value: value
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            driver._cyber_access_program = lambda _value: None
            configuration = SimpleNamespace(
                model="gpt-6-sol", reasoning_effort="high", service_tier=None,
            )
            manifest = SimpleNamespace(configuration=configuration, network_enabled=True)
            with self.assertRaises(AppServerFailure):
                await driver._turn_impl(manifest, "private prompt", None, asyncio.Event(), None)
            return ledger.finish("provider_failed")

        result = asyncio.run(scenario())
        self.assertEqual(result["setup_ms"], 3_000)
        self.assertEqual(result["await_first_event_ms"], 7_000)

    def test_claude_dispatch_boundary_excludes_cli_spawn(self) -> None:
        async def scenario() -> dict:
            clock = Clock()
            ledger = ProviderTurnTiming(clock)
            configuration = SimpleNamespace(model="claude-sonnet-4-6", reasoning_effort="high")
            driver = ClaudePrintDriver(
                Path("/tmp/claude-home"), Path("/tmp/challenge"), configuration,
                command_prefix=["claude"],
            )
            driver.auth_kind = "api_key"
            driver.api_key = bytearray(b"not-a-real-key")
            driver._provider_timing = ledger
            driver.command_arguments = lambda *_args: []

            class Stdin:
                def write(self, data):
                    self.data = data

                async def drain(self):
                    return None

                def close(self):
                    pass

            class Process:
                stdin = Stdin()
                stderr = None
                returncode = 0

            async def spawn(_arguments):
                clock.at(3)
                return Process()

            async def stream(_process, _manifest, _progress):
                self.assertTrue(ledger.request_dispatched_flag)
                clock.at(10)
                ledger.provider_event()
                return {"response": "ok"}

            driver._spawn = spawn
            driver._read_stream = stream
            result = await driver._turn_once(
                SimpleNamespace(), "private prompt", {}, asyncio.Event(), lambda _: None,
            )
            self.assertEqual(result, {"response": "ok"})
            return ledger.finish("completed")

        result = asyncio.run(scenario())
        self.assertEqual(result["setup_ms"], 3_000)
        self.assertEqual(result["await_first_event_ms"], 7_000)

    def test_claude_resume_fallback_setup_is_not_provider_wait(self) -> None:
        async def scenario() -> dict:
            clock = Clock()
            ledger = ProviderTurnTiming(clock)
            configuration = SimpleNamespace(model="claude-sonnet-4-6", reasoning_effort="high")
            driver = ClaudePrintDriver(
                Path("/tmp/claude-home"), Path("/tmp/challenge"), configuration,
                command_prefix=["claude"],
            )
            driver.auth_kind = "api_key"
            driver.api_key = bytearray(b"not-a-real-key")
            driver._provider_timing = ledger
            driver.resume_session_id = "old-session"
            driver.command_arguments = lambda *_args: []

            class Stdin:
                def write(self, _data):
                    pass

                async def drain(self):
                    return None

                def close(self):
                    pass

            class Process:
                stdin = Stdin()
                stderr = None
                returncode = 0

            attempts = 0

            async def spawn(_arguments):
                nonlocal attempts
                attempts += 1
                clock.at(3 if attempts == 1 else 9)
                return Process()

            async def stream(_process, _manifest, _progress):
                if attempts == 1:
                    clock.at(5)
                    raise AppServerFailure({"code": "provider_session_not_found"})
                clock.at(10)
                ledger.provider_event()
                return {"response": "ok"}

            driver._spawn = spawn
            driver._read_stream = stream
            result = await driver._turn_impl_claude(
                SimpleNamespace(), "private prompt", {}, asyncio.Event(), lambda _: None,
            )
            self.assertEqual(result, {"response": "ok"})
            self.assertEqual(attempts, 2)
            return ledger.finish("completed")

        result = asyncio.run(scenario())
        self.assertEqual(result["setup_ms"], 7_000)
        self.assertEqual(result["await_first_event_ms"], 3_000)
        self.assertEqual(result["first_event_ms"], 10_000)
        self.assertEqual(result["total_ms"], 10_000)

    def test_failed_turn_is_reported_and_ledger_is_bounded(self) -> None:
        async def scenario() -> tuple[list[dict], str]:
            driver = CodexAppServer(Path("/tmp/codex-home"), Path("/tmp/challenge"))
            records: list[dict] = []

            async def succeed(*_args):
                return {}

            driver._turn_impl = succeed
            driver.timing_reporter = lambda **value: records.append(value)
            for _ in range(129):
                await driver._turn(SimpleNamespace(), "same prompt", None, asyncio.Event(), None)

            async def fail(*_args):
                raise AppServerFailure({"code": "provider_error"})

            failing_driver = CodexAppServer(Path("/tmp/codex-home"), Path("/tmp/challenge"))
            failing_driver._turn_impl = fail
            failing_driver.timing_reporter = lambda **value: records.append(value)
            with self.assertRaises(AppServerFailure):
                await failing_driver._turn(SimpleNamespace(), "same prompt", None, asyncio.Event(), None)
            self.assertEqual(records[-1]["outcome"], "provider_failed")
            failing_driver.timing_reporter = lambda **_value: (_ for _ in ()).throw(OSError("diagnostic sink"))
            try:
                await failing_driver._turn(SimpleNamespace(), "same prompt", None, asyncio.Event(), None)
            except AppServerFailure as exc:
                failure = exc.payload["code"]
            else:
                self.fail("provider failure was masked")
            return records, failure

        records, failure = asyncio.run(scenario())
        self.assertEqual(len(records), 129)
        self.assertEqual(records[127]["turn_index"], 128)
        self.assertEqual(failure, "provider_error")

    def test_claude_stub_turn_uses_inherited_timing_helpers(self) -> None:
        async def scenario() -> list[dict]:
            configuration = SimpleNamespace(model="claude-sonnet-4-6", reasoning_effort="high")
            driver = ClaudePrintDriver(
                Path("/tmp/claude-home"), Path("/tmp/challenge"), configuration,
                command_prefix=["claude"],
            )
            self.assertIsInstance(driver, CodexAppServer)
            records: list[dict] = []
            driver.timing_reporter = lambda **value: records.append(value)

            async def once(_manifest, _prompt, _schema, _cancelled, _progress):
                driver._provider_timing.provider_event()
                driver._current_event_agent_id = "root"
                await driver._report_activity("started", "shell", "tool", activity_id="a" * 32)
                driver._provider_timing.provider_event()
                await driver._report_activity("completed", "shell", "tool", activity_id="a" * 32)
                return {"response": "ok"}

            driver._turn_once = once
            result = await driver._turn(
                SimpleNamespace(), "exact prompt", {}, asyncio.Event(), None,
            )
            self.assertEqual(result, {"response": "ok"})
            return records

        records = asyncio.run(scenario())
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["event_count"], 2)
        self.assertEqual(records[0]["provider_events_during_tool"], 1)
        self.assertEqual(records[0]["tool_count"], 1)
        self.assertTrue(records[0]["timing_complete"])

    def test_claude_api_retry_event_is_timed_until_next_root_response(self) -> None:
        async def scenario() -> dict:
            clock = Clock()
            configuration = SimpleNamespace(
                model="claude-sonnet-4-6", reasoning_effort="high", ultracode=False,
            )
            driver = ClaudePrintDriver(
                Path("/tmp/claude-home"), Path("/tmp/challenge"), configuration,
                command_prefix=["claude"],
            )
            driver.session_id = "root-session"
            ledger = ProviderTurnTiming(clock)
            driver._provider_timing = ledger
            events = [
                {"type": "system", "subtype": "init", "session_id": "root-session",
                 "model": configuration.model, "effort": "high",
                 "claude_code_version": driver.expected_version,
                 "permissionMode": "dontAsk", "slash_commands": [],
                 "tools": [*driver.ALLOWED_TOOLS, "StructuredOutput"], "mcp_servers": []},
                {"type": "system", "subtype": "api_retry", "session_id": "root-session"},
                {"type": "assistant", "session_id": "root-session",
                 "message": {"content": [{"type": "text", "text": "working"}]}},
                {"type": "result", "subtype": "success", "session_id": "root-session",
                 "is_error": False, "result": "",
                 "structured_output": {"flag": "", "private_notes": ""}},
            ]

            class TimedStdout:
                index = 0

                async def readline(self):
                    if self.index >= len(events):
                        return b""
                    clock.at((1, 2, 10, 11)[self.index])
                    raw = json.dumps(events[self.index]).encode() + b"\n"
                    self.index += 1
                    return raw

            class FakeProcess:
                stdout = TimedStdout()
                returncode = 0

                async def wait(self):
                    return self.returncode

            async def progress(_code):
                return None

            await driver._read_stream(FakeProcess(), SimpleNamespace(configuration=configuration), progress)
            return ledger.finish("completed")

        result = asyncio.run(scenario())
        self.assertEqual(result["first_event_ms"], 1_000)
        self.assertEqual(result["retry_ms"], 8_000)
        self.assertEqual(result["retry_count"], 1)
        self.assertTrue(result["timing_complete"])


if __name__ == "__main__":
    unittest.main()
