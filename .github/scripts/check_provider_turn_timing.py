"""Offline fake-clock and exchange-contract checks for private turn timing."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.provider_timing import ProviderTurnTiming  # noqa: E402
from ctf_agent.solver_exchange import ExchangeError, _validate_event  # noqa: E402
from ctf_agent.solver_worker import AppServerFailure, CodexAppServer, EXCHANGE_PROTOCOL  # noqa: E402


class Clock:
    def __init__(self) -> None:
        self.ns = 0

    def __call__(self) -> int:
        return self.ns

    def at(self, seconds: int) -> None:
        self.ns = seconds * 1_000_000_000


class ProviderTimingTests(unittest.TestCase):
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
        self.assertEqual(snapshot["await_first_event_ms"], 5_000)
        self.assertEqual(snapshot["tool_ms"], 8_000)
        self.assertEqual(snapshot["retry_ms"], 18_000)
        self.assertEqual(snapshot["provider_gap_ms"], 15_000)
        self.assertEqual(snapshot["max_provider_gap_ms"], 7_000)
        self.assertEqual(snapshot["unattributed_ms"], 0)
        self.assertEqual(snapshot["event_count"], 3)
        self.assertEqual(snapshot["retry_count"], 1)
        self.assertTrue(snapshot["timing_complete"])
        self.assertNotIn(private_content, repr(snapshot))

    def test_unfinished_tool_is_unattributed_and_overlap_not_double_counted(self) -> None:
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
        self.assertEqual(result["unattributed_ms"], 8_000)
        self.assertEqual(result["unpaired_tool_count"], 1)
        self.assertFalse(result["timing_complete"])

    def test_no_event_and_rollback_clock_are_bounded(self) -> None:
        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(3)
        result = ledger.finish("cancelled")
        self.assertEqual(result["first_event_ms"], None)
        self.assertEqual(result["await_first_event_ms"], 3_000)
        self.assertEqual(result["event_count"], 0)

        clock = Clock()
        ledger = ProviderTurnTiming(clock)
        clock.at(2)
        ledger.provider_event()
        clock.at(1)
        result = ledger.finish("completed")
        self.assertEqual(result["total_ms"], 2_000)

    def test_tool_identity_overflow_is_conservatively_unattributed(self) -> None:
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
        self.assertEqual(result["unattributed_ms"], 8_000)
        self.assertTrue(result["tool_overflow"])
        self.assertFalse(result["timing_complete"])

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
        private_fields = ("prompt", "body", "token", "flag", "command", "output")
        bad_events = [{**event, field: "secret"} for field in private_fields]
        bad_events.append({**event, "total_ms": 3_000})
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


if __name__ == "__main__":
    unittest.main()
