"""Exercise retry timing against a real Codex notification turn, without a model."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent import solver_worker as worker  # noqa: E402


class ProviderRetryRecoveryTests(unittest.TestCase):
    def test_only_fresh_root_activity_ends_a_retry_wait(self) -> None:
        async def scenario(extra_notifications: list[dict], *, complete_after_heartbeats: bool = False) -> object:
            driver = worker.CodexAppServer(Path("/tmp/codex-home"), Path("/tmp/challenge"))
            heartbeats = 0

            async def thread(_manifest):
                return "root-thread"

            async def request(method, _params):
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(code):
                nonlocal heartbeats
                if code == "waiting_for_model":
                    heartbeats += 1
                    if complete_after_heartbeats and heartbeats == 6:
                        driver.notifications.put_nowait({
                            "method": "turn/completed",
                            "params": {
                                "threadId": "root-thread",
                                "turn": {"id": "turn-1", "status": "completed"},
                            },
                        })

            driver._thread = thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            driver.thread_agents["child-thread"] = "agent-1"
            driver.notifications.put_nowait({
                "method": "error",
                "params": {
                    "threadId": "root-thread", "turnId": "turn-1",
                    "error": {"code": "provider_error"}, "willRetry": True,
                },
            })
            for notification in extra_notifications:
                driver.notifications.put_nowait(notification)

            manifest = SimpleNamespace(
                configuration=SimpleNamespace(
                    model="gpt-6-sol", reasoning_effort="high", service_tier=None,
                ),
                job_mode="solve", network_enabled=True,
            )
            with (
                patch.object(worker, "MODEL_WAIT_HEARTBEAT_SECONDS", 0.02),
                patch.object(worker, "MAX_PROVIDER_RETRY_SECONDS", 0.06),
            ):
                return await asyncio.wait_for(
                    driver._turn(manifest, "fixture", None, asyncio.Event(), progress),
                    timeout=1.5,
                )

        def item(method: str, source: str | None, turn: str | None = "turn-1", item_type: str = "reasoning") -> dict:
            params = {"item": {"id": "reasoning-1", "type": item_type}}
            if source is not None:
                params["threadId"] = source
            if turn is not None:
                params["turnId"] = turn
            return {
                "method": method,
                "params": params,
            }

        # A newly started root item proves that the root turn left the retry
        # wait. Completion is issued only after six heartbeats, well beyond
        # the retry deadline, so scheduling delays cannot mask a stale guard.
        self.assertEqual(asyncio.run(scenario([
            item("item/started", "root-thread"),
        ], complete_after_heartbeats=True)), {})
        # Codex item notifications may omit turnId; the turn/start response
        # already established a nonempty current turn identifier.
        self.assertEqual(asyncio.run(scenario([
            item("item/started", "root-thread", None),
        ], complete_after_heartbeats=True)), {})

        # Metadata, child activity, an old completion, and a stale turn must
        # not cancel the bounded wait for a genuinely stalled root provider.
        for notifications in (
            [{"method": "account/rateLimits/updated", "params": {"rateLimits": {}}}],
            [item("item/started", "child-thread")],
            [item("item/completed", "root-thread")],
            [item("item/started", "root-thread", "old-turn")],
            [item("item/started", None)],
            [item("item/started", "root-thread", item_type="userMessage")],
        ):
            with self.subTest(notifications=notifications):
                with self.assertRaises(worker.AppServerFailure) as raised:
                    asyncio.run(scenario(notifications))
                self.assertEqual(raised.exception.payload["code"], "provider_error")


if __name__ == "__main__":
    unittest.main()
