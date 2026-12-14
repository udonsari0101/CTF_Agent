"""Offline regression for bounded, evidence-gated solve continuation."""

from __future__ import annotations

import asyncio
import json
import shlex
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent import solver_worker as worker  # noqa: E402
from ctf_agent.solver import ModelConfiguration  # noqa: E402
from ctf_agent.request_remote import record_request  # noqa: E402
from ctf_agent.solve_repeat import SolveRepeatObserver  # noqa: E402
from ctf_agent.solver_retry import RetryCheckpoint  # noqa: E402


class ProgressNudgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.challenge = Path(self.temporary.name)
        (self.challenge / "notes").mkdir()
        self.driver = object.__new__(worker.CodexAppServer)
        self.driver.codex_home = self.challenge / "home"
        self.driver.structured_discovery = False
        self.manifest = SimpleNamespace(
            configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
            remote_mode="none",
            remote="",
            retry_checkpoint=None,
            max_reasoning_available=False,
            ultra_escalation_mode="off",
        )
        self.progress_codes: list[str] = []

    async def _progress(self, code: str, **_details: object) -> None:
        self.progress_codes.append(code)

    def test_repeated_shell_result_only_changes_the_next_nudge(self) -> None:
        self.driver._solve_repeat_observer = SolveRepeatObserver()
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            if len(prompts) == 1:
                for index in range(3):
                    activity_id = f"command-{index}"
                    self.driver._solve_repeat_observer.started(activity_id, "cat missing")
                    self.driver._solve_repeat_observer.completed(activity_id, "not found", 1)
                return {}
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertNotIn("three times", prompts[0])
        self.assertIn("three times", prompts[1])
        self.assertFalse(self.driver._solve_repeat_observer.take_hint())

    def test_different_missing_routes_get_one_evidence_hint(self) -> None:
        observer = self.driver._solve_repeat_observer = SolveRepeatObserver()
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            if len(prompts) == 1:
                for index, route in enumerate(("/api/v1/items", "/v2/items", "/items/guess")):
                    activity_id = f"route-{index}"
                    observer.started(activity_id, f"curl https://example.invalid{route}")
                    observer.completed(
                        activity_id,
                        f"{route} 404 <title>404 Not Found</title>",
                        0,
                    )
                return {}
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertNotIn("route-family", prompts[0])
        self.assertIn("Different guessed URL strings", prompts[1])
        self.assertFalse(observer.take_route_hint())

    def test_ordinary_404_text_does_not_imply_missing_route(self) -> None:
        observer = SolveRepeatObserver()
        for index in range(3):
            activity_id = f"control-{index}"
            observer.started(activity_id, f"curl https://example.invalid/control/{index}")
            observer.completed(activity_id, "status=404 custom application state", 0)
        self.assertFalse(observer.take_route_hint())

    def test_browser_asset_404s_do_not_trigger_route_probe_advice(self) -> None:
        observer = SolveRepeatObserver()
        for index in range(3):
            activity_id = f"browser-{index}"
            observer.started(activity_id, "ctf-browser-act --steps tmp/flow.json https://example.invalid/")
            observer.completed(
                activity_id,
                '{"url":"https://example.invalid/favicon.ico","status":404,'
                '"body":"404 Not Found","content_type":"text/html"}',
                0,
            )
        self.assertFalse(observer.take_route_hint())

    def test_one_bounded_batch_of_missing_html_routes_is_visible(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("batch", "python tmp/check_routes.py")
        observer.completed(
            "batch",
            "\n".join(f"/api/guess/{index} 404 text/html" for index in range(3)),
            0,
        )
        self.assertTrue(observer.take_route_hint())

    def test_missing_route_hint_steers_a_long_codex_turn_once(self) -> None:
        async def run(reject_steer: bool) -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            steers: list[dict[str, object]] = []

            async def report_progress(_code: str) -> None:
                pass

            async def feed_route_misses() -> None:
                await asyncio.sleep(0.01)
                for index in range(3):
                    activity_id = f"route-{index}"
                    await driver._report_activity(
                        "started", "shell", "probe", command=f"curl /guess/{index}",
                        agent_id="root", activity_id=activity_id,
                    )
                    await driver._report_activity(
                        "completed", "shell", "probe",
                        output=f"/guess/{index} 404 Not Found", exit_code=0,
                        agent_id="root", activity_id=activity_id,
                    )

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(feed_route_misses())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                steers.append(params)
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": {
                        "id": "turn-1", "status": "completed",
                    }},
                })
                if reject_steer:
                    raise worker.AppServerFailure({"code": "unsupported_method"})
                return {"turnId": "turn-1"}

            driver.request = request
            manifest = SimpleNamespace(
                configuration=driver.configuration,
                network_enabled=True,
            )
            result = await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), report_progress),
                2,
            )
            self.assertEqual(result, {})
            self.assertEqual(len(steers), 1)
            self.assertIn("same default route miss", steers[0]["input"][0]["text"])
            self.assertEqual(driver._solve_repeat_observer.has_route_hint(), reject_steer)

        for reject_steer in (False, True):
            with self.subTest(reject_steer=reject_steer):
                asyncio.run(run(reject_steer))

    def test_credential_opportunity_requires_live_structure_and_bounded_calls(self) -> None:
        observer = SolveRepeatObserver()
        credential_response = "200 " + json.dumps({
            "content": json.dumps({
                "AccessKeyId": "ASIAEXAMPLE123456",
                "SecretAccessKey": "example-secret-value",
                "Token": "(truncated)",
            }),
            "status_code": 200,
        })
        observer.started("docs", "cat docs/example.json")
        observer.completed("docs", credential_response, 0)
        for index in range(3):
            activity_id = f"before-{index}"
            observer.started(activity_id, f"curl http://example.invalid/before/{index}")
            observer.completed(activity_id, "HTTP 200 ordinary content", 0)
        self.assertFalse(observer.has_credential_hint())

        observer.started("live", "python -c 'import requests; requests.get(\"http://example.invalid/role\")'")
        observer.completed("live", credential_response, 0)
        for index in range(2):
            activity_id = f"after-{index}"
            observer.started(activity_id, f"curl http://example.invalid/guess/{index}")
            observer.completed(activity_id, "HTTP 200 ordinary content", 0)
        self.assertFalse(observer.has_credential_hint())
        observer.started("after-2", "curl http://example.invalid/guess/2")
        observer.completed("after-2", "HTTP 200 ordinary content", 0)
        self.assertTrue(observer.has_credential_hint())
        self.assertTrue(observer.take_credential_hint())
        self.assertFalse(observer.take_credential_hint())

    def test_credential_opportunity_in_second_json_document(self) -> None:
        observer = SolveRepeatObserver()
        response = (
            "HTTP 200\n"
            + json.dumps({"Code": "Success", "InstanceProfileId": "profile-example"})
            + "\n"
            + json.dumps({
                "AccessKeyId": "ASIAEXAMPLE123456",
                "SecretAccessKey": "example-secret-value",
            })
        )
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", response, 0)
        for index in range(3):
            observer.started(str(index), f"curl http://example.invalid/guess/{index}")
            observer.completed(str(index), "HTTP 200", 0)
        self.assertTrue(observer.has_credential_hint())

    def test_second_credential_checkpoint_requires_six_later_root_network_results(self) -> None:
        def observed() -> SolveRepeatObserver:
            observer = SolveRepeatObserver()
            observer.started("live", "curl http://example.invalid/role")
            observer.completed("live", json.dumps({
                "access_token": "example-access-token-123456",
            }), 0)
            for index in range(3):
                observer.started(f"early-{index}", f"curl http://example.invalid/early/{index}")
                observer.completed(f"early-{index}", "HTTP 200", 0)
            self.assertTrue(observer.has_credential_hint())
            return observer

        observer = observed()
        # A next-turn prompt consumes the first hint but is not a same-turn
        # app-server acknowledgement.
        self.assertTrue(observer.take_credential_hint())
        for index in range(6):
            observer.started(f"later-{index}", f"curl http://example.invalid/later/{index}")
            observer.completed(f"later-{index}", "HTTP 200", 0)
        self.assertFalse(observer.has_credential_followup())

        observer = observed()
        self.assertTrue(observer.acknowledge_credential_steer())
        observer.started("local", "cat /tmp/notes")
        observer.completed("local", "HTTP 200", 0)
        observer.started("child-like", "curl http://example.invalid/child")
        # An unpaired completion cannot advance the count.
        observer.completed("unpaired", "HTTP 200", 0)
        for index in range(5):
            observer.started(f"later-{index}", f"curl http://example.invalid/later/{index}")
            observer.completed(f"later-{index}", "HTTP 200", 0)
            self.assertFalse(observer.has_credential_followup())
        observer.started("later-5", "curl http://example.invalid/later/5")
        observer.completed("later-5", "", 0)
        self.assertTrue(observer.has_credential_followup())
        self.assertTrue(observer.take_credential_followup())
        self.assertFalse(observer.take_credential_followup())

        observer = observed()
        self.assertTrue(observer.acknowledge_credential_steer())
        for index in range(5):
            observer.started(f"later-{index}", f"curl http://example.invalid/later/{index}")
            observer.completed(f"later-{index}", "HTTP 200", 0)
        observer.end_credential_turn()
        observer.started("next-turn", "curl http://example.invalid/next")
        observer.completed("next-turn", "HTTP 200", 0)
        self.assertFalse(observer.has_credential_followup())

    def test_second_credential_checkpoint_clears_on_provenance_linked_use(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "access_token": "example-access-token-123456",
        }), 0)
        for index in range(3):
            observer.started(f"early-{index}", f"curl http://example.invalid/early/{index}")
            observer.completed(f"early-{index}", "HTTP 200", 0)
        self.assertTrue(observer.acknowledge_credential_steer())
        for index in range(5):
            observer.started(f"later-{index}", f"curl http://example.invalid/later/{index}")
            observer.completed(f"later-{index}", "HTTP 200", 0)
        observer.started(
            "auth", "curl -H 'Authorization: Bearer example-access-token-123456' "
            "http://example.invalid/known",
        )
        observer.completed("auth", "", 0)
        self.assertFalse(observer.has_credential_opportunity())
        self.assertFalse(observer.has_credential_followup())

    def test_second_credential_checkpoint_ignores_local_url_prints(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "access_token": "example-access-token-123456",
        }), 0)
        for index in range(3):
            observer.started(f"early-{index}", f"curl http://example.invalid/early/{index}")
            observer.completed(f"early-{index}", "HTTP 200", 0)
        self.assertTrue(observer.acknowledge_credential_steer())
        for index in range(6):
            activity_id = f"print-{index}"
            observer.started(activity_id, f"printf 'http://example.invalid/{index}\\n'")
            observer.completed(activity_id, f"http://example.invalid/{index}", 0)
        self.assertFalse(observer.has_credential_followup())
        for index in range(6):
            activity_id = f"network-{index}"
            observer.started(activity_id, f"curl http://example.invalid/{index}")
            observer.completed(activity_id, "HTTP 200", 0)
        self.assertTrue(observer.has_credential_followup())

    def test_second_credential_checkpoint_counts_trusted_wrapped_python_network_calls(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "access_token": "example-access-token-123456",
        }), 0)
        for index in range(3):
            observer.started(f"early-{index}", f"curl http://example.invalid/early/{index}")
            observer.completed(f"early-{index}", "HTTP 200", 0)
        self.assertTrue(observer.acknowledge_credential_steer())

        def wrapped(script: str) -> str:
            return "/usr/local/libexec/ctf-command/bash -lc " + shlex.quote(script)

        for index in range(6):
            activity_id = f"print-{index}"
            observer.started(activity_id, wrapped(
                f"printf 'http://example.invalid/{index}\\n'",
            ))
            observer.completed(activity_id, f"http://example.invalid/{index}", 0)
        self.assertFalse(observer.has_credential_followup())

        scripts = [
            "curl http://example.invalid/known",
            "python3 -c 'import requests; requests.get(\"http://example.invalid/known\")'",
            "python3 -c 'import requests; requests.post(\"http://example.invalid/known\")'",
            "python3 - <<'PY'\nimport httpx\nhttpx.request('GET', 'http://example.invalid/known')\nPY",
            "python3 - <<'PY'\nimport urllib.request\nurllib.request.urlopen('http://example.invalid/known')\nPY",
            "python3 -c 'import httpx\nhttpx.get(\"http://example.invalid/known\")'",
        ]
        for index, script in enumerate(scripts):
            activity_id = f"network-{index}"
            observer.started(activity_id, wrapped(script))
            observer.completed(activity_id, "HTTP 200", 0)
            self.assertEqual(observer.has_credential_followup(), index == 5)

    def test_second_credential_classifier_never_fails_job_on_pathological_python(self) -> None:
        observer = SolveRepeatObserver()
        script = "python3 -c " + shlex.quote("+" * 10_000 + "1")
        command = "/usr/local/libexec/ctf-command/bash -lc " + shlex.quote(script)
        observer.started("pathological", command)
        observer.completed("pathological", "HTTP 200", 0)
        self.assertFalse(observer.has_credential_followup())

    def test_credential_opportunity_ignores_weak_text_and_auth_use(self) -> None:
        for response in (
            "AccessKeyId=example SecretAccessKey=example",
            json.dumps({"Token": "short"}),
            "200 " + json.dumps({"content": json.dumps({
                "client_id": "client-example", "client_secret": "secret-example",
            })}) + (" " * 65536),
        ):
            observer = SolveRepeatObserver()
            observer.started("live", "curl http://example.invalid/role")
            observer.completed("live", response, 0)
            for index in range(3):
                observer.started(str(index), f"curl http://example.invalid/{index}")
                observer.completed(str(index), "HTTP 200", 0)
            self.assertFalse(observer.has_credential_hint())

        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "access_token": "example-access-token-123456",
        }), 0)
        observer.started("auth", "curl -H 'Authorization: Bearer example-access-token-123456' http://example.invalid/known")
        observer.completed("auth", "HTTP 200", 0)
        for index in range(3):
            observer.started(str(index), f"curl http://example.invalid/{index}")
            observer.completed(str(index), "HTTP 200", 0)
        self.assertFalse(observer.has_credential_hint())

    def test_silent_or_large_authenticated_result_clears_credential_opportunity(self) -> None:
        for auth_output in ("", "X" * (1024 * 1024 + 1)):
            with self.subTest(output_length=len(auth_output)):
                observer = SolveRepeatObserver()
                observer.started("live", "curl http://example.invalid/role")
                observer.completed("live", json.dumps({
                    "access_token": "example-access-token-123456",
                }), 0)
                observer.started(
                    "auth",
                    "curl -H 'Authorization: Bearer example-access-token-123456' http://example.invalid/known",
                )
                observer.completed("auth", auth_output, 0)
                for index in range(3):
                    observer.started(str(index), f"curl http://example.invalid/{index}")
                    observer.completed(str(index), "HTTP 200", 0)
                self.assertFalse(observer.has_credential_hint())

    def test_unrelated_authorization_header_does_not_consume_credential_opportunity(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "AccessKeyId": "ASIAEXAMPLE123456",
            "SecretAccessKey": "example-secret-value",
            "Token": "(truncated)",
        }), 0)
        # A metadata probe may contain one copied secret in a header while
        # still lacking the paired key ID required to use those credentials.
        observer.started("metadata", "curl -H 'Authorization: example-secret-value' http://example.invalid/latest/meta-data/")
        observer.completed("metadata", json.dumps({"Code": "Success", "InstanceProfileId": "profile-example"}), 0)
        self.assertTrue(observer.has_credential_opportunity())
        for index in range(2):
            observer.started(str(index), f"curl http://example.invalid/guess/{index}")
            observer.completed(str(index), "HTTP 200 ordinary content", 0)
        self.assertTrue(observer.has_credential_hint())

    def test_paired_credential_use_requires_both_observed_values(self) -> None:
        observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "AccessKeyId": "ASIAEXAMPLE123456",
            "SecretAccessKey": "example-secret-value",
        }), 0)
        observer.started(
            "auth",
            "python -c 'import requests; access="
            "ASIAEXAMPLE123456; secret=example-secret-value; "
            "requests.post(\"http://example.invalid/known\", "
            "headers={\"Authorization\": \"signed\"})'",
        )
        observer.completed("auth", "", 0)
        self.assertFalse(observer.has_credential_opportunity())
        for index in range(3):
            observer.started(str(index), f"curl http://example.invalid/guess/{index}")
            observer.completed(str(index), "HTTP 200 ordinary content", 0)
        self.assertFalse(observer.has_credential_hint())

    def test_credential_opportunity_steers_once_without_secret_and_falls_back(self) -> None:
        async def run(reject_steer: bool) -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            steers: list[dict[str, object]] = []

            async def report_progress(_code: str) -> None:
                pass

            async def feed() -> None:
                await asyncio.sleep(0.01)
                events = [(
                    "live",
                    "curl http://example.invalid/role",
                    json.dumps({"api_key": "example-key-long-enough"}),
                )]
                events.extend(
                    (f"guess-{index}", f"curl http://example.invalid/guess/{index}", "HTTP 200")
                    for index in range(3)
                )
                for activity_id, command, output in events:
                    await driver._report_activity(
                        "started", "shell", "probe", command=command,
                        agent_id="root", activity_id=activity_id,
                    )
                    await driver._report_activity(
                        "completed", "shell", "probe", output=output,
                        exit_code=0, agent_id="root", activity_id=activity_id,
                    )

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(feed())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                steers.append(params)
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": {
                        "id": "turn-1", "status": "completed",
                    }},
                })
                if reject_steer:
                    raise worker.AppServerFailure({"code": "unsupported_method"})
                return {"turnId": "turn-1"}

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            result = await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), report_progress), 2,
            )
            self.assertEqual(result, {})
            self.assertEqual(len(steers), 1)
            hint = steers[0]["input"][0]["text"]
            self.assertIn("read-only authenticated request", hint)
            self.assertNotIn("example-key-long-enough", hint)
            self.assertEqual(driver._solve_repeat_observer.has_credential_hint(), reject_steer)

        for reject_steer in (False, True):
            with self.subTest(reject_steer=reject_steer):
                asyncio.run(run(reject_steer))

    def test_credential_steer_runs_between_busy_notifications_and_records_delivery(self) -> None:
        async def run(steer_result: object) -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            timing_rows: list[dict[str, object]] = []
            driver.timing_reporter = lambda **details: timing_rows.append(details)
            steers: list[dict[str, object]] = []

            async def feed() -> None:
                await asyncio.sleep(0.01)
                events = [("live", "curl http://example.invalid/role", json.dumps({
                    "api_key": "example-key-long-enough",
                }))]
                events.extend(
                    (f"guess-{index}", f"curl http://example.invalid/guess/{index}", "HTTP 200")
                    for index in range(3)
                )
                for activity_id, command, output in events:
                    await driver._report_activity(
                        "started", "shell", "probe", command=command,
                        agent_id="root", activity_id=activity_id,
                    )
                    await driver._report_activity(
                        "completed", "shell", "probe", output=output,
                        exit_code=0, agent_id="root", activity_id=activity_id,
                    )
                # The queue remains nonempty until the terminal notification.
                # A steer that waits for an empty queue cannot run in this turn.
                for _ in range(20):
                    driver.notifications.put_nowait({
                        "method": "account/rateLimits/updated", "params": {},
                    })
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": {
                        "id": "turn-1", "status": "completed",
                    }},
                })

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(feed())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                steers.append(params)
                if isinstance(steer_result, Exception):
                    raise steer_result
                return steer_result

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            result = await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), self._progress), 2,
            )
            self.assertEqual(result, {})
            self.assertEqual(driver.notifications.qsize(), 0)
            self.assertEqual(len(steers), 1)
            self.assertEqual(steers[0]["expectedTurnId"], "turn-1")
            self.assertNotIn("example-key-long-enough", steers[0]["input"][0]["text"])
            self.assertEqual(len(timing_rows), 1)
            row = timing_rows[0]
            self.assertEqual(row["credential_detected"], 1)
            self.assertEqual(row["credential_hint_eligible"], 1)
            self.assertEqual(row["credential_steer_attempted"], 1)
            accepted = steer_result == {"turnId": "turn-1"}
            self.assertEqual(row["credential_steer_accepted"], int(accepted))
            self.assertEqual(row["credential_steer_rejected"], int(not accepted))
            self.assertEqual(driver._solve_repeat_observer.has_credential_hint(), not accepted)

        # The accepted mock verifies scheduler and response handling. A real
        # app-server may reject when a completion is already queued; that race
        # must leave the one-time advisory for the next provider turn.
        for steer_result in (
            {"turnId": "turn-1"},
            {"turnId": "old-turn"},
            worker.AppServerFailure({"code": "turn_not_active"}),
        ):
            with self.subTest(steer_result=steer_result):
                asyncio.run(run(steer_result))

    def test_credential_next_turn_advisory_records_turn_start_ack(self) -> None:
        async def run() -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            timing_rows: list[dict[str, object]] = []
            driver.timing_reporter = lambda **details: timing_rows.append(details)

            async def request(method: str, _params: dict[str, object], **_kwargs):
                self.assertEqual(method, "turn/start")
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": {
                        "id": "turn-1", "status": "completed",
                    }},
                })
                return {"turn": {"id": "turn-1"}}

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            await driver._turn(
                manifest, worker.CREDENTIAL_OPPORTUNITY_ADVISORY,
                None, asyncio.Event(), self._progress,
            )
            self.assertEqual(timing_rows[0]["credential_next_turn_accepted"], 1)
            self.assertEqual(timing_rows[0]["credential_steer_attempted"], 0)

        asyncio.run(run())

    def test_second_credential_steer_is_bounded_and_preserves_busy_queue(self) -> None:
        async def run(reject_second: bool, terminal_queued: bool) -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            timing_rows: list[dict[str, object]] = []
            driver.timing_reporter = lambda **details: timing_rows.append(details)
            steers: list[str] = []

            def finish() -> None:
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": {
                        "id": "turn-1", "status": "completed",
                    }},
                })

            async def network(activity_id: str, command: str, output: str) -> None:
                await driver._report_activity(
                    "started", "shell", "probe", command=command,
                    agent_id="root", activity_id=activity_id,
                )
                await driver._report_activity(
                    "completed", "shell", "probe", output=output,
                    exit_code=0, agent_id="root", activity_id=activity_id,
                )

            async def first_probes() -> None:
                await asyncio.sleep(0.01)
                await network("live", "curl http://example.invalid/role", json.dumps({
                    "api_key": "example-key-long-enough",
                }))
                for index in range(3):
                    await network(
                        f"early-{index}", f"curl http://example.invalid/early/{index}", "HTTP 200",
                    )

            async def later_probes() -> None:
                for index in range(6):
                    await network(
                        f"later-{index}", f"curl http://example.invalid/later/{index}", "HTTP 200",
                    )
                # Pending provider notifications must still all be consumed.
                for _ in range(20):
                    driver.notifications.put_nowait({
                        "method": "account/rateLimits/updated", "params": {},
                    })
                if terminal_queued:
                    finish()

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(first_probes())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                message = params["input"][0]["text"]
                steers.append(message)
                if len(steers) == 1:
                    self.assertEqual(message, worker.CREDENTIAL_OPPORTUNITY_ADVISORY)
                    asyncio.create_task(later_probes())
                    return {"turnId": "turn-1"}
                self.assertEqual(message, worker.CREDENTIAL_FOLLOWUP_ADVISORY)
                if not terminal_queued:
                    finish()
                if reject_second:
                    raise worker.AppServerFailure({"code": "turn_not_active"})
                return {"turnId": "turn-1"}

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), self._progress), 2,
            )
            self.assertEqual(steers, [
                worker.CREDENTIAL_OPPORTUNITY_ADVISORY,
                worker.CREDENTIAL_FOLLOWUP_ADVISORY,
            ])
            self.assertEqual(driver.notifications.qsize(), 0)
            self.assertNotIn("example-key-long-enough", steers[1])
            row = timing_rows[0]
            self.assertEqual(row["credential_followup_eligible"], 1)
            self.assertEqual(row["credential_followup_steer_attempted"], 1)
            self.assertEqual(row["credential_followup_steer_accepted"], int(not reject_second))
            self.assertEqual(row["credential_followup_steer_rejected"], int(reject_second))
            self.assertEqual(driver._solve_repeat_observer.has_credential_followup(), reject_second)

            if reject_second:
                # A terminal race rejects the steer, leaving a value-free
                # advisory for the next provider turn in the same thread.
                async def next_request(method: str, _params: dict[str, object], **_kwargs):
                    self.assertEqual(method, "turn/start")
                    finish()
                    return {"turn": {"id": "turn-1"}}

                driver.request = next_request
                await driver._turn(
                    manifest, worker.CREDENTIAL_FOLLOWUP_ADVISORY,
                    None, asyncio.Event(), self._progress,
                )
                self.assertEqual(timing_rows[1]["credential_followup_next_turn_accepted"], 1)
                self.assertFalse(driver._solve_repeat_observer.has_credential_followup())

        for reject_second, terminal_queued in ((False, False), (True, True)):
            with self.subTest(reject_second=reject_second, terminal_queued=terminal_queued):
                asyncio.run(run(reject_second, terminal_queued))

    def test_operator_same_turn_guidance_precedes_automatic_credential_advice(self) -> None:
        async def run() -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            order: list[str] = []
            record = SimpleNamespace(
                guidance_id="a" * 32, message="USER_PRIORITY_MARKER",
                requested_delivery="same_turn",
            )

            class Mailbox:
                pending = False

                def take_nowait_many(self):
                    return []

                def has_pending_same_turn(self, *, excluded=None):
                    return self.pending

                async def next(self, _cancelled, *, excluded=None):
                    while not self.pending:
                        await asyncio.sleep(0)
                    self.pending = False
                    return record

                def delivered(self, _record, _method):
                    pass

                def release(self, _record):
                    pass

            mailbox = Mailbox()
            driver.guidance_mailbox = mailbox

            async def feed() -> None:
                await asyncio.sleep(0.01)
                events = [("live", "curl http://example.invalid/role", json.dumps({
                    "api_key": "example-key-long-enough",
                }))]
                events.extend(
                    (str(index), f"curl http://example.invalid/guess/{index}", "HTTP 200")
                    for index in range(3)
                )
                for activity_id, command, output in events:
                    await driver._report_activity(
                        "started", "shell", "probe", command=command,
                        agent_id="root", activity_id=activity_id,
                    )
                    await driver._report_activity(
                        "completed", "shell", "probe", output=output,
                        exit_code=0, agent_id="root", activity_id=activity_id,
                    )
                mailbox.pending = True

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(feed())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                message = params["input"][0]["text"]
                order.append("user" if "USER_PRIORITY_MARKER" in message else "auto")
                if order[-1] == "auto":
                    driver.notifications.put_nowait({
                        "method": "turn/completed",
                        "params": {"threadId": "thread-1", "turn": {
                            "id": "turn-1", "status": "completed",
                        }},
                    })
                return {"turnId": "turn-1"}

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), self._progress), 2,
            )
            self.assertEqual(order, ["user", "auto"])

        asyncio.run(run())

    def test_operator_guidance_precedes_second_credential_checkpoint(self) -> None:
        async def run() -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            order: list[str] = []
            record = SimpleNamespace(
                guidance_id="b" * 32, message="USER_SECOND_PRIORITY_MARKER",
                requested_delivery="same_turn",
            )

            class Mailbox:
                pending = False
                taken = False

                def take_nowait_many(self):
                    return []

                def has_pending_same_turn(self, *, excluded=None):
                    return self.pending

                async def next(self, _cancelled, *, excluded=None):
                    while not self.pending or self.taken:
                        await asyncio.sleep(0)
                    self.taken = True
                    return record

                def delivered(self, _record, _method):
                    self.pending = False

                def release(self, _record):
                    self.taken = False

            mailbox = Mailbox()
            driver.guidance_mailbox = mailbox

            async def network(activity_id: str, command: str, output: str) -> None:
                await driver._report_activity(
                    "started", "shell", "probe", command=command,
                    agent_id="root", activity_id=activity_id,
                )
                await driver._report_activity(
                    "completed", "shell", "probe", output=output,
                    exit_code=0, agent_id="root", activity_id=activity_id,
                )

            async def initial() -> None:
                await asyncio.sleep(0.01)
                await network("live", "curl http://example.invalid/role", json.dumps({
                    "api_key": "example-key-long-enough",
                }))
                for index in range(3):
                    await network(
                        f"early-{index}", f"curl http://example.invalid/early/{index}", "HTTP 200",
                    )

            async def later() -> None:
                for index in range(6):
                    await network(
                        f"later-{index}", f"curl http://example.invalid/later/{index}", "HTTP 200",
                    )
                mailbox.pending = True

            async def request(method: str, params: dict[str, object], **_kwargs):
                if method == "turn/start":
                    asyncio.create_task(initial())
                    return {"turn": {"id": "turn-1"}}
                self.assertEqual(method, "turn/steer")
                message = params["input"][0]["text"]
                if message == worker.CREDENTIAL_OPPORTUNITY_ADVISORY:
                    order.append("first")
                    asyncio.create_task(later())
                elif "USER_SECOND_PRIORITY_MARKER" in message:
                    order.append("user")
                else:
                    self.assertEqual(message, worker.CREDENTIAL_FOLLOWUP_ADVISORY)
                    order.append("second")
                    driver.notifications.put_nowait({
                        "method": "turn/completed",
                        "params": {"threadId": "thread-1", "turn": {
                            "id": "turn-1", "status": "completed",
                        }},
                    })
                return {"turnId": "turn-1"}

            driver.request = request
            manifest = SimpleNamespace(configuration=driver.configuration, network_enabled=True)
            await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), self._progress), 2,
            )
            self.assertEqual(order, ["first", "user", "second"])

        asyncio.run(run())

    def test_credential_opportunity_rejected_steer_reaches_next_turn(self) -> None:
        observer = self.driver._solve_repeat_observer = SolveRepeatObserver()
        observer.started("live", "curl http://example.invalid/role")
        observer.completed("live", json.dumps({
            "client_id": "client-example", "client_secret": "secret-example",
        }), 0)
        for index in range(3):
            observer.started(str(index), f"curl http://example.invalid/guess/{index}")
            observer.completed(str(index), "HTTP 200", 0)
        self.assertTrue(observer.has_credential_hint())
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            return {} if len(prompts) == 1 else {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertNotIn("structured credential-like values", prompts[0])
        self.assertIn("structured credential-like values", prompts[1])
        self.assertFalse(observer.has_credential_hint())

    def test_child_shell_credentials_do_not_trigger_root_advisory(self) -> None:
        async def run() -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )
            driver.agent_nodes["child"] = {}
            await driver._report_activity(
                "started", "shell", "child probe",
                command="curl http://example.invalid/role",
                agent_id="child", activity_id="child-live",
            )
            await driver._report_activity(
                "completed", "shell", "child probe",
                output=json.dumps({
                    "client_id": "client-example",
                    "client_secret": "secret-example",
                }),
                exit_code=0, agent_id="child", activity_id="child-live",
            )
            for index in range(3):
                activity_id = f"root-{index}"
                await driver._report_activity(
                    "started", "shell", "root probe",
                    command=f"curl http://example.invalid/guess/{index}",
                    agent_id="root", activity_id=activity_id,
                )
                await driver._report_activity(
                    "completed", "shell", "root probe",
                    output="HTTP 200", exit_code=0,
                    agent_id="root", activity_id=activity_id,
                )
            self.assertFalse(driver._solve_repeat_observer.has_credential_hint())

        asyncio.run(run())

    def test_ultra_limits_concurrent_children_without_disabling_delegation(self) -> None:
        self.driver.command_prefix = ["codex"]
        self.driver.configuration = ModelConfiguration("codex", "gpt-6-sol", "ultra")
        with (
            patch.object(worker, "CODEX_ULTRA_MAX_SUBAGENTS", 2),
            patch.object(self.driver, "_uses_local_permissions", return_value=False),
        ):
            arguments = self.driver.command_arguments()
        self.assertIn("agents.max_concurrent_threads_per_session=2", arguments)
        self.assertEqual(arguments[arguments.index("multi_agent") - 1], "--enable")

        self.driver.configuration = ModelConfiguration("codex", "gpt-6-sol", "xhigh")
        with patch.object(self.driver, "_uses_local_permissions", return_value=False):
            arguments = self.driver.command_arguments()
        self.assertNotIn("agents.max_concurrent_threads_per_session=2", arguments)
        self.assertEqual(arguments[arguments.index("multi_agent") - 1], "--disable")

    def test_ultra_thread_start_uses_the_same_child_limit_as_launch(self) -> None:
        self.driver.thread_id = None
        self.driver.resume_thread_id = None
        self.driver.challenge = self.challenge
        self.driver.rate_limit_context = None
        self.manifest.configuration = ModelConfiguration("codex", "gpt-6-sol", "ultra")
        request = AsyncMock(return_value={"thread": {"id": "new-thread"}})
        with (
            patch.object(worker, "CODEX_ULTRA_MAX_SUBAGENTS", 2),
            patch.object(self.driver, "_provider_model", return_value="gpt-6-sol"),
            patch.object(self.driver, "_sandbox_parameters", return_value={}),
        ):
            self.driver.request = request
            self.assertEqual(asyncio.run(self.driver._thread(self.manifest)), "new-thread")
        params = request.await_args.args[1]
        self.assertEqual(params["config"]["agents"], {
            "enabled": True,
            "max_concurrent_threads_per_session": 2,
        })

    def test_subagent_setting_overrides_reasoning_effort_in_cli_and_thread(self) -> None:
        self.driver.command_prefix = ["codex"]
        self.driver.challenge = self.challenge
        self.driver.rate_limit_context = None
        for effort, enabled in (("low", True), ("medium", True), ("high", True),
                                ("xhigh", True), ("max", True), ("ultra", False)):
            with self.subTest(effort=effort, enabled=enabled):
                self.driver.configuration = ModelConfiguration("codex", "gpt-6-sol", effort)
                self.driver.subagents_enabled = enabled
                with patch.object(self.driver, "_uses_local_permissions", return_value=False):
                    arguments = self.driver.command_arguments()
                self.assertIn(f"agents.enabled={'true' if enabled else 'false'}", arguments)
                self.assertEqual(arguments[arguments.index("multi_agent") - 1],
                                 "--enable" if enabled else "--disable")

                self.driver.thread_id = None
                self.driver.resume_thread_id = None
                self.manifest.configuration = self.driver.configuration
                self.manifest.job_mode = "solve"
                self.manifest.subagents_enabled = enabled
                request = AsyncMock(return_value={"thread": {"id": "new-thread"}})
                self.driver.request = request
                with (patch.object(self.driver, "_provider_model", return_value="gpt-6-sol"),
                      patch.object(self.driver, "_sandbox_parameters", return_value={})):
                    self.assertEqual(asyncio.run(self.driver._thread(self.manifest)), "new-thread")
                params = request.await_args.args[1]
                self.assertEqual(params["config"]["features"]["multi_agent"], enabled)
                self.assertEqual(params["config"]["agents"]["enabled"], enabled)

    def test_subagent_events_are_only_accepted_when_enabled(self) -> None:
        self.manifest.job_mode = "solve"
        self.manifest.configuration = ModelConfiguration("codex", "gpt-6-sol", "xhigh")
        self.manifest.subagents_enabled = False
        self.driver.thread_id = "root-thread"
        item = {"type": "collabAgentToolCall", "senderThreadId": "root-thread",
                "receiverThreadIds": []}
        with self.assertRaises(worker.WorkerRefusal) as error:
            asyncio.run(self.driver._track_codex_agent_item(item, "root-thread", self.manifest))
        self.assertEqual(error.exception.error.code, "unexpected_multi_agent_tool")
        self.manifest.subagents_enabled = True
        asyncio.run(self.driver._track_codex_agent_item(item, "root-thread", self.manifest))

    def test_enabled_lower_effort_records_child_lifecycle_and_activity(self) -> None:
        async def run(effort: str) -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", effort),
                command_prefix=["codex"],
            )
            nodes: list[dict[str, object]] = []
            activities: list[dict[str, object]] = []

            async def report_node(**event: object) -> None:
                nodes.append(event)

            async def report_activity(**event: object) -> None:
                activities.append(event)

            async def start_thread(_manifest: object) -> str:
                driver.thread_id = "root-thread"
                return "root-thread"

            async def request(method: str, _params: object) -> dict[str, object]:
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(_code: str) -> None:
                pass

            driver.agent_reporter = report_node
            driver.activity_reporter = report_activity
            driver._thread = start_thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve",
                subagents_enabled=True, network_enabled=True,
            )
            child_thread = "child-thread"
            dispatch = {
                "id": "dispatch-1", "type": "collabAgentToolCall",
                "tool": "spawnAgent",
                "senderThreadId": "root-thread",
                "receiverThreadIds": [child_thread],
                "prompt": "Independently inspect the local fixture.",
            }
            child_started = {
                "id": "child-start", "type": "subAgentActivity",
                "agentThreadId": child_thread, "kind": "started",
            }
            child_completed = {
                "id": "child-done", "type": "subAgentActivity",
                "agentThreadId": child_thread, "kind": "completed",
            }
            command = {
                "id": "child-command", "type": "commandExecution",
                "command": "printf fixture", "aggregatedOutput": "fixture",
                "exitCode": 0,
            }
            orphan = {
                "id": "orphan-command", "type": "commandExecution",
                "command": "printf orphan", "aggregatedOutput": "orphan",
                "exitCode": 0,
            }
            for method, source, item in (
                ("item/started", "root-thread", dispatch),
                ("item/completed", "root-thread", dispatch),
                ("item/started", "root-thread", child_started),
                ("item/completed", "root-thread", child_started),
                ("item/completed", child_thread, orphan),
                ("item/started", child_thread, command),
                ("item/completed", child_thread, command),
                ("item/completed", child_thread, command),
                ("item/started", child_thread, command),
                ("item/completed", child_thread, command),
                ("item/started", "root-thread", child_completed),
                ("item/completed", "root-thread", child_completed),
            ):
                driver.notifications.put_nowait({
                    "method": method, "params": {"threadId": source, "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            self.assertEqual(
                await driver._turn(manifest, "offline fixture", None, asyncio.Event(), progress),
                {},
            )
            child_id = worker._provider_agent_id("codex", child_thread)
            self.assertIsNotNone(child_id)
            self.assertEqual([node["status"] for node in nodes], ["running", "completed"])
            self.assertTrue(all(node["agent_id"] == child_id for node in nodes))
            self.assertTrue(all(node["parent_id"] == "root" for node in nodes))
            self.assertEqual(driver.agent_nodes[child_id]["status"], "completed")
            child_shell = [event for event in activities
                           if event.get("agent_id") == child_id and event.get("tool") == "shell"]
            self.assertEqual(
                [event["phase"] for event in child_shell],
                ["completed", "started", "completed", "completed", "started", "completed"],
            )
            self.assertEqual(child_shell[-1]["output"], "fixture")
            self.assertEqual(getattr(driver, "_delegated_progress_count", 0), 1)
            self.assertTrue(driver._discovery_command_execution_seen)
            self.assertEqual(driver._solve_tool_count, 0)  # root-only evidence gates stay unchanged

            # A child remains known to the thread after the turn. Its later
            # activity cannot extend a new turn without a fresh root handoff.
            for method in ("item/started", "item/completed"):
                driver.notifications.put_nowait({
                    "method": method,
                    "params": {"threadId": child_thread, "item": {
                        "id": "late-command", "type": "commandExecution",
                        "command": "printf late", "aggregatedOutput": "late", "exitCode": 0,
                    }},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            await driver._turn(manifest, "next offline turn", None, asyncio.Event(), progress)
            self.assertEqual(getattr(driver, "_delegated_progress_count", 0), 1)

            # A fresh handoff in a later turn cannot count a replayed item ID.
            for method, source, item in (
                ("item/started", "root-thread", dispatch),
                ("item/started", child_thread, command),
                ("item/completed", child_thread, command),
            ):
                driver.notifications.put_nowait({
                    "method": method, "params": {"threadId": source, "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            await driver._turn(manifest, "third offline turn", None, asyncio.Event(), progress)
            self.assertEqual(getattr(driver, "_delegated_progress_count", 0), 1)

        for effort in ("medium", "xhigh"):
            with self.subTest(effort=effort):
                asyncio.run(run(effort))

    def test_spawn_receivers_on_completed_handoff_require_current_root_start(self) -> None:
        async def run(dispatch_turn: str, include_start: bool) -> int:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )

            async def report_node(**_event: object) -> None:
                pass

            async def start_thread(_manifest: object) -> str:
                driver.thread_id = "root-thread"
                return "root-thread"

            async def request(method: str, _params: object) -> dict[str, object]:
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(_code: str) -> None:
                pass

            driver.agent_reporter = report_node
            driver._thread = start_thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve",
                subagents_enabled=True, network_enabled=True,
            )
            started = {
                "id": "spawn-1", "type": "collabAgentToolCall",
                "tool": "spawnAgent",
                "senderThreadId": "root-thread", "receiverThreadIds": [],
            }
            completed = {**started, "receiverThreadIds": ["child-thread"]}
            command = {
                "id": "child-command", "type": "commandExecution",
                "command": "printf fixture", "aggregatedOutput": "fixture", "exitCode": 0,
            }
            events = (
                [("item/started", "root-thread", started)] if include_start else []
            ) + [
                ("item/completed", "root-thread", completed),
                ("item/started", "child-thread", command),
                ("item/completed", "child-thread", command),
            ]
            for method, source, item in events:
                driver.notifications.put_nowait({
                    "method": method,
                    "params": {"threadId": source, "turnId": dispatch_turn, "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            await driver._turn(manifest, "offline fixture", None, asyncio.Event(), progress)
            self.assertEqual(driver._solve_tool_count, 0)
            return driver._delegated_progress_count

        self.assertEqual(asyncio.run(run("turn-1", True)), 1)
        self.assertEqual(asyncio.run(run("old-turn", True)), 0)
        self.assertEqual(asyncio.run(run("turn-1", False)), 0)

    def test_v1_child_work_before_spawn_completion_counts_only_after_paired_handoff(self) -> None:
        async def run(*, paired: bool, complete_before_handoff: bool,
                      launcher_failed: bool = False,
                      child_turn: str = "turn-1",
                      known_child: bool = False,
                      cross_tool: str | None = None,
                      spawn_receiver: str = "child-thread",
                      stray_after_handoff: bool = False) -> int:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )

            async def start_thread(_manifest: object) -> str:
                driver.thread_id = "root-thread"
                return "root-thread"

            async def request(method: str, _params: object) -> dict[str, object]:
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(_code: str) -> None:
                pass

            async def report_node(**_event: object) -> None:
                pass

            driver.agent_reporter = report_node
            if known_child:
                driver.thread_agents["child-thread"] = worker._provider_agent_id(
                    "codex", "child-thread"
                )
            driver._thread = start_thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve",
                subagents_enabled=True, network_enabled=True,
            )
            started = {
                "id": "spawn-1", "type": "collabAgentToolCall",
                "tool": "spawnAgent",
                "senderThreadId": "root-thread", "receiverThreadIds": [],
            }
            completed = {**started, "receiverThreadIds": [spawn_receiver]}
            wait_item = {
                "id": "wait-1", "type": "collabAgentToolCall",
                "tool": cross_tool, "senderThreadId": "root-thread",
                "receiverThreadIds": ["child-thread"],
            }
            command = {
                "id": "child-command", "type": "commandExecution",
                "command": "printf fixture",
                "aggregatedOutput": (
                    "Failed to create unified exec process: test"
                    if launcher_failed else "fixture"
                ),
                "exitCode": -1 if launcher_failed else 0,
            }
            events = [("item/started", "root-thread", started)] if paired else []
            if stray_after_handoff:
                events.append(("item/completed", "root-thread", completed))
            events.append(("item/started", "child-thread", command))
            if complete_before_handoff:
                events.append(("item/completed", "child-thread", command))
            if cross_tool:
                events.extend((
                    ("item/started", "root-thread", wait_item),
                    ("item/completed", "root-thread", wait_item),
                ))
            if not stray_after_handoff:
                events.append(("item/completed", "root-thread", completed))
            if not complete_before_handoff:
                events.append(("item/completed", "child-thread", command))
            for method, source, item in events:
                driver.notifications.put_nowait({
                    "method": method,
                    "params": {"threadId": source, "turnId": (
                        child_turn if source == "child-thread" else "turn-1"
                    ), "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            await driver._turn(manifest, "offline fixture", None, asyncio.Event(), progress)
            self.assertEqual(driver._solve_tool_count, 0)
            return driver._delegated_progress_count

        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=True)), 1)
        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=False)), 1)
        self.assertEqual(asyncio.run(run(paired=False, complete_before_handoff=True)), 0)
        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=True,
                                         launcher_failed=True)), 0)
        # Child turns have their own IDs. A newly spawned unknown child may
        # legitimately differ from the root turn, while a previously known
        # child's old work must not be retrocredited to this handoff.
        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=True,
                                         child_turn="child-turn")), 1)
        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=True,
                                         child_turn="old-child-turn", known_child=True)), 0)
        self.assertEqual(asyncio.run(run(paired=True, complete_before_handoff=True,
                                         spawn_receiver="other-thread")), 0)
        for cross_tool in ("wait", "sendInput"):
            with self.subTest(cross_tool=cross_tool):
                self.assertEqual(asyncio.run(run(
                    paired=True, complete_before_handoff=True,
                    cross_tool=cross_tool, spawn_receiver="other-thread",
                )), 0)
        self.assertEqual(asyncio.run(run(
            paired=True, complete_before_handoff=True,
            spawn_receiver="other-thread", stray_after_handoff=True,
        )), 0)

    def test_current_root_subagent_started_activity_counts_child_work(self) -> None:
        async def run(activity_turn: str) -> int:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )

            async def report_node(**_event: object) -> None:
                pass

            async def start_thread(_manifest: object) -> str:
                driver.thread_id = "root-thread"
                return "root-thread"

            async def request(method: str, _params: object) -> dict[str, object]:
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(_code: str) -> None:
                pass

            driver.agent_reporter = report_node
            driver._thread = start_thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve",
                subagents_enabled=True, network_enabled=True,
            )
            started = {
                "id": "child-start", "type": "subAgentActivity",
                "agentThreadId": "child-thread", "kind": "started",
            }
            command = {
                "id": "child-command", "type": "commandExecution",
                "command": "printf fixture", "aggregatedOutput": "fixture", "exitCode": 0,
            }
            for method, source, item, turn_id in (
                ("item/started", "root-thread", started, activity_turn),
                ("item/completed", "root-thread", started, activity_turn),
                ("item/started", "child-thread", command, "child-turn"),
                ("item/completed", "child-thread", command, "child-turn"),
            ):
                driver.notifications.put_nowait({
                    "method": method,
                    "params": {"threadId": source, "turnId": turn_id, "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            await driver._turn(manifest, "offline fixture", None, asyncio.Event(), progress)
            self.assertEqual(driver._solve_tool_count, 0)
            return driver._delegated_progress_count

        self.assertEqual(asyncio.run(run("turn-1")), 1)
        self.assertEqual(asyncio.run(run("old-turn")), 0)

    def test_delegated_pending_and_seen_items_share_one_bound(self) -> None:
        async def run() -> None:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "high"),
                command_prefix=["codex"],
            )

            async def report_node(**_event: object) -> None:
                pass

            async def start_thread(_manifest: object) -> str:
                driver.thread_id = "root-thread"
                return "root-thread"

            async def request(method: str, _params: object) -> dict[str, object]:
                self.assertEqual(method, "turn/start")
                return {"turn": {"id": "turn-1"}}

            async def progress(_code: str) -> None:
                pass

            driver.agent_reporter = report_node
            driver._thread = start_thread
            driver.request = request
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve",
                subagents_enabled=True, network_enabled=True,
            )
            dispatch = {
                "id": "spawn-1", "type": "collabAgentToolCall",
                "tool": "spawnAgent",
                "senderThreadId": "root-thread", "receiverThreadIds": ["child-thread"],
            }
            commands = [
                {"id": f"command-{index}", "type": "commandExecution",
                 "command": "printf fixture", "aggregatedOutput": "fixture", "exitCode": 0}
                for index in range(3)
            ]
            events = [
                ("item/started", "root-thread", dispatch),
                ("item/started", "child-thread", commands[0]),
                ("item/started", "child-thread", commands[1]),
                ("item/completed", "child-thread", commands[0]),
                ("item/started", "child-thread", commands[2]),
                ("item/completed", "child-thread", commands[1]),
                ("item/completed", "child-thread", commands[2]),
            ]
            for method, source, item in events:
                driver.notifications.put_nowait({
                    "method": method, "params": {"threadId": source, "item": item},
                })
            driver.notifications.put_nowait({
                "method": "turn/completed",
                "params": {"threadId": "root-thread", "turn": {
                    "id": "turn-1", "status": "completed",
                }},
            })
            with patch.object(worker, "MAX_LIVE_ACTIVITY_EVENTS", 2):
                await driver._turn(manifest, "offline fixture", None, asyncio.Event(), progress)
            self.assertEqual(driver._delegated_progress_count, 2)
            self.assertLessEqual(
                len(driver._turn_delegated_tool_starts) + len(driver._delegated_progress_seen_ids),
                2,
            )

        asyncio.run(run())

    def test_refinement_disables_subagents_even_if_requested(self) -> None:
        self.assertFalse(worker._codex_subagents_enabled(
            ModelConfiguration("codex", "gpt-6-sol", "ultra"), True,
            job_mode="writeup_refine",
        ))

    def test_offline_remote_request_gets_one_same_session_review(self) -> None:
        self.manifest.remote_mode = "none"
        self.driver.thread_id = "existing-thread"
        self.driver.remote_request_reviewed = asyncio.Event()
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            if len(prompts) == 1:
                record_request("A local emulator lacks a device.", self.challenge)
                return {}
            self.assertTrue(self.driver.remote_request_reviewed.is_set())
            self.assertFalse((self.challenge / ".remote-request").exists())
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn, nudges=0)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(len(prompts), 2)
        self.assertIn("provisional", prompts[1])

    def test_supplied_endpoint_can_request_missing_companion_service(self) -> None:
        self.manifest.remote_mode = "endpoint"

        async def scenario() -> tuple[bool, str]:
            requested, cancelled, reviewed = asyncio.Event(), asyncio.Event(), asyncio.Event()
            reviewed.set()
            result: dict[str, object] = {}
            watcher = asyncio.create_task(worker._watch_remote_request(
                self.challenge / ".remote-request",
                requested, cancelled, result, reviewed,
                lambda: True,
            ))
            try:
                record_request("A second public service port is required.", self.challenge)
                await asyncio.wait_for(requested.wait(), 1)
                await watcher
                return cancelled.is_set(), str(result["note"])
            finally:
                watcher.cancel()

        self.assertEqual(
            asyncio.run(scenario()),
            (True, "A second public service port is required."),
        )

    def test_second_offline_remote_request_stops_the_watcher(self) -> None:
        async def scenario() -> tuple[bool, bool, str]:
            requested, cancelled, reviewed = asyncio.Event(), asyncio.Event(), asyncio.Event()
            result: dict[str, object] = {}
            request_path = self.challenge / ".remote-request"
            watcher = asyncio.create_task(worker._watch_remote_request(
                request_path, requested, cancelled, result, reviewed,
                lambda: worker._offline_remote_review_has_new_evidence(self.driver, self.challenge),
            ))
            try:
                record_request("First unverified request", self.challenge)
                await asyncio.sleep(0.06)
                self.assertFalse(requested.is_set())
                request_path.unlink()
                self.driver.remote_request_review_tool_count = 1
                self.driver.remote_request_review_notes = "previous note"
                self.driver._solve_tool_count = 3
                (self.challenge / "notes" / "NEXT.md").write_text(
                    "Verified local probe: checker reads a network-only key after the supplied files are exhausted.",
                    encoding="utf-8",
                )
                reviewed.set()
                record_request("Verified missing endpoint", self.challenge)
                await asyncio.wait_for(requested.wait(), 1)
                await watcher
                return requested.is_set(), cancelled.is_set(), result["note"]
            finally:
                watcher.cancel()

        self.assertEqual(
            asyncio.run(scenario()),
            (True, True, "Verified missing endpoint"),
        )

    def test_repeated_missing_device_request_without_new_test_keeps_solving(self) -> None:
        self.driver.remote_request_reviewed = asyncio.Event()
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            if len(prompts) <= 2:
                record_request("The local VM lacks /dev/example.", self.challenge)
                return {}
            self.assertFalse((self.challenge / ".remote-request").exists())
            return {"flag": "CTF{offline_verified}"}

        result, error = self._run(turn, nudges=0)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{offline_verified}")
        self.assertEqual(len(prompts), 3)
        self.assertIn("no new local test", prompts[2])

    def test_offline_remote_confirmation_requires_new_probe_and_notes(self) -> None:
        self.driver._solve_tool_count = 1
        self.driver.remote_request_review_tool_count = 1
        (self.challenge / "notes" / "NEXT.md").write_text("old finding", encoding="utf-8")
        self.driver.remote_request_review_notes = worker._solver_notes(self.challenge)
        self.assertFalse(worker._offline_remote_review_has_new_evidence(self.driver, self.challenge))
        self.driver._solve_tool_count = 3
        self.assertFalse(worker._offline_remote_review_has_new_evidence(self.driver, self.challenge))
        (self.challenge / "notes" / "NEXT.md").write_text(
            "The supplied verifier calls a documented network-only oracle; local parser test returned no key.",
            encoding="utf-8",
        )
        self.assertTrue(worker._offline_remote_review_has_new_evidence(self.driver, self.challenge))

    def test_offline_remote_confirmation_reaches_terminal_handoff(self) -> None:
        async def scenario() -> tuple[int, str]:
            self.manifest.remote_mode = "none"
            self.driver.remote_request_reviewed = asyncio.Event()
            requested, cancelled = asyncio.Event(), asyncio.Event()
            result: dict[str, object] = {}
            watcher = asyncio.create_task(worker._watch_remote_request(
                self.challenge / ".remote-request",
                requested, cancelled, result, self.driver.remote_request_reviewed,
            ))
            calls = 0

            async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
                nonlocal calls
                calls += 1
                record_request(f"Missing endpoint check {calls}", self.challenge)
                if calls == 1:
                    return {}
                await cancelled.wait()
                raise asyncio.CancelledError

            self.driver._turn = turn
            try:
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(self.driver.run_discovery(
                        self.manifest, self.challenge, cancelled, self._progress,
                    ), 2)
                self.assertTrue(requested.is_set())
                return calls, result["note"]
            finally:
                watcher.cancel()
                await asyncio.gather(watcher, return_exceptions=True)

        self.assertEqual(asyncio.run(scenario()), (2, "Missing endpoint check 2"))

    def _run(self, turn, *, nudges: int = 1, extra: int = 2) -> tuple[dict[str, str] | None, str | None]:
        self.driver._turn = turn
        with (
            patch.object(worker, "MAX_SOLVE_NUDGES", nudges),
            patch.object(worker, "MAX_PROGRESS_NUDGES", extra),
        ):
            try:
                result = asyncio.run(self.driver.run_discovery(
                    self.manifest, self.challenge, asyncio.Event(), self._progress,
                ))
            except worker.WorkerRefusal as exc:
                return None, exc.error.code
        return result, None

    def test_fresh_tool_result_and_notes_allow_one_extra_turn(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.driver._solve_tool_count += 1
                (self.challenge / "notes" / "ANALYSIS.md").write_text(
                    "The local parser returned a new, reproducible value.", encoding="utf-8",
                )
            return {"flag": "CTF{verified}"} if calls == 3 else {}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(calls, 3)

    def test_delegated_child_tool_and_notes_allow_one_bounded_extra_turn(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls >= 2:
                # The app-server event path is tested above. Exercise the
                # discovery policy with its separate, delegated progress count.
                self.driver._delegated_progress_count = getattr(
                    self.driver, "_delegated_progress_count", 0,
                ) + 1
                self.driver._discovery_command_execution_seen = True
                (self.challenge / "notes" / "ANALYSIS.md").write_text(
                    f"Delegated verification {calls} returned a new observation.",
                    encoding="utf-8",
                )
            return {}

        result, error = self._run(turn, nudges=1, extra=1)
        self.assertIsNone(result)
        self.assertEqual(error, "flag_not_submitted")
        self.assertEqual(calls, 3)  # one ordinary nudge + one earned extension

    def test_delegated_progress_only_is_not_classified_premature(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.driver._delegated_progress_count = getattr(
                    self.driver, "_delegated_progress_count", 0,
                ) + 1
                self.driver._discovery_command_execution_seen = True
                self.driver._last_turn_soft_outcome = "progress_only"
            return {}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(result)
        self.assertEqual(error, "flag_not_submitted")
        self.assertEqual(calls, 2)

    def test_no_extra_turn_for_model_only_or_unrecorded_tool_work(self) -> None:
        for activity in ("none", "notes_only", "tool_only"):
            with self.subTest(activity=activity):
                (self.challenge / "notes" / "ANALYSIS.md").unlink(missing_ok=True)
                calls = 0

                async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
                    nonlocal calls
                    calls += 1
                    if calls == 2 and activity == "notes_only":
                        (self.challenge / "notes" / "ANALYSIS.md").write_text(
                            "A new observation", encoding="utf-8",
                        )
                    if calls == 2 and activity == "tool_only":
                        self.driver._solve_tool_count += 1
                    return {}

                result, error = self._run(turn)
                self.assertIsNone(result)
                self.assertEqual(error, "flag_not_submitted")
                self.assertEqual(calls, 2)

    def test_repeated_progress_stops_at_finite_extra_cap(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            self.driver._solve_tool_count += 1
            (self.challenge / "notes" / "ANALYSIS.md").write_text(
                f"Experiment {calls}: new observed result.", encoding="utf-8",
            )
            return {}

        result, error = self._run(turn)
        self.assertIsNone(result)
        self.assertEqual(error, "flag_not_submitted")
        self.assertEqual(calls, 4)  # initial + one ordinary + two progress nudges

    def test_final_progress_only_after_prior_tool_is_resumable(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 1:
                self.driver._solve_tool_count += 1
                self.driver._discovery_command_execution_seen = True
                (self.challenge / "notes" / "ANALYSIS.md").write_text(
                    "The first command produced an observation.", encoding="utf-8",
                )
            else:
                self.driver._last_turn_soft_outcome = "progress_only"
            return {}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(result)
        self.assertEqual(calls, 2)
        self.assertEqual(error, "premature_progress_response")

    def test_rejected_candidate_does_not_mask_final_progress_classification(self) -> None:
        self.manifest.retry_checkpoint = RetryCheckpoint(
            revision=1, rejected_flags=("CTF{old}",), private_notes="",
            prior_writeup="",
        )
        candidate = self.challenge / ".flag-candidate"
        candidate.write_text("CTF{old}", encoding="utf-8")
        candidate.chmod(0o600)
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 1:
                self.driver._solve_tool_count += 1
                self.driver._discovery_command_execution_seen = True
                (self.challenge / "notes" / "ANALYSIS.md").write_text(
                    "The first command yielded an observation.", encoding="utf-8",
                )
            else:
                self.driver._last_turn_soft_outcome = "progress_only"
            return {}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(result)
        self.assertEqual(calls, 2)
        self.assertEqual(error, "premature_progress_response")

    def test_returned_rejected_flag_is_never_validated(self) -> None:
        self.manifest.retry_checkpoint = RetryCheckpoint(
            revision=1, rejected_flags=("CTF{old}",), private_notes="",
            prior_writeup="",
        )
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            return {"flag": "CTF{old}"}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(result)
        self.assertEqual(calls, 2)
        self.assertEqual(error, "flag_not_submitted")
        self.assertNotIn("validating_flag", self.progress_codes)

    def test_cancelled_progress_turn_is_not_provider_refusal(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.driver._last_turn_soft_outcome = "progress_only"
                cancelled.set()
            return {}

        with self.assertRaises(asyncio.CancelledError):
            self._run(turn, nudges=1, extra=0)
        self.assertEqual(calls, 2)

    def test_final_progress_only_after_same_turn_tool_is_solver_exhaustion(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.driver._solve_tool_count += 1
                self.driver._discovery_command_execution_seen = True
                self.driver._last_turn_soft_outcome = "progress_only"
            return {}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(result)
        self.assertEqual(calls, 2)
        self.assertEqual(error, "flag_not_submitted")

    def test_verified_handoff_wins_over_progress_only_marker(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {}
            self.driver._discovery_command_execution_seen = True
            self.driver._last_turn_soft_outcome = "progress_only"
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn, nudges=1, extra=0)
        self.assertIsNone(error)
        self.assertEqual(calls, 2)
        self.assertEqual(result["flag"], "CTF{verified}")

    def test_transient_provider_failure_resumes_once_in_same_thread(self) -> None:
        self.driver.thread_id = "existing-thread"
        prompts: list[str] = []

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            if len(prompts) == 1:
                self.driver._solve_tool_count += 1
                raise worker.AppServerFailure({"code": "provider_error"})
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn, nudges=0)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(len(prompts), 2)
        self.assertIn("existing session", prompts[1])
        self.assertEqual(self.progress_codes.count("provider_retrying"), 1)

    def test_verified_handoff_survives_failed_final_turn(self) -> None:
        self.driver.thread_id = "existing-thread"
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            candidate_path = self.challenge / ".flag-candidate"
            candidate_path.write_text("CTF{verified}", encoding="utf-8")
            candidate_path.chmod(0o600)
            (self.challenge / "notes" / "ANALYSIS.md").write_text(
                "The candidate was checked against the supplied artifact.", encoding="utf-8",
            )
            raise worker.AppServerFailure({"code": "provider_error"})

        result, error = self._run(turn, nudges=0)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertIn("supplied artifact", result["private_notes"])
        self.assertEqual(calls, 1)

    def test_transient_resume_is_bounded_and_requires_work(self) -> None:
        self.driver.thread_id = "existing-thread"
        for has_work in (False, True):
            with self.subTest(has_work=has_work):
                calls = 0

                async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
                    nonlocal calls
                    calls += 1
                    if has_work:
                        self.driver._solve_tool_count += 1
                    raise worker.AppServerFailure({"code": "provider_error"})

                self.driver._turn = turn
                with patch.object(worker, "MAX_SOLVE_NUDGES", 0):
                    with self.assertRaises(worker.AppServerFailure):
                        asyncio.run(self.driver.run_discovery(
                            self.manifest, self.challenge, asyncio.Event(), self._progress,
                        ))
                self.assertEqual(calls, 2 if has_work else 1)

    def test_quota_and_auth_failures_never_auto_resume(self) -> None:
        self.driver.thread_id = "existing-thread"
        for payload in (
            {"codexErrorInfo": "usageLimitExceeded"},
            {"code": "auth_required"},
            {"codexErrorInfo": "cyberPolicy"},
            {"code": "provider_error", "retryable": False},
        ):
            with self.subTest(payload=payload):
                calls = 0

                async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
                    nonlocal calls
                    calls += 1
                    self.driver._solve_tool_count += 1
                    raise worker.AppServerFailure(payload)

                self.driver._turn = turn
                with patch.object(worker, "MAX_SOLVE_NUDGES", 0):
                    with self.assertRaises(worker.AppServerFailure):
                        asyncio.run(self.driver.run_discovery(
                            self.manifest, self.challenge, asyncio.Event(), self._progress,
                        ))
                self.assertEqual(calls, 1)

    def test_explicit_unlimited_setting_keeps_existing_behavior(self) -> None:
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            return {"flag": "CTF{verified}"} if calls == 5 else {}

        result, error = self._run(turn, nudges=0)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(calls, 5)

    def test_turn_count_alone_does_not_authorize_max_reasoning(self) -> None:
        self.manifest.max_reasoning_available = True
        (self.challenge / "notes" / "NEXT.md").write_text(
            "Need to inspect the available material.\nMAX_REQUIRED\n", encoding="utf-8",
        )
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            return {}

        result, error = self._run(turn)
        self.assertIsNone(result)
        self.assertEqual(error, "flag_not_submitted")
        self.assertEqual(calls, 2)
        self.assertNotIn("reasoning_escalated", self.progress_codes)
        self.assertIn("MAX_REQUIRED", (self.challenge / "notes" / "NEXT.md").read_text())

    def test_completed_tool_still_allows_documented_max_request(self) -> None:
        @dataclass(frozen=True)
        class Manifest:
            configuration: ModelConfiguration
            remote_mode: str = "none"
            remote: str = ""
            retry_checkpoint: object = None
            max_reasoning_available: bool = True
            ultra_escalation_mode: str = "off"

        self.manifest = Manifest(ModelConfiguration("codex", "gpt-6-sol", "high"))
        efforts: list[str] = []

        async def turn(manifest, _prompt, _schema, _cancelled, _progress):
            efforts.append(manifest.configuration.reasoning_effort)
            if len(efforts) == 1:
                self.driver._solve_tool_count += 1
                (self.challenge / "notes" / "NEXT.md").write_text(
                    "The parser returned a reproducible mismatch; next test a wider search.\n"
                    "MAX_REQUIRED\n", encoding="utf-8",
                )
                return {}
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(efforts, ["high", "max"])
        self.assertEqual(self.progress_codes.count("reasoning_escalated"), 1)
        self.assertNotIn("MAX_REQUIRED", (self.challenge / "notes" / "NEXT.md").read_text())

    def test_long_valid_next_note_does_not_break_max_request(self) -> None:
        @dataclass(frozen=True)
        class Manifest:
            configuration: ModelConfiguration
            remote_mode: str = "none"
            remote: str = ""
            retry_checkpoint: object = None
            max_reasoning_available: bool = True
            ultra_escalation_mode: str = "off"

        self.manifest = Manifest(ModelConfiguration("codex", "gpt-6-sol", "high"))
        efforts: list[str] = []

        async def turn(manifest, _prompt, _schema, _cancelled, _progress):
            efforts.append(manifest.configuration.reasoning_effort)
            if len(efforts) == 1:
                self.driver._solve_tool_count += 1
                (self.challenge / "notes" / "NEXT.md").write_text(
                    ("Verified negative control and next experiment.\n" * 500)
                    + "MAX_REQUIRED\n",
                    encoding="utf-8",
                )
                return {}
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(efforts, ["high", "max"])
        self.assertEqual(self.progress_codes.count("reasoning_escalated"), 1)
        self.assertNotIn("MAX_REQUIRED", (self.challenge / "notes" / "NEXT.md").read_text())

    def test_unconsumed_max_marker_does_not_skip_final_turn_accounting(self) -> None:
        self.manifest.max_reasoning_available = True
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 1:
                self.driver._solve_tool_count += 1
                self.driver._discovery_command_execution_seen = True
            else:
                (self.challenge / "notes" / "NEXT.md").write_text(
                    "Verified blocker; next test a different control.\nMAX_REQUIRED\n",
                    encoding="utf-8",
                )
                self.driver._last_turn_soft_outcome = "progress_only"
            return {}

        with patch.object(worker, "_consume_max_reasoning_request", return_value=False) as consume:
            result, error = self._run(turn, nudges=1, extra=0)
        consume.assert_called_once()
        self.assertIsNone(result)
        self.assertEqual(calls, 2)
        self.assertEqual(error, "premature_progress_response")
        self.assertNotIn("reasoning_escalated", self.progress_codes)

    def _max_request_in_final_answer(self, *, tool: bool, note: str | None):
        """One flag-less turn whose own message, not NEXT.md, carries the marker."""

        @dataclass(frozen=True)
        class Manifest:
            configuration: ModelConfiguration
            remote_mode: str = "none"
            remote: str = ""
            retry_checkpoint: object = None
            max_reasoning_available: bool = True
            ultra_escalation_mode: str = "off"

        self.manifest = Manifest(ModelConfiguration("codex", "gpt-6-sol", "xhigh"))
        efforts: list[str] = []
        prompts: list[str] = []

        async def turn(manifest, prompt, _schema, _cancelled, _progress):
            efforts.append(manifest.configuration.reasoning_effort)
            prompts.append(prompt)
            if len(efforts) == 1:
                if tool:
                    self.driver._solve_tool_count += 1
                if note is not None:
                    (self.challenge / "notes" / "NEXT.md").write_text(note, encoding="utf-8")
                # What the real _turn records for a root message carrying the marker.
                self.driver._last_turn_max_requested = True
                return {}
            return {"flag": "CTF{verified}"}

        result, error = self._run(turn)
        return result, error, efforts, prompts

    def test_final_answer_marker_requests_max_after_documented_blocker(self) -> None:
        note = "Blocker: no observed consumer for the staged file.\nNext: compare one render.\n"
        result, error, efforts, prompts = self._max_request_in_final_answer(tool=True, note=note)
        self.assertIsNone(error)
        self.assertEqual(result["flag"], "CTF{verified}")
        self.assertEqual(efforts, ["xhigh", "max"])
        self.assertEqual(self.progress_codes.count("reasoning_escalated"), 1)
        self.assertIn("worker accepted the documented MAX_REQUIRED request", prompts[1])
        # Nothing was in the file to consume, and the documented blocker is kept.
        self.assertEqual((self.challenge / "notes" / "NEXT.md").read_text(encoding="utf-8"), note)

    def test_final_answer_marker_needs_tool_evidence_and_a_documented_blocker(self) -> None:
        for tool, note in (
            (False, "Blocker and next experiment.\n"),
            (True, None),
            (True, " \n"),
            (True, "MAX_REQUIRED\n"),
        ):
            with self.subTest(tool=tool, note=note):
                self.progress_codes.clear()
                (self.challenge / "notes" / "NEXT.md").unlink(missing_ok=True)
                self.driver._solve_tool_count = 0
                _result, _error, efforts, _prompts = self._max_request_in_final_answer(
                    tool=tool, note=note,
                )
                self.assertEqual(efforts, ["xhigh", "xhigh"])
                self.assertNotIn("reasoning_escalated", self.progress_codes)

    def test_fenced_marker_in_next_note_is_quoted_evidence_not_a_request(self) -> None:
        path = self.challenge / "notes" / "NEXT.md"
        path.write_text(
            "Observed tool output:\n```text\nMAX_REQUIRED\n```\n"
            "Next experiment: compare the control response.\n",
            encoding="utf-8",
        )
        self.assertFalse(worker._max_reasoning_requested(self.challenge))
        self.assertFalse(worker._consume_max_reasoning_request(self.challenge))
        path.write_text(
            path.read_text(encoding="utf-8") + "MAX_REQUIRED\n", encoding="utf-8"
        )
        self.assertTrue(worker._max_reasoning_requested(self.challenge))
        self.assertTrue(worker._consume_max_reasoning_request(self.challenge))
        self.assertEqual(path.read_text(encoding="utf-8").count("MAX_REQUIRED"), 1)

    def test_final_answer_marker_is_not_carried_into_a_later_turn(self) -> None:
        self.manifest.max_reasoning_available = True
        calls = 0

        async def turn(_manifest, _prompt, _schema, _cancelled, _progress):
            nonlocal calls
            calls += 1
            if calls == 1:
                # Requested before any tool ran: not eligible in this turn.
                (self.challenge / "notes" / "NEXT.md").write_text("Blocker.\n", encoding="utf-8")
                self.driver._last_turn_max_requested = True
            elif calls == 2:
                self.driver._solve_tool_count += 1
            return {}

        result, error = self._run(turn)
        self.assertIsNone(result)
        self.assertEqual(error, "flag_not_submitted")
        self.assertNotIn("reasoning_escalated", self.progress_codes)

    def _turn_max_request(self, messages=(), *, final_items=None) -> bool:
        """Drive the real Codex _turn with agent messages; return the recorded request."""

        async def run() -> bool:
            driver = worker.CodexAppServer(
                self.challenge, self.challenge,
                ModelConfiguration("codex", "gpt-6-sol", "xhigh"),
                command_prefix=["codex"],
            )
            driver._thread = AsyncMock(return_value="thread-1")
            driver._sandbox_parameters = lambda *_args, **_kwargs: {}
            driver._last_turn_max_requested = True  # stale value from an earlier turn
            driver.thread_agents["child-thread"] = "child"
            driver.agent_nodes["child"] = {}

            async def progress(_code: str) -> None:
                pass

            async def complete() -> None:
                await asyncio.sleep(0.01)
                for index, (source, text) in enumerate(messages):
                    driver.notifications.put_nowait({
                        "method": "item/completed",
                        "params": {"threadId": source, "item": {
                            "id": f"message-{index}", "type": "agentMessage", "text": text,
                        }},
                    })
                turn = {"id": "turn-1", "status": "completed"}
                if final_items is not None:
                    turn["items"] = final_items
                driver.notifications.put_nowait({
                    "method": "turn/completed",
                    "params": {"threadId": "thread-1", "turn": turn},
                })

            async def request(method: str, _params: dict[str, object], **_kwargs):
                self.assertEqual(method, "turn/start")
                asyncio.create_task(complete())
                return {"turn": {"id": "turn-1"}}

            driver.request = request
            manifest = SimpleNamespace(
                configuration=driver.configuration, job_mode="solve", network_enabled=True,
            )
            result = await asyncio.wait_for(
                driver._turn(manifest, "solve", None, asyncio.Event(), progress), 2,
            )
            self.assertEqual(result, {})
            return driver._last_turn_max_requested

        return asyncio.run(run())

    def test_turn_records_only_a_standalone_marker_line(self) -> None:
        for text, expected in (
            ("MAX_REQUIRED", True),
            ("The blocker is recorded in notes/NEXT.md.\n\nMAX_REQUIRED\n", True),
            ("  MAX_REQUIRED  \nI will continue after the worker accepts it.", True),
            ("I have not used MAX_REQUIRED because one test remains.", False),
            ("`MAX_REQUIRED`", False),
            ("- MAX_REQUIRED", False),
            ("Quoted output:\n```text\nMAX_REQUIRED\n```", False),
            ("Quoted output:\n~~~text\nMAX_REQUIRED\n~~~", False),
            ("```text\nMAX_REQUIRED\n```\nMAX_REQUIRED", True),
            ("No flag yet.", False),
        ):
            with self.subTest(text=text):
                self.assertIs(self._turn_max_request([("thread-1", text)]), expected)
                # The app-server may deliver the answer only with turn/completed.
                self.assertIs(
                    self._turn_max_request(final_items=[{"type": "agentMessage", "text": text}]),
                    expected,
                )
        # No message at all clears a request left over from an earlier turn.
        self.assertIs(self._turn_max_request(), False)

    def test_turn_keeps_a_mid_turn_request_and_ignores_subagents(self) -> None:
        # The agent is told to keep working after the request, so the marker is
        # often followed by more messages before the turn ends.
        self.assertIs(self._turn_max_request([
            ("thread-1", "MAX_REQUIRED"),
            ("thread-1", "One more bounded test ran; the blocker is unchanged."),
        ]), True)
        # Only the root agent may request the root session's escalation.
        self.assertIs(self._turn_max_request([
            ("child-thread", "MAX_REQUIRED"),
            ("thread-1", "The child found no consumer."),
        ]), False)

    def test_max_request_instruction_names_both_accepted_places(self) -> None:
        prompts: list[str] = []
        self.manifest.max_reasoning_available = True

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            return {"flag": "CTF{verified}"}

        _result, error = self._run(turn)
        self.assertIsNone(error)
        paragraph = " ".join(prompts[0].split())
        self.assertIn("document the blocker and next experiment in notes/NEXT.md", paragraph)
        self.assertIn("on its own line in that file or in a message of your own", paragraph)

    def test_claude_counts_only_paired_root_tool_results(self) -> None:
        async def run() -> int:
            configuration = SimpleNamespace(
                model="claude-sonnet-4-6", reasoning_effort="high", ultracode=False,
            )
            driver = worker.ClaudePrintDriver(
                self.challenge, self.challenge, configuration, command_prefix=["claude"],
            )
            driver.session_id = "root-session"
            manifest = SimpleNamespace(configuration=configuration, job_mode="solve")
            events = [
                {
                    "type": "system", "subtype": "init", "session_id": "root-session",
                    "model": configuration.model, "effort": "high",
                    "claude_code_version": driver.expected_version,
                    "permissionMode": "dontAsk", "slash_commands": [],
                    "tools": [*driver.ALLOWED_TOOLS, "StructuredOutput"], "mcp_servers": [],
                },
                {
                    "type": "user", "session_id": "root-session",
                    "message": {"content": [{"type": "tool_result", "tool_use_id": "orphan"}]},
                },
                {
                    "type": "assistant", "session_id": "root-session",
                    "message": {"content": [{"type": "tool_use", "id": "read-1",
                                            "name": "Read", "input": {}}]},
                },
                {
                    "type": "user", "session_id": "root-session",
                    "message": {"content": [{"type": "tool_result", "tool_use_id": "read-1",
                                            "content": "observed data"}]},
                },
                {
                    "type": "result", "session_id": "root-session", "subtype": "success",
                    "is_error": False, "result": "",
                    "structured_output": {"flag": "", "private_notes": ""},
                },
            ]
            reader = asyncio.StreamReader()
            for event in events:
                reader.feed_data((json.dumps(event) + "\n").encode("utf-8"))
            reader.feed_eof()

            class FakeProcess:
                stdout = reader
                returncode = 0

                async def wait(self):
                    return self.returncode

            await driver._read_stream(FakeProcess(), manifest, self._progress)
            return driver._solve_tool_count

        self.assertEqual(asyncio.run(run()), 1)


if __name__ == "__main__":
    unittest.main()
