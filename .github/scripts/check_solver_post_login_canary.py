"""No-model regression for the post-login Codex canary profile."""

from __future__ import annotations

import asyncio
import ast
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.solver_worker import (  # noqa: E402
    ClaudePrintDriver,
    CodexAppServer,
    PlatformAttestation,
    REQUIRED_CLAUDE_VERSION,
    REQUIRED_CODEX_VERSION,
    SolverWorker,
    WorkerRefusal,
    _post_login_canary_profile,
    _record_startup_timing,
)
from ctf_agent.solver import ModelConfiguration  # noqa: E402


BASE_BOUNDARIES = {
    "data_absent", "database_absent", "auth_absent",
    "worker_proc_denied", "server_proc_denied", "scratch_writable",
    "challenge_write_denied", "exchange_write_denied", "tmp_write_denied",
    "dev_shm_write_denied", "run_write_denied", "var_tmp_write_denied",
    "network_ipv4_available", "network_ipv6_available",
}
EXTERNAL_BOUNDARIES = {
    "exchange_read_denied", "command_profile_enforced", "unix_stream_available",
    "input_readable", "input_mmap_readable", "input_symlink_readable",
    "input_write_denied", "input_link_denied", "input_exec_denied",
    "input_control_read_denied", "input_auth_read_denied",
    "input_api_key_read_denied", "input_listing_denied", "shell_profile_enforced",
}
FUNCTIONAL = {
    "toolchain_environment_writable", "toolchain_commands_present",
    "toolchain_binaries_functional", "toolchain_browser_functional",
    "toolchain_python_functional",
}


class PostLoginCanaryTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.exchange = root / "exchange"
        self.scratch = root / "scratch"
        self.challenge = root / "source"
        for path in (self.exchange, self.scratch, self.challenge):
            path.mkdir()
        self.driver = object.__new__(CodexAppServer)
        self.driver.codex_home = root / "home"
        self.driver.challenge = self.scratch
        self.driver.pid = os.getpid()
        self.driver.safe_startup_stderr = None
        self.driver.sandbox_checks = {}
        self.driver._full_canary_verified = False
        self.driver._full_canary_context = None
        self.driver.startup_timing_reporter = None
        self.policy_marker = True
        self.driver._sandbox_parameters = lambda *_args, **_kwargs: {
            "sandbox_marker": self.policy_marker
        }
        self.checks: dict[str, bool] = {}
        self.requests: list[dict] = []

        async def request(method: str, params: dict, *, timeout: int) -> dict:
            self.assertEqual(method, "command/exec")
            self.assertEqual(timeout, 25)
            self.requests.append(params)
            return {"exitCode": 0, "stdout": json.dumps(self.checks)}

        self.driver.request = request

    def run_canary(self, *, external: bool, profile: str) -> None:
        with patch.dict(os.environ, {"CTF_SOLVER_EXTERNAL_SANDBOX": str(external).lower()}):
            asyncio.run(self.driver.sandbox_canary(
                os.getpid(), self.exchange, self.scratch, self.challenge,
                profile=profile,
            ))

    def full_checks(self, *, external: bool) -> dict[str, bool]:
        names = BASE_BOUNDARIES | FUNCTIONAL | {"toolchain_trace_functional"}
        names |= EXTERNAL_BOUNDARIES if external else {"exchange_inventory_safe"}
        return {name: True for name in names}

    def test_profile_is_on_by_default_and_codex_only(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                _post_login_canary_profile(self.driver), "post_login_isolation_only"
            )
        with patch.dict(os.environ, {"CTF_SOLVER_POST_LOGIN_ISOLATION_ONLY": "false"}):
            self.assertEqual(_post_login_canary_profile(self.driver), "full")
        with patch.dict(os.environ, {"CTF_SOLVER_POST_LOGIN_ISOLATION_ONLY": "true"}):
            self.assertEqual(
                _post_login_canary_profile(self.driver), "post_login_isolation_only"
            )
            self.assertEqual(_post_login_canary_profile(object()), "full")
            self.assertEqual(
                _post_login_canary_profile(object.__new__(ClaudePrintDriver)), "full"
            )

    def test_full_canary_uses_provider_sibling_temp_in_ready_and_job_layouts(self) -> None:
        for layout in ("ctf-attest-example", "ctf-job-example"):
            with self.subTest(layout=layout):
                job_root = self.scratch.parent / layout
                workdir = job_root / "competition" / "challenge" / "codex-workdir"
                workdir.mkdir(parents=True)
                self.driver.codex_home = job_root / "home"
                self.checks = self.full_checks(external=True)
                with patch.dict(os.environ, {"CTF_SOLVER_EXTERNAL_SANDBOX": "true"}):
                    asyncio.run(self.driver.sandbox_canary(
                        os.getpid(), self.exchange, workdir, self.challenge,
                    ))
                command = self.requests[-1]["command"]
                self.assertEqual(command[-5], str(workdir))
                self.assertEqual(command[-4], str(job_root / "command-tmp"))
                self.assertNotEqual(command[-4], str(workdir / "command-tmp"))

    def test_claude_still_runs_the_full_post_login_probe_when_flag_is_on(self) -> None:
        driver = object.__new__(ClaudePrintDriver)
        calls = []

        async def probe(*args):
            calls.append(args)

        driver.sandbox_canary = probe
        worker = SolverWorker(exchange=self.exchange)
        with patch.dict(os.environ, {"CTF_SOLVER_POST_LOGIN_ISOLATION_ONLY": "true"}):
            profile = _post_login_canary_profile(driver)
            asyncio.run(worker._verify_sandbox_canary(
                driver, self.scratch, self.challenge, profile=profile,
            ))
        self.assertEqual(profile, "full")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(calls[0]), 4)

    def test_isolation_refuses_without_prior_full_check(self) -> None:
        self.checks = self.full_checks(external=True)
        with self.assertRaises(WorkerRefusal) as raised:
            self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(raised.exception.error.requirements, ("pre_login_full_canary",))
        self.assertEqual(self.requests, [])

    def test_isolation_refuses_after_command_policy_or_process_change(self) -> None:
        self.checks = self.full_checks(external=True)
        self.run_canary(external=True, profile="full")
        calls = len(self.requests)
        self.policy_marker = False
        with self.assertRaises(WorkerRefusal) as raised:
            self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(raised.exception.error.requirements, ("pre_login_full_canary",))
        self.assertEqual(len(self.requests), calls)
        self.policy_marker = True
        self.driver.pid += 1
        with self.assertRaises(WorkerRefusal):
            self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(len(self.requests), calls)

    def test_failed_full_check_clears_older_attestation(self) -> None:
        self.checks = self.full_checks(external=True)
        self.run_canary(external=True, profile="full")
        self.checks["network_ipv4_available"] = False
        with self.assertRaises(WorkerRefusal):
            self.run_canary(external=True, profile="full")
        self.assertFalse(self.driver._full_canary_verified)
        self.assertIsNone(self.driver._full_canary_context)
        with self.assertRaises(WorkerRefusal) as raised:
            self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(raised.exception.error.requirements, ("pre_login_full_canary",))

    def test_new_provider_start_clears_attestation(self) -> None:
        self.checks = self.full_checks(external=True)
        self.run_canary(external=True, profile="full")
        self.driver.executable = ""
        with self.assertRaises(WorkerRefusal) as raised:
            asyncio.run(self.driver.start())
        self.assertEqual(raised.exception.error.code, "codex_missing")
        self.assertFalse(self.driver._full_canary_verified)
        self.assertIsNone(self.driver._full_canary_context)

    def test_each_boundary_remains_required_in_both_sandbox_modes(self) -> None:
        for external in (False, True):
            with self.subTest(external=external):
                self.driver._full_canary_verified = False
                self.checks = self.full_checks(external=external)
                self.run_canary(external=external, profile="full")
                self.assertTrue(self.driver._full_canary_verified)
                boundaries = BASE_BOUNDARIES | (
                    EXTERNAL_BOUNDARIES if external else {"exchange_inventory_safe"}
                )
                for name in sorted(boundaries):
                    with self.subTest(external=external, boundary=name):
                        self.checks = self.full_checks(external=external)
                        self.checks[name] = False
                        with self.assertRaises(WorkerRefusal) as raised:
                            self.run_canary(
                                external=external, profile="post_login_isolation_only"
                            )
                        self.assertIn(name, raised.exception.error.requirements)

    def test_only_functional_checks_are_omitted_after_login(self) -> None:
        for external in (False, True):
            with self.subTest(external=external):
                self.driver._full_canary_verified = False
                self.checks = self.full_checks(external=external)
                self.run_canary(external=external, profile="full")
                self.assertEqual(self.driver.sandbox_checks, {
                    "toolchain_browser_functional": True,
                    "toolchain_trace_functional": True,
                })
                self.checks = self.full_checks(external=external)
                for name in FUNCTIONAL | {"toolchain_trace_functional"}:
                    self.checks.pop(name)
                self.run_canary(external=external, profile="post_login_isolation_only")
                self.assertEqual(self.driver.sandbox_checks, {
                    "toolchain_browser_functional": True,
                    "toolchain_trace_functional": True,
                })
                full_command = self.requests[-2]["command"]
                isolation_command = self.requests[-1]["command"]
                full_script = full_command[
                    max(index for index, value in enumerate(full_command) if value == "-c") + 1
                ]
                isolation_script = isolation_command[
                    max(index for index, value in enumerate(isolation_command) if value == "-c") + 1
                ]
                self.assertEqual(full_script, isolation_script)
                self.assertEqual(full_command[-1], "full")
                self.assertEqual(isolation_command[-1], "post_login_isolation_only")
                self.assertEqual(self.requests[-1]["sandbox_marker"], True)
                guard = next(
                    node for node in ast.parse(full_script).body
                    if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name)
                    and node.test.left.id == "canary_profile"
                )
                self.assertIn("sys.exit(0)", ast.unparse(guard))
                self.assertLess(
                    full_script.index("result[\"network_ipv6_available\"]="),
                    full_script.index('if canary_profile in ("post_login_isolation_only","ready_toolchain_isolation_only"):'),
                )
                self.assertLess(
                    full_script.index('if canary_profile in ("post_login_isolation_only","ready_toolchain_isolation_only"):'),
                    full_script.index("tool_root=os.path.join(scratch"),
                )

    def test_full_external_check_still_requires_functional_tools(self) -> None:
        for name in sorted(FUNCTIONAL):
            with self.subTest(functional=name):
                self.checks = self.full_checks(external=True)
                self.checks[name] = False
                with self.assertRaises(WorkerRefusal) as raised:
                    self.run_canary(external=True, profile="full")
                self.assertIn(name, raised.exception.error.requirements)
                self.assertFalse(self.driver._full_canary_verified)

    def test_ready_toolchain_profile_rechecks_boundaries_and_preserves_capabilities(self) -> None:
        cached = {
            "toolchain_browser_functional": True,
            "toolchain_trace_functional": False,
        }
        self.driver._ready_toolchain_checks = cached
        self.checks = self.full_checks(external=True)
        for name in FUNCTIONAL | {"toolchain_trace_functional"}:
            self.checks.pop(name)
        self.run_canary(external=True, profile="ready_toolchain_isolation_only")
        self.assertEqual(self.driver.sandbox_checks, cached)
        self.assertIsNone(self.driver._ready_toolchain_checks)
        self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(self.requests[-2]["command"][-1], "ready_toolchain_isolation_only")
        self.assertEqual(self.requests[-1]["command"][-1], "post_login_isolation_only")

        for name in sorted(BASE_BOUNDARIES | EXTERNAL_BOUNDARIES):
            with self.subTest(boundary=name):
                self.driver._ready_toolchain_checks = cached
                self.driver._full_canary_verified = False
                self.checks = self.full_checks(external=True)
                self.checks[name] = False
                with self.assertRaises(WorkerRefusal) as raised:
                    self.run_canary(external=True, profile="ready_toolchain_isolation_only")
                self.assertIn(name, raised.exception.error.requirements)
                self.assertFalse(self.driver._full_canary_verified)

        self.driver._ready_toolchain_checks = cached
        with patch.dict(os.environ, {"CTF_SOLVER_LOCAL_DESKTOP": "false"}):
            with self.assertRaises(WorkerRefusal) as raised:
                self.run_canary(external=False, profile="ready_toolchain_isolation_only")
        self.assertEqual(raised.exception.error.requirements, ("ready_toolchain_attestation",))

    def test_local_ready_profile_rechecks_job_isolation(self) -> None:
        cached = {
            "toolchain_browser_functional": True,
            "toolchain_trace_functional": False,
        }
        with patch.dict(os.environ, {"CTF_SOLVER_LOCAL_DESKTOP": "true"}):
            self.driver._ready_toolchain_checks = cached
            self.checks = self.full_checks(external=False)
            for name in FUNCTIONAL | {"toolchain_trace_functional"}:
                self.checks.pop(name)
            self.run_canary(external=False, profile="ready_toolchain_isolation_only")
            self.assertEqual(self.driver.sandbox_checks, cached)
            self.driver._ready_toolchain_checks = cached
            self.driver._full_canary_verified = False
            self.checks["exchange_inventory_safe"] = False
            with self.assertRaises(WorkerRefusal) as raised:
                self.run_canary(external=False, profile="ready_toolchain_isolation_only")
            self.assertEqual(raised.exception.error.requirements, ("exchange_inventory_safe",))

    def test_ready_toolchain_reuse_guard_requires_opt_in_and_same_pinned_worker(self) -> None:
        worker = SolverWorker(exchange=self.exchange)
        worker.attestation = PlatformAttestation(True, {}, None)
        worker.runtime_ready = worker.sandbox_attested = worker.clean = True
        worker.provider_runtime_checks["codex_runtime_attested"] = True
        self.driver.command_prefix = ["/image/codex"]
        self.driver.command_arguments = lambda: ["/image/codex", "app-server"]
        self.driver.expected_version = REQUIRED_CODEX_VERSION
        self.driver.challenge = self.scratch
        self.driver._sandbox_parameters = lambda *_args, **_kwargs: {
            "sandboxPolicy": {"type": "externalSandbox", "networkAccess": "enabled"},
        }
        worker._ready_codex_toolchain = (
            os.getpid(), worker.instance_id, tuple(self.driver.command_prefix),
            tuple(self.driver.command_arguments()), REQUIRED_CODEX_VERSION, True, False,
        )
        def candidate():
            return worker._ready_toolchain_reuse_candidate(
                self.driver, REQUIRED_CODEX_VERSION, None, clean_before_job=True,
            )
        with patch.dict(os.environ, {"CTF_SOLVER_EXTERNAL_SANDBOX": "true"}):
            with patch.dict(os.environ, {"CTF_SOLVER_REUSE_READY_TOOLCHAIN_CANARY": "false"}):
                self.assertIsNone(candidate())
            with patch.dict(os.environ, {"CTF_SOLVER_REUSE_READY_TOOLCHAIN_CANARY": "true"}):
                self.assertEqual(candidate(), {
                    "toolchain_browser_functional": True,
                    "toolchain_trace_functional": False,
                })
                self.assertIsNone(worker._ready_toolchain_reuse_candidate(
                    self.driver, "0.0.1", None, clean_before_job=True,
                ))
                self.assertIsNone(worker._ready_toolchain_reuse_candidate(
                    self.driver, REQUIRED_CODEX_VERSION, "a" * 64, clean_before_job=True,
                ))
                self.assertIsNone(worker._ready_toolchain_reuse_candidate(
                    self.driver, REQUIRED_CODEX_VERSION, None, clean_before_job=False,
                ))
                self.driver.command_prefix = ["/different/codex"]
                self.assertIsNone(candidate())
                self.driver.command_prefix = ["/image/codex"]
                self.driver.command_arguments = lambda: ["/image/codex", "--enable", "multi_agent"]
                self.assertIsNone(candidate())
                self.driver.command_arguments = lambda: ["/image/codex", "app-server"]
                worker.instance_id = "restarted-worker"
                self.assertIsNone(candidate())
                worker.instance_id = worker._ready_codex_toolchain[1]
                worker.runtime_ready = False
                self.assertIsNone(candidate())
                worker.runtime_ready = True
                worker.restart_required = True
                self.assertIsNone(candidate())

    def test_ready_toolchain_reuse_accepts_only_known_routing_flags(self) -> None:
        worker = SolverWorker(exchange=self.exchange)
        worker.attestation = PlatformAttestation(True, {}, None)
        worker.runtime_ready = worker.sandbox_attested = worker.clean = True
        worker.provider_runtime_checks["codex_runtime_attested"] = True
        ready = CodexAppServer(
            self.scratch / "ready-home", self.scratch,
            command_prefix=["/image/codex"],
        )
        worker._ready_codex_toolchain = (
            os.getpid(), worker.instance_id, tuple(ready.command_prefix),
            tuple(ready.command_arguments()), REQUIRED_CODEX_VERSION, True, False,
        )
        with patch.dict(os.environ, {
            "CTF_SOLVER_EXTERNAL_SANDBOX": "true",
            "CTF_SOLVER_REUSE_READY_TOOLCHAIN_CANARY": "true",
        }):
            for effort, tier in (("xhigh", None), ("ultra", None),
                                 ("xhigh", "fast"), ("ultra", "fast")):
                with self.subTest(effort=effort, tier=tier):
                    driver = CodexAppServer(
                        self.scratch / "job-home", self.scratch,
                        ModelConfiguration("codex", "gpt-6-sol", effort, tier),
                        command_prefix=["/image/codex"],
                    )
                    self.assertEqual(worker._ready_toolchain_reuse_candidate(
                        driver, REQUIRED_CODEX_VERSION, None, clean_before_job=True,
                    ), {
                        "toolchain_browser_functional": True,
                        "toolchain_trace_functional": False,
                    })
                    original = driver.command_arguments
                    driver.command_arguments = lambda: original() + [
                        "-c", "sandbox_mode=unsafe",
                    ]
                    self.assertIsNone(worker._ready_toolchain_reuse_candidate(
                        driver, REQUIRED_CODEX_VERSION, None, clean_before_job=True,
                    ))

    def test_local_ready_candidate_requires_the_same_named_policy(self) -> None:
        worker = SolverWorker(exchange=self.exchange)
        worker.attestation = PlatformAttestation(True, {}, None)
        worker.runtime_ready = worker.sandbox_attested = worker.clean = True
        worker.provider_runtime_checks["codex_runtime_attested"] = True
        with patch.dict(os.environ, {
            "CTF_SOLVER_EXTERNAL_SANDBOX": "false",
            "CTF_SOLVER_LOCAL_DESKTOP": "true",
            "CTF_SOLVER_REUSE_READY_TOOLCHAIN_CANARY": "true",
        }):
            ready = CodexAppServer(
                self.scratch / "ready-home", self.scratch,
                command_prefix=["/image/codex"],
            )
            driver = CodexAppServer(
                self.scratch / "job-home", self.scratch,
                ModelConfiguration("codex", "gpt-6-sol", "ultra", "fast"),
                command_prefix=["/image/codex"],
            )
            worker._ready_codex_toolchain = (
                os.getpid(), worker.instance_id, tuple(ready.command_prefix),
                tuple(ready.command_arguments()), REQUIRED_CODEX_VERSION, True, False,
            )
            self.assertIsNotNone(worker._ready_toolchain_reuse_candidate(
                driver, REQUIRED_CODEX_VERSION, None, clean_before_job=True,
            ))
            driver._sandbox_parameters = lambda *_args, **_kwargs: {
                "permissionProfile": "broader-profile",
            }
            self.assertIsNone(worker._ready_toolchain_reuse_candidate(
                driver, REQUIRED_CODEX_VERSION, None, clean_before_job=True,
            ))

    def test_process_active_uses_ready_profile_after_marking_job_unclean(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            exchange, scratch_root = root / "exchange", root / "scratch"
            (exchange / "active" / "challenge").mkdir(parents=True)
            scratch_root.mkdir()
            worker = SolverWorker(
                exchange=exchange, scratch_root=scratch_root,
                input_root=None, process_assertion=lambda: None,
            )
            worker.attestation = PlatformAttestation(True, {}, None)
            worker.runtime_ready = worker.sandbox_attested = worker.clean = True
            worker.provider_runtime_checks["codex_runtime_attested"] = True
            driver = object.__new__(CodexAppServer)
            driver.command_prefix = ["/image/codex"]
            driver.command_arguments = lambda: ["/image/codex", "app-server"]
            driver.expected_version = REQUIRED_CODEX_VERSION
            driver.challenge = scratch_root
            driver._sandbox_parameters = lambda *_args, **_kwargs: {
                "sandboxPolicy": {"type": "externalSandbox", "networkAccess": "enabled"},
            }
            async def no_op():
                return None
            driver.start = no_op
            driver.close = no_op
            worker._ready_codex_toolchain = (
                os.getpid(), worker.instance_id, tuple(driver.command_prefix),
                tuple(driver.command_arguments()), REQUIRED_CODEX_VERSION, True, False,
            )
            manifest = SimpleNamespace(
                job_id="a" * 32, job_mode="solve", deadline_unix=None,
                configuration=SimpleNamespace(provider="codex", model="test-model"),
                resume_flag=None, retry_checkpoint=None,
                challenge_name="test", challenge_text="test", related_context=None,
                category="unknown", flag_format=None, remote=None,
                remote_mode="none", network_enabled=False,
                auth_sha256="", auth_kind="oauth", credential_file="auth.json",
                codex_version=REQUIRED_CODEX_VERSION, codex_runtime_sha256=None,
                web_entry="full",
            )
            observed = []
            async def probe(_driver, _scratch, _source, *, profile):
                observed.append((profile, worker.clean, driver._ready_toolchain_checks))
                raise SystemExit(19)
            worker._verify_sandbox_canary = probe
            def make_workspace(job_root, *_args, **_kwargs):
                workdir = job_root / "work"
                workdir.mkdir()
                return SimpleNamespace(workdir=workdir, brief=workdir / "brief")
            def make_driver(_home, challenge, *_args, **_kwargs):
                driver.challenge = challenge
                return driver
            worker._new_driver = make_driver
            credential = SimpleNamespace(
                login={"type": "chatgptAuthTokens"}, erase=lambda: None,
            )
            with patch.dict(os.environ, {
                "CTF_SOLVER_EXTERNAL_SANDBOX": "true",
                "CTF_SOLVER_REUSE_READY_TOOLCHAIN_CANARY": "true",
            }), patch("ctf_agent.solver_worker.JobManifest.load", return_value=manifest), patch(
                "ctf_agent.solver_worker._validate_challenge_tree"
            ), patch("ctf_agent.solver_worker.prepare_agent_workspace", side_effect=make_workspace), patch(
                "ctf_agent.solver_worker.workspace_baseline", return_value={}
            ), patch("ctf_agent.solver_worker.consume_staged_credential", return_value=credential):
                with self.assertRaises(SystemExit):
                    asyncio.run(worker.process_active())
            self.assertEqual(observed, [(
                "ready_toolchain_isolation_only", False,
                {"toolchain_browser_functional": True, "toolchain_trace_functional": False},
            )])

    def test_full_canary_reports_only_valid_stage_durations(self) -> None:
        reported = []
        self.driver.startup_timing_reporter = lambda phase, started, duration: (
            reported.append((phase, started, duration))
        )
        self.checks = self.full_checks(external=True)
        self.checks.update({
            "canary_native_ms": 17,
            "canary_browser_ms": 23,
            "canary_strace_ms": 7,
            "canary_python_ms": 99,
            "canary_account_ms": 12,
        })
        self.run_canary(external=True, profile="full")
        self.assertEqual(reported, [
            ("canary_native", None, 17),
            ("canary_browser", None, 23),
            ("canary_strace", None, 7),
            ("canary_python", None, 99),
        ])
        self.run_canary(external=True, profile="post_login_isolation_only")
        self.assertEqual(len(reported), 4)

        reported.clear()
        self.checks.update({
            "canary_native_ms": True,
            "canary_browser_ms": "23",
            "canary_strace_ms": -1,
            "canary_python_ms": 120_001,
        })
        self.checks["toolchain_python_functional"] = False
        with self.assertRaises(WorkerRefusal) as raised:
            self.run_canary(external=True, profile="full")
        self.assertIn("toolchain_python_functional", raised.exception.error.requirements)
        self.assertEqual(reported, [])

    def test_stage_timing_log_is_allowlisted_and_anonymous(self) -> None:
        output = io.StringIO()
        with patch.object(sys, "stderr", output):
            _record_startup_timing("canary_native", None, "random-run-key", duration_ms=37)
            _record_startup_timing("canary_account", None, "random-run-key", duration_ms=12)
            _record_startup_timing("canary_python", None, "random-run-key", duration_ms=True)
            _record_startup_timing("canary_python", None, "random-run-key", duration_ms=-1)
        self.assertEqual(json.loads(output.getvalue()), {
            "event": "solver_startup_timing",
            "run": "random-run-key",
            "phase": "canary_native",
            "duration_ms": 37,
        })


class CodexCommandTempTests(unittest.TestCase):
    def test_shell_tool_temp_is_writable_without_exposing_provider_temp(self) -> None:
        with tempfile.TemporaryDirectory() as root_name:
            root = Path(root_name)
            home = root / "home"
            challenge = root / "challenge"
            challenge.mkdir()
            driver = CodexAppServer(
                home, challenge, command_prefix=["codex"],
                expected_version=REQUIRED_CODEX_VERSION,
            )
            captured: dict[str, object] = {}

            async def capture_launch(*args: object, **kwargs: object) -> object:
                captured["argv"] = args
                captured["env"] = kwargs["env"]
                raise OSError("stop before starting a real provider")

            with patch.dict(os.environ, {
                "CTF_SOLVER_LOCAL_DESKTOP": "false",
                "CTF_SOLVER_EXTERNAL_SANDBOX": "true",
            }):
                with patch("ctf_agent.solver_worker.asyncio.create_subprocess_exec", new=capture_launch):
                    with self.assertRaises(WorkerRefusal) as raised:
                        asyncio.run(driver.start())
            self.assertEqual(raised.exception.error.code, "codex_start_failed")
            provider_env = captured["env"]
            self.assertIsInstance(provider_env, dict)
            self.assertEqual(provider_env["CODEX_HOME"], str(home))
            self.assertEqual(provider_env["TMPDIR"], str(home / "tmp"))

            args = captured["argv"]
            self.assertIsInstance(args, tuple)
            overrides = {}
            for index, arg in enumerate(args[:-1]):
                if arg != "-c":
                    continue
                option = args[index + 1]
                if not isinstance(option, str) or not option.startswith("shell_environment_policy.set."):
                    continue
                parsed = tomllib.loads(option)
                overrides.update(parsed["shell_environment_policy"]["set"])
            command_tmp = root / "command-tmp"
            self.assertTrue(command_tmp.is_dir())
            self.assertFalse(command_tmp.is_symlink())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(command_tmp.stat().st_mode), 0o700)
            for key in ("TMPDIR", "TMP", "TEMP"):
                self.assertEqual(overrides.get(key), str(command_tmp))
            self.assertFalse(command_tmp.is_relative_to(home))

            tool_env = dict(provider_env, **overrides)
            child = subprocess.run(
                [sys.executable, "-c", "import os,tempfile; "
                 "f=tempfile.NamedTemporaryFile(delete=False); "
                 "print(os.path.dirname(f.name)); f.close(); os.unlink(f.name)"],
                cwd=challenge, env=tool_env, capture_output=True, text=True,
                timeout=10, check=True,
            )
            self.assertEqual(Path(child.stdout.strip()), command_tmp)

    def test_startup_provider_temp_dirs_do_not_collide(self) -> None:
        with tempfile.TemporaryDirectory() as root_name:
            root = Path(root_name)
            challenge = root / "challenge"
            challenge.mkdir()
            codex = CodexAppServer(
                root / "home", challenge, command_prefix=["codex"],
                expected_version=REQUIRED_CODEX_VERSION,
            )
            claude = ClaudePrintDriver(
                root / "claude-home", challenge,
                ModelConfiguration("claude", "sonnet", "high", None),
                command_prefix=["claude"],
                expected_version=REQUIRED_CLAUDE_VERSION,
            )

            async def reject_codex_spawn(*_args: object, **_kwargs: object) -> object:
                raise OSError("stop before starting a real provider")

            async def version_probe(*_args: object, **_kwargs: object) -> bytes:
                return REQUIRED_CLAUDE_VERSION.encode("ascii")

            with patch.dict(os.environ, {
                "CTF_SOLVER_LOCAL_DESKTOP": "false",
                "CTF_SOLVER_EXTERNAL_SANDBOX": "true",
            }):
                with patch("ctf_agent.solver_worker.asyncio.create_subprocess_exec", new=reject_codex_spawn):
                    with self.assertRaises(WorkerRefusal):
                        asyncio.run(codex.start())
                self.assertTrue((root / "command-tmp").is_dir())
                with patch.object(claude, "_bounded_command", new=version_probe):
                    asyncio.run(claude.start())

            command_tmp = root / "claude-command-tmp"
            self.assertTrue(command_tmp.is_dir())
            self.assertFalse(command_tmp.is_symlink())
            self.assertNotEqual(command_tmp, root / "command-tmp")
            self.assertFalse(command_tmp.is_relative_to(claude.claude_home))
            for key in ("TMP", "TEMP", "TMPDIR"):
                self.assertEqual(claude._safe_env()[key], str(command_tmp))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(command_tmp.stat().st_mode), 0o700)

    def test_local_command_temp_stays_in_writable_challenge_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as root_name:
            root = Path(root_name)
            challenge = root / "competition" / "challenge" / "codex-workdir"
            challenge.mkdir(parents=True)
            driver = CodexAppServer(root / "home", challenge, command_prefix=["codex"])
            captured: dict[str, object] = {}

            async def capture_launch(*args: object, **kwargs: object) -> object:
                captured["argv"] = args
                captured["env"] = kwargs["env"]
                raise OSError("stop before starting a real provider")

            with patch.dict(os.environ, {
                "CTF_SOLVER_LOCAL_DESKTOP": "true",
                "CTF_SOLVER_EXTERNAL_SANDBOX": "false",
            }):
                with patch("ctf_agent.solver_worker.asyncio.create_subprocess_exec", new=capture_launch):
                    with self.assertRaises(WorkerRefusal):
                        asyncio.run(driver.start())
            command_tmp = challenge / ".command-tmp"
            self.assertTrue(command_tmp.is_dir())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(command_tmp.stat().st_mode), 0o700)
            options = [
                value for index, value in enumerate(captured["argv"])
                if index > 0 and captured["argv"][index - 1] == "-c"
                and isinstance(value, str)
                and value.startswith("shell_environment_policy.set.")
            ]
            overrides = {}
            for option in options:
                overrides.update(tomllib.loads(option)["shell_environment_policy"]["set"])
            self.assertEqual({key: str(command_tmp) for key in ("TMPDIR", "TMP", "TEMP")}, overrides)
            child = subprocess.run(
                [sys.executable, "-c", "import tempfile; f=tempfile.NamedTemporaryFile(); print(f.name)"],
                env=dict(captured["env"], **overrides), cwd=challenge,
                capture_output=True, text=True, timeout=10, check=True,
            )
            self.assertEqual(Path(child.stdout.strip()).parent, command_tmp)


if __name__ == "__main__":
    unittest.main()
