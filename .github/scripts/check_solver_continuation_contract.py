"""Offline continuation contract across native and provider-switch retries."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.solver_continuation import (  # noqa: E402
    SNAPSHOT_FREE_RESERVE,
    WORKDIR_REL,
    capture_snapshot,
    read_input,
    restore_snapshot,
    stage_workspace_only,
    workspace_baseline,
)
import ctf_agent.solver_continuation as continuation_module  # noqa: E402
from ctf_agent.solver import ModelConfiguration  # noqa: E402
from ctf_agent.db import Settings, connect, initialize  # noqa: E402
from ctf_agent.solver_retry import RetryCheckpoint, decode_checkpoint, encode_checkpoint  # noqa: E402
from ctf_agent.db import SCHEMA as DATABASE_SCHEMA  # noqa: E402
from ctf_agent.solver_exchange import (  # noqa: E402
    EXCHANGE_PROTOCOL,
    SCHEMA as SOLVER_SCHEMA,
    SolverExchangeCoordinator,
    _activity_checkpoint_summary,
    _additional_remote_details_appended,
    _json_bytes,
    _only_remote_endpoint_changed,
    _remote_description_resume,
    _related_evidence_context,
)
from ctf_agent.solver_worker import (  # noqa: E402
    AppServerFailure,
    ClaudePrintDriver,
    CodexAppServer,
    _bounded_soft_turn_outcome,
    _snapshot_session_id,
)

INPUT_SHA256 = "a" * 64
SESSION_ID = "12345678-1234-1234-1234-123456789abc"


class ContinuationContractTests(unittest.TestCase):
    def test_small_snapshot_uses_actual_size_for_space_guard(self) -> None:
        available = SNAPSHOT_FREE_RESERVE + 64 * 1024 * 1024
        with patch(
            "ctf_agent.solver_continuation.shutil.disk_usage",
            return_value=SimpleNamespace(free=available),
        ):
            metadata = self._capture("codex")
        self.assertLess(metadata["archive_size"], 1024 * 1024)

    def test_snapshot_does_not_consume_free_space_reserve(self) -> None:
        with patch(
            "ctf_agent.solver_continuation.shutil.disk_usage",
            return_value=SimpleNamespace(free=SNAPSHOT_FREE_RESERVE - 1),
        ):
            self.assertFalse(capture_snapshot(
                self.active, self.old, "codex", SESSION_ID, INPUT_SHA256,
                self.baseline,
            ))
        self.assertFalse((self.active / "continuation").exists())

    def test_large_snapshot_still_needs_proportional_space(self) -> None:
        with (self.workdir / "large.bin").open("wb") as stream:
            stream.truncate(32 * 1024 * 1024)
        with patch(
            "ctf_agent.solver_continuation.shutil.disk_usage",
            return_value=SimpleNamespace(free=SNAPSHOT_FREE_RESERVE + 2 * 1024 * 1024),
        ):
            self.assertFalse(capture_snapshot(
                self.active, self.old, "codex", SESSION_ID, INPUT_SHA256,
                self.baseline,
            ))
        self.assertFalse((self.active / "continuation").exists())

    def test_snapshot_rechecks_space_after_archive_creation(self) -> None:
        with patch(
            "ctf_agent.solver_continuation.shutil.disk_usage",
            side_effect=[
                SimpleNamespace(free=SNAPSHOT_FREE_RESERVE + 64 * 1024 * 1024),
                SimpleNamespace(free=SNAPSHOT_FREE_RESERVE - 1),
            ],
        ):
            self.assertFalse(capture_snapshot(
                self.active, self.old, "codex", SESSION_ID, INPUT_SHA256,
                self.baseline,
            ))
        self.assertFalse((self.active / "continuation").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX ctime is needed for this check")
    def test_snapshot_rejects_same_size_mtime_restored_change(self) -> None:
        target = self.workdir / "notes" / "ANALYSIS.md"
        original_source_files = continuation_module._source_files

        def change_after_inventory(*args):
            yield from original_source_files(*args)
            before = target.stat()
            time.sleep(0.01)
            original = target.read_bytes()
            target.write_bytes(b"X" + original[1:])
            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
            after = target.stat()
            self.assertEqual(after.st_size, before.st_size)
            self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)
            self.assertNotEqual(after.st_ctime_ns, before.st_ctime_ns)

        with patch(
            "ctf_agent.solver_continuation._source_files",
            side_effect=change_after_inventory,
        ):
            self.assertFalse(capture_snapshot(
                self.active, self.old, "codex", SESSION_ID, INPUT_SHA256,
                self.baseline,
            ))
        self.assertFalse((self.active / "continuation").exists())

    def test_added_companion_service_port_preserves_remote_session(self) -> None:
        original = "Find a way through DreamFlow and read the flag."
        added = (
            "\n\nVM exposes three public ports:\n"
            "- DreamDesk: http://host3.dreamhack.games:23299/\n"
            "- DreamGate: http://host3.dreamhack.games:10258/\n"
            "- DreamWeave: http://host3.dreamhack.games:24339/"
        )
        self.assertTrue(_additional_remote_details_appended(original, original + added))
        self.assertFalse(_additional_remote_details_appended(original, original + "\n\nTry something else."))
        self.assertFalse(_additional_remote_details_appended(original, "Different problem" + added))
        payload = {
            "name": "DreamFlow", "category": "web", "description": original + added,
            "flag_format": "Layer7{...}", "attachments": [],
            "remote": "http://host3.dreamhack.games:24339/", "remote_mode": "endpoint",
        }
        current_base = {key: value for key, value in payload.items() if key not in {"remote", "remote_mode"}}
        old_base = {**current_base, "description": original}
        source = {
            "challenge_description": original,
            "challenge_base_sha256": hashlib.sha256(_json_bytes(old_base)).hexdigest(),
        }
        with patch("ctf_agent.solver_exchange._challenge_input_payload", return_value=payload):
            self.assertTrue(_remote_description_resume(
                None, source, "owner", "workspace", "challenge",
                hashlib.sha256(_json_bytes(current_base)).hexdigest(),
            ))

    def test_three_service_endpoint_rotation_requires_each_new_destination(self) -> None:
        old = (
            "Services:\n"
            "Desk: http://vm.example:22001/\n"
            "Gate: http://vm.example:22002/\n"
            "Weave: http://vm.example:22003/\n"
            "Recover the protected record."
        )
        new = old.replace(":22001/", ":23001/").replace(":22002/", ":23002/").replace(":22003/", ":23003/")
        remote = "http://vm.example:23001/ ; http://vm.example:23002/ ; http://vm.example:23003/"
        self.assertTrue(_only_remote_endpoint_changed(old, new, remote))
        one_changed = old.replace(":22002/", ":23002/")
        one_changed_remote = "http://vm.example:22001/ ; http://vm.example:23002/ ; http://vm.example:22003/"
        self.assertTrue(_only_remote_endpoint_changed(old, one_changed, one_changed_remote))
        swapped = new.replace(":23001/", ":TEMP/").replace(":23002/", ":23001/").replace(":TEMP/", ":23002/")
        self.assertFalse(_only_remote_endpoint_changed(old, swapped, remote))
        self.assertFalse(_only_remote_endpoint_changed(old, new, "http://vm.example:23002/ ; http://vm.example:23001/ ; http://vm.example:23003/"))
        self.assertFalse(_only_remote_endpoint_changed(old, new.replace(":23002/", ":23999/"), remote))
        self.assertFalse(_only_remote_endpoint_changed(old, new.replace("Recover", "Erase"), remote))
        self.assertFalse(_only_remote_endpoint_changed(old, new.replace("vm.example:23003", "other.example:23003"), remote))

        payload = {
            "name": "Multi-service", "category": "web", "description": new,
            "flag_format": "CTF{...}", "attachments": [],
            "remote": remote, "remote_mode": "endpoint",
        }
        current_base = {key: value for key, value in payload.items() if key not in {"remote", "remote_mode"}}
        old_base = {**current_base, "description": old}
        source = {
            "challenge_description": old,
            "challenge_base_sha256": hashlib.sha256(_json_bytes(old_base)).hexdigest(),
        }
        with patch("ctf_agent.solver_exchange._challenge_input_payload", return_value=payload):
            self.assertTrue(_remote_description_resume(
                None, source, "owner", "workspace", "challenge",
                hashlib.sha256(_json_bytes(current_base)).hexdigest(),
            ))

    def test_single_service_rotation_and_host_port_pairing_remain_strict(self) -> None:
        self.assertTrue(_only_remote_endpoint_changed(
            "Connect: http://vm.example:22001/", "Connect: http://vm.example:23001/",
            "http://vm.example:23001/",
        ))
        self.assertTrue(_only_remote_endpoint_changed(
            "Host: old.example Port: 22001", "Host: new.example Port: 23001",
            "http://new.example:23001/",
        ))
        self.assertFalse(_only_remote_endpoint_changed(
            "Host: old.example Port: 22001", "Host: first.example Port: 23002",
            "http://first.example:23001/ ; http://second.example:23002/",
        ))

    def test_progress_only_detection_preserves_observed_facts(self) -> None:
        # Claude's structured private_notes pass through this detector.  A
        # false positive clears the notes before a later retry can inherit them.
        for observation in (
            "I will analyze the cipher. The key is 0x13; XOR each byte with it.",
            "I will inspect the service. The endpoint returned HTTP 403 for an invalid token.",
            "I will review the binary; its header specifies a 256-byte payload.",
            "I will inspect, got HTTP 403 from the endpoint.",
            "I will test; got an error from the parser.",
            "I will inspect the service.\nKey=0x13 matched the digest.",
        ):
            with self.subTest(observation=observation):
                self.assertIsNone(_bounded_soft_turn_outcome(
                    observation, command_execution_seen=False,
                ))
        for promise in (
            "I will check the attachment next.",
            "I will inspect the binary. Then I will test its parser.",
            "I will inspect the binary, and I will test its parser.",
        ):
            with self.subTest(promise=promise):
                self.assertEqual(_bounded_soft_turn_outcome(
                    promise, command_execution_seen=False,
                ), "progress_only")

    def test_rejected_flag_retry_keeps_offline_candidates_and_remote_modes_distinct(self) -> None:
        rejected = "CTF{rejected}"
        for mode, remote in (
            ("none", ""),
            ("unknown", ""),
            ("endpoint", "https://example.invalid/challenge"),
        ):
            for structured in (False, True):
                with self.subTest(remote_mode=mode, structured_discovery=structured):
                    self._check_rejected_flag_retry(mode, remote, structured, rejected)

    def _check_rejected_flag_retry(
        self, mode: str, remote: str, structured: bool, rejected: str,
    ) -> None:
        challenge = self.root / f"retry-{mode}-{structured}"
        (challenge / "notes").mkdir(parents=True)
        (challenge / "attachments").mkdir()
        artifact = challenge / "attachments" / "verified-flag.txt"
        artifact.write_text("CTF{artifact-verified}", encoding="utf-8")
        prompts: list[str] = []
        driver = object.__new__(CodexAppServer)
        driver.structured_discovery = structured
        manifest = SimpleNamespace(
            configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
            remote_mode=mode,
            remote=remote,
            retry_checkpoint=RetryCheckpoint(
                revision=1, rejected_flags=(rejected,),
                private_notes="rejected candidate was a placeholder",
                prior_writeup="",
            ),
            max_reasoning_available=False,
            ultra_escalation_mode="off",
        )

        async def turn(_manifest, prompt, _schema, _cancelled, _progress):
            prompts.append(prompt)
            # Simulate submit-flag after checking the supplied artifact.
            candidate = artifact.read_text(encoding="utf-8")
            descriptor = os.open(
                challenge / ".flag-candidate", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
            )
            try:
                os.write(descriptor, candidate.encode("utf-8"))
            finally:
                os.close(descriptor)
            return (
                {"flag": candidate, "private_notes": "verified from artifact"}
                if structured else {}
            )

        async def progress(_state, **_details):
            return None

        driver._turn = turn
        result = asyncio.run(driver.run_discovery(
            manifest, challenge, asyncio.Event(), progress,
        ))
        self.assertEqual(result["flag"], "CTF{artifact-verified}")
        self.assertEqual(len(prompts), 1)
        self.assertIn("never resubmit it", prompts[0])
        self.assertIn("A local value may be genuine or a placeholder", prompts[0])
        self.assertNotIn("run solver.py against the remote", prompts[0])
        self.assertEqual(
            json.loads((challenge / "notes" / "POISON.json").read_text(encoding="utf-8"))[
                "rejected_flags"
            ],
            [rejected],
        )
        if mode == "none":
            self.assertIn("Configured remote state for this job: `none`", prompts[0])
            self.assertIn("do not assume a service exists", prompts[0])
        elif mode == "unknown":
            self.assertIn("Authoritative remote state for this job: `unknown`", prompts[0])
            self.assertIn("Do not invent or probe an endpoint", prompts[0])
        else:
            self.assertIn("Authoritative remote state for this job: `endpoint`", prompts[0])
            self.assertIn("Use the endpoint documented", prompts[0])

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.old = self.root / "ctf-job-abcdef"
        self.old.mkdir()
        self.workdir = self.old / WORKDIR_REL
        (self.workdir / "notes").mkdir(parents=True)
        (self.workdir / "AGENTS.md").write_text("current manual", encoding="utf-8")
        (self.workdir / "notes" / "RELATED.json").write_text("{}", encoding="utf-8")
        (self.workdir / "original.bin").write_bytes(b"original input")
        self.baseline = workspace_baseline(self.workdir)
        self.assertIsNotNone(self.baseline)
        (self.workdir / "notes" / "ANALYSIS.md").write_text("verified observation", encoding="utf-8")
        (self.workdir / "solver.py").write_text("print('candidate')", encoding="utf-8")
        (self.workdir / ".remote-request").write_text("one-shot", encoding="utf-8")
        (self.workdir / "auth.json").write_text("private credential", encoding="utf-8")
        self.active = self.root / "active"
        self.active.mkdir()

    def _capture(self, provider: str) -> dict:
        if provider == "codex":
            history = self.old / "home" / "sessions" / "2026" / "11" / "04" / f"rollout-{SESSION_ID}.jsonl"
        else:
            history = self.old / "home" / "claude" / "projects" / "-challenge" / f"{SESSION_ID}.jsonl"
        history.parent.mkdir(parents=True)
        history.write_text('{"type":"message","content":"private transcript"}\n', encoding="utf-8")
        self.assertTrue(capture_snapshot(
            self.active, self.old, provider, SESSION_ID, INPUT_SHA256, self.baseline,
        ))
        meta = json.loads((self.active / "continuation" / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["session_id"], SESSION_ID)
        return meta

    def _stage(self, meta: dict, mode: str, provider: str) -> Path:
        staged = self.root / "staged"
        staged.mkdir()
        transfer = staged / "continuation-input"
        transfer.mkdir()
        source = self.active / "continuation" / "snapshot.tar.gz"
        if mode == "workspace":
            digest, size = stage_workspace_only(
                source, transfer / "snapshot.tar.gz",
                expected_size=meta["archive_size"], expected_sha256=meta["archive_sha256"],
                maximum_size=meta["archive_size"] + 65536, provider=provider,
            )
            meta = {**meta, "archive_sha256": digest, "archive_size": size, "session_id": ""}
        else:
            shutil.copyfile(source, transfer / "snapshot.tar.gz")
        (transfer / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (transfer / "mode.json").write_text(json.dumps({"version": 1, "mode": mode}), encoding="utf-8")
        return staged

    def _new_root(self) -> Path:
        root = self.root / "retry" / self.old.name
        (root / WORKDIR_REL).mkdir(parents=True)
        return root

    def test_codex_native_resume_restores_history_and_work_without_private_files(self) -> None:
        meta = self._capture("codex")
        staged = self._stage(meta, "session", "codex")
        continuation = read_input(staged, "codex")
        self.assertEqual(continuation.mode, "session")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, continuation))
        self.assertEqual((new_root / WORKDIR_REL / "notes" / "ANALYSIS.md").read_text(), "verified observation")
        self.assertEqual(len(list((new_root / "home" / "sessions").rglob("*.jsonl"))), 1)
        self.assertFalse((new_root / WORKDIR_REL / "auth.json").exists())
        self.assertFalse((new_root / WORKDIR_REL / ".remote-request").exists())
        self.assertFalse((new_root / WORKDIR_REL / "original.bin").exists())
        self.assertFalse((new_root / WORKDIR_REL / "AGENTS.md").exists())

    def test_local_command_temp_is_ephemeral_across_native_resume(self) -> None:
        old_temp = self.workdir / ".command-tmp"
        old_temp.mkdir()
        (old_temp / "leftover.tmp").write_text("temporary tool output", encoding="utf-8")
        meta = self._capture("codex")
        staged = self._stage(meta, "session", "codex")
        continuation = read_input(staged, "codex")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, continuation))
        driver = object.__new__(CodexAppServer)
        driver.challenge = new_root / WORKDIR_REL
        driver.codex_home = new_root / "home"
        with patch.dict(os.environ, {
            "CTF_SOLVER_LOCAL_DESKTOP": "true", "CTF_SOLVER_EXTERNAL_SANDBOX": "false",
        }):
            command_temp = driver._command_temp_path()
            command_temp.mkdir(mode=0o700, exist_ok=False)
        self.assertFalse((command_temp / "leftover.tmp").exists())
        self.assertEqual((new_root / WORKDIR_REL / "solver.py").read_text(), "print('candidate')")
        self.assertEqual(len(list((new_root / "home" / "sessions").rglob("*.jsonl"))), 1)

    def test_older_snapshot_command_temp_file_is_ignored_on_resume(self) -> None:
        meta = self._capture("codex")
        archive = self.active / "continuation" / "snapshot.tar.gz"
        legacy = archive.with_name("legacy.tar.gz")
        with tarfile.open(archive, "r:gz") as source, tarfile.open(legacy, "w:gz") as target:
            for entry in source:
                with source.extractfile(entry) as content:
                    target.addfile(entry, content)
            leftover = b"old temporary tool output"
            entry = tarfile.TarInfo("workdir/.command-tmp/leftover.tmp")
            entry.size = len(leftover)
            target.addfile(entry, io.BytesIO(leftover))
        legacy.replace(archive)
        meta["archive_size"] = archive.stat().st_size
        meta["archive_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.active / "continuation" / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        staged = self._stage(meta, "session", "codex")
        continuation = read_input(staged, "codex")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, continuation))
        self.assertFalse((new_root / WORKDIR_REL / ".command-tmp").exists())
        self.assertEqual(len(list((new_root / "home" / "sessions").rglob("*.jsonl"))), 1)

    def test_remote_answer_keeps_same_provider_session(self) -> None:
        meta = self._capture("codex")
        source_id = "d" * 32
        store = self.root / "continuations"
        store.mkdir()
        shutil.copytree(self.active / "continuation", store / source_id)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE solver_continuations(
              source_job_id TEXT, owner_user_id TEXT, workspace_id TEXT,
              challenge_id TEXT, input_sha256 TEXT, archive_sha256 TEXT,
              archive_size INTEGER, session_id TEXT);
            CREATE TABLE solver_jobs(
              id TEXT, owner_user_id TEXT, workspace_id TEXT, challenge_id TEXT,
              released_ingested INTEGER, challenge_input_sha256 TEXT,
              challenge_base_sha256 TEXT, remote_mode TEXT, provider TEXT);
        """)
        db.execute("INSERT INTO solver_jobs VALUES(?,?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", 1,
                    INPUT_SHA256, "b" * 64, "unknown", "codex"))
        db.execute("INSERT INTO solver_continuations VALUES(?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", INPUT_SHA256,
                    meta["archive_sha256"], meta["archive_size"], SESSION_ID))
        coordinator = SimpleNamespace(_connect=lambda: db, continuations_dir=store)
        job = {
            "continuation_source_job_id": source_id, "job_mode": "solve",
            "retry_checkpoint_json": encode_checkpoint(RetryCheckpoint(
                revision=1, rejected_flags=(), private_notes="", prior_writeup="",
                reason="needs_remote",
            )),
            "owner_user_id": "owner", "workspace_id": "workspace",
            "challenge_id": "challenge", "challenge_base_sha256": "b" * 64,
            "challenge_input_sha256": "c" * 64, "remote_mode": "endpoint",
            "continuation_mode": "session",
        }
        continuation = SolverExchangeCoordinator._continuation_for_stage(coordinator, job)
        self.assertIsNotNone(continuation)
        self.assertEqual(continuation[3], "session")
        self.assertEqual(continuation[1]["input_sha256"], "c" * 64)
        job["retry_checkpoint_json"] = None
        job["challenge_base_sha256"] = "e" * 64
        self.assertIsNone(SolverExchangeCoordinator._continuation_for_stage(coordinator, job))

    def test_progress_refusal_retains_session_for_retry(self) -> None:
        settings = Settings(
            self.root / "data", self.root / "db", self.root / "config", self.root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        )
        initialize(settings)
        workspace, challenge, codex_account, claude_account = (uuid.uuid4().hex for _ in range(4))
        with closing(connect(settings)) as db, db:
            owner = db.execute("SELECT id FROM users LIMIT 1").fetchone()[0]
            db.execute(
                """INSERT INTO workspaces
                   (id,name,description,flag_format,open_challenge_after_create,
                    created_at,updated_at,owner_user_id)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (workspace, "Progress retry", "", None, 0, "2026-01-01", "2026-01-01", owner),
            )
            db.execute(
                """INSERT INTO challenges
                   (id,workspace_id,name,category,description,status,previous_status,
                    completion_source,flag,notes,remote,remote_mode,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (challenge, workspace, "Example", "rev", "Inspect the artifact", "pending",
                 None, None, None, "", "", "none", "2026-01-01", "2026-01-01"),
            )
            db.execute(
                """CREATE TABLE provider_accounts (
                   id TEXT PRIMARY KEY,provider TEXT NOT NULL,label TEXT NOT NULL,
                   selected INTEGER NOT NULL,model TEXT,reasoning_effort TEXT,
                   snapshot TEXT,checked_at REAL,created_at REAL NOT NULL,
                   owner_user_id TEXT NOT NULL,service_tier TEXT,ultracode INTEGER NOT NULL DEFAULT 0,
                   auth_kind TEXT NOT NULL DEFAULT 'oauth')"""
            )
            db.execute(
                """CREATE TABLE account_lifecycle_blocks (
                   owner_user_id TEXT PRIMARY KEY,account_id TEXT NOT NULL,started_at REAL NOT NULL)"""
            )
            for account_id, provider, model in (
                (codex_account, "codex", "gpt-6-sol"),
                (claude_account, "claude", "opus"),
            ):
                db.execute(
                    """INSERT INTO provider_accounts
                       (id,provider,label,selected,model,reasoning_effort,snapshot,created_at,owner_user_id)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (account_id, provider, "test", 1, model, "high",
                     json.dumps({"status": "authenticated"}), 1, owner),
                )
        coordinator = SolverExchangeCoordinator(
            settings.database_path, settings.data_dir, settings.data_dir / "accounts",
            settings.data_dir / "solver-exchange", enforce_host_ownership=False,
        )

        def enqueue(provider: str, account_id: str, model: str):
            return coordinator.enqueue(
                owner, workspace, challenge, provider=provider, expected_account_id=account_id,
                configuration_override=ModelConfiguration(provider, model, "high"),
            )

        first = enqueue("codex", codex_account, "gpt-6-sol")
        with closing(connect(settings)) as db:
            source = dict(db.execute("SELECT * FROM solver_jobs WHERE id=?", (first["id"],)).fetchone())
        history = self.old / "home" / "sessions" / "2026" / "11" / "04" / f"rollout-{SESSION_ID}.jsonl"
        history.parent.mkdir(parents=True)
        history.write_text('{"type":"message","content":"prior observation"}\n', encoding="utf-8")
        self.assertTrue(capture_snapshot(
            self.active, self.old, "codex", SESSION_ID,
            source["challenge_input_sha256"], self.baseline,
        ))
        (self.active / "state.json").write_text(json.dumps({
            "protocol": EXCHANGE_PROTOCOL,
            "job_id": first["id"],
            "private_notes": "Observed an input boundary and recorded the next check.",
        }), encoding="utf-8")
        events = self.active / "events"
        events.mkdir()
        (events / "00000001.json").write_text(json.dumps({
            "protocol": EXCHANGE_PROTOCOL,
            "job_id": first["id"],
            "sequence": 1,
            "kind": "released",
            "created_at": 1.0,
            "status": "refused",
            "terminal": True,
            "error": {
                "code": "premature_progress_response",
                "message": "The turn ended before a verified result.",
                "stage": "solve",
                "category": "provider",
                "retryable": True,
            },
        }), encoding="utf-8")
        self.assertTrue(coordinator._ingest_events(source, self.active))
        with closing(connect(settings)) as db, db:
            checkpoint = db.execute(
                "SELECT checkpoint_json FROM solver_retry_checkpoints WHERE challenge_id=?",
                (challenge,),
            ).fetchone()
            saved = db.execute(
                "SELECT session_id FROM solver_continuations WHERE challenge_id=?",
                (challenge,),
            ).fetchone()
            self.assertIsNotNone(checkpoint)
            self.assertEqual(saved["session_id"], SESSION_ID)
            self.assertEqual(decode_checkpoint(checkpoint["checkpoint_json"]).reason, "turn_limit")
            self.assertIn(
                "input boundary", decode_checkpoint(checkpoint["checkpoint_json"]).private_notes,
            )
            stored_job = db.execute(
                "SELECT status,released_ingested FROM solver_jobs WHERE id=?",
                (first["id"],),
            ).fetchone()
            self.assertEqual((stored_job["status"], stored_job["released_ingested"]), ("refused", 1))
        resumed = enqueue("codex", codex_account, "gpt-6-sol")
        self.assertEqual(resumed["continuation_mode"], "session")
        self.assertEqual(resumed["continuation_source_job_id"], first["id"])

        with closing(connect(settings)) as db, db:
            db.execute("UPDATE solver_jobs SET status='cancelled' WHERE id=?", (resumed["id"],))
            db.execute("UPDATE challenges SET status='failed' WHERE id=?", (challenge,))
        switched = enqueue("claude", claude_account, "opus")
        self.assertEqual(switched["continuation_mode"], "workspace")
        self.assertEqual(switched["continuation_source_job_id"], first["id"])

        # The new refusal reason must not relabel a failed job or a job that
        # already carries a candidate flag as an ordinary turn limit.
        for outcome in (
            {"status": "failed", "error": {"code": "premature_progress_response"}},
            {"status": "refused", "flag": "CTF{candidate}",
             "error": {"code": "premature_progress_response"}},
        ):
            with self.subTest(outcome=outcome):
                with closing(connect(settings)) as db, db:
                    db.execute(
                        "DELETE FROM solver_retry_checkpoints WHERE challenge_id=?",
                        (challenge,),
                    )
                coordinator._capture_private_notes(source, self.active, outcome)
                with closing(connect(settings)) as db:
                    checkpoint = db.execute(
                        "SELECT checkpoint_json FROM solver_retry_checkpoints WHERE challenge_id=?",
                        (challenge,),
                    ).fetchone()
                self.assertEqual(decode_checkpoint(checkpoint["checkpoint_json"]).reason, "provider_failure")

    def test_endpoint_rotation_after_unfinished_run_keeps_session(self) -> None:
        meta = self._capture("codex")
        source_id = "d" * 32
        store = self.root / "continuations"
        store.mkdir()
        shutil.copytree(self.active / "continuation", store / source_id)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE solver_continuations(
              source_job_id TEXT, owner_user_id TEXT, workspace_id TEXT,
              challenge_id TEXT, input_sha256 TEXT, archive_sha256 TEXT,
              archive_size INTEGER, session_id TEXT);
            CREATE TABLE solver_jobs(
              id TEXT, owner_user_id TEXT, workspace_id TEXT, challenge_id TEXT,
              released_ingested INTEGER, challenge_input_sha256 TEXT,
              challenge_base_sha256 TEXT, remote_mode TEXT, provider TEXT,
              challenge_description TEXT);
        """)
        db.execute("INSERT INTO solver_jobs VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", 1,
                    INPUT_SHA256, "b" * 64, "endpoint", "codex", None))
        db.execute("INSERT INTO solver_continuations VALUES(?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", INPUT_SHA256,
                    meta["archive_sha256"], meta["archive_size"], SESSION_ID))
        coordinator = SimpleNamespace(_connect=lambda: db, continuations_dir=store)
        job = {
            "continuation_source_job_id": source_id, "job_mode": "solve",
            "owner_user_id": "owner", "workspace_id": "workspace",
            "challenge_id": "challenge", "challenge_base_sha256": "b" * 64,
            "challenge_input_sha256": "c" * 64, "remote_mode": "endpoint",
            "continuation_mode": "session",
        }
        for reason in ("cancelled", "timeout", "provider_failure", "turn_limit"):
            with self.subTest(reason=reason):
                job["retry_checkpoint_json"] = encode_checkpoint(RetryCheckpoint(
                    revision=1, rejected_flags=(), private_notes="", prior_writeup="",
                    reason=reason,
                ))
                continuation = SolverExchangeCoordinator._continuation_for_stage(coordinator, job)
                self.assertIsNotNone(continuation)
                self.assertEqual(continuation[3], "session")
                self.assertEqual(continuation[1]["input_sha256"], "c" * 64)
        # A follow-up has a completed checkpoint even when its source was an
        # unfinished solve. Its explicit source binding may still resume the
        # same native session after an endpoint-only rotation.
        job["followup_source_job_id"] = source_id
        job["retry_checkpoint_json"] = encode_checkpoint(RetryCheckpoint(
            revision=1, rejected_flags=(), private_notes="", prior_writeup="",
            reason="completed",
        ))
        continuation = SolverExchangeCoordinator._continuation_for_stage(coordinator, job)
        self.assertIsNotNone(continuation)
        self.assertEqual(continuation[3], "session")
        self.assertEqual(continuation[1]["input_sha256"], "c" * 64)
        del job["followup_source_job_id"]
        self.assertIsNone(SolverExchangeCoordinator._continuation_for_stage(coordinator, job))
        job["retry_checkpoint_json"] = encode_checkpoint(RetryCheckpoint(
            revision=1, rejected_flags=(), private_notes="", prior_writeup="",
            reason="cancelled",
        ))
        job["challenge_base_sha256"] = "e" * 64
        self.assertIsNone(SolverExchangeCoordinator._continuation_for_stage(coordinator, job))
        job["challenge_base_sha256"] = "b" * 64
        job["remote_mode"] = "none"
        self.assertIsNone(SolverExchangeCoordinator._continuation_for_stage(coordinator, job))

    def test_followup_description_port_rotation_restores_real_bundle(self) -> None:
        meta = self._capture("codex")
        source_id = "e" * 32
        store = self.root / "continuations"
        store.mkdir()
        shutil.copytree(self.active / "continuation", store / source_id)
        old_description = "Find the flag at http://vm.example:1001/"
        new_description = "Find the flag at http://vm.example:2002/"
        current = {
            "name": "DreamFlow", "category": "web", "description": new_description,
            "flag_format": "CTF{...}", "attachments": [],
            "remote": "http://vm.example:2002/", "remote_mode": "endpoint",
        }
        current_base = {k: v for k, v in current.items() if k not in {"remote", "remote_mode"}}
        source_base = {**current_base, "description": old_description}
        old_base_sha = hashlib.sha256(_json_bytes(source_base)).hexdigest()
        new_base_sha = hashlib.sha256(_json_bytes(current_base)).hexdigest()
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE solver_continuations(
              source_job_id TEXT, owner_user_id TEXT, workspace_id TEXT,
              challenge_id TEXT, input_sha256 TEXT, archive_sha256 TEXT,
              archive_size INTEGER, session_id TEXT);
            CREATE TABLE solver_jobs(
              id TEXT, owner_user_id TEXT, workspace_id TEXT, challenge_id TEXT,
              released_ingested INTEGER, challenge_input_sha256 TEXT,
              challenge_base_sha256 TEXT, remote_mode TEXT, provider TEXT,
              challenge_description TEXT);
        """)
        db.execute("INSERT INTO solver_jobs VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", 1,
                    INPUT_SHA256, old_base_sha, "endpoint", "codex", old_description))
        db.execute("INSERT INTO solver_continuations VALUES(?,?,?,?,?,?,?,?)",
                   (source_id, "owner", "workspace", "challenge", INPUT_SHA256,
                    meta["archive_sha256"], meta["archive_size"], SESSION_ID))
        coordinator = SimpleNamespace(_connect=lambda: db, continuations_dir=store)
        job = {
            "continuation_source_job_id": source_id, "followup_source_job_id": source_id,
            "job_mode": "solve", "owner_user_id": "owner", "workspace_id": "workspace",
            "challenge_id": "challenge", "challenge_base_sha256": new_base_sha,
            "challenge_input_sha256": "c" * 64, "remote_mode": "endpoint",
            "continuation_mode": "session",
            "retry_checkpoint_json": encode_checkpoint(RetryCheckpoint(
                revision=1, rejected_flags=(), private_notes="", prior_writeup="",
                reason="completed",
            )),
        }
        with patch("ctf_agent.solver_exchange._challenge_input_payload", return_value=current):
            continuation = SolverExchangeCoordinator._continuation_for_stage(coordinator, job)
        self.assertIsNotNone(continuation)
        self.assertEqual(continuation[3], "session")
        self.assertEqual(continuation[1]["input_sha256"], "c" * 64)

        # A new endpoint in a suffix cannot carry unrelated changed material.
        current["description"] = (
            old_description + "\nDifferent artifact. Connect http://vm.example:2002/"
        )
        current_base["description"] = current["description"]
        job["challenge_base_sha256"] = hashlib.sha256(_json_bytes(current_base)).hexdigest()
        with patch("ctf_agent.solver_exchange._challenge_input_payload", return_value=current):
            self.assertIsNone(SolverExchangeCoordinator._continuation_for_stage(coordinator, job))

    def test_cross_provider_handoff_carries_work_but_not_session_history(self) -> None:
        meta = self._capture("codex")
        staged = self._stage(meta, "workspace", "codex")
        continuation = read_input(staged, "claude")
        self.assertEqual(continuation.mode, "workspace")
        self.assertEqual(continuation.session_id, "")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, continuation))
        self.assertEqual((new_root / WORKDIR_REL / "solver.py").read_text(), "print('candidate')")
        self.assertFalse((new_root / "home" / "sessions").exists())
        self.assertFalse((new_root / "home" / "claude").exists())

    def test_small_derived_tmp_files_survive_retry_but_caches_and_secrets_do_not(self) -> None:
        derived = self.workdir / "tmp" / "gate-models"
        derived.mkdir(parents=True)
        (derived / "events.bin").write_bytes(b"reusable-analysis-data")
        (self.workdir / "solver.py").write_text(
            "from pathlib import Path\nprint((Path(__file__).parent / 'tmp/gate-models/events.bin').read_text())\n",
            encoding="utf-8",
        )
        (derived / ".env").write_text("secret", encoding="utf-8")
        try:
            (derived / "link.bin").symlink_to(derived / "events.bin")
        except OSError:  # Windows without Developer Mode cannot create links.
            pass
        cache = self.workdir / "tmp" / "cache"
        cache.mkdir()
        (cache / "large.bin").write_bytes(b"cache")
        (self.workdir / "tmp" / "oversize.bin").write_bytes(b"x" * (8 * 1024 * 1024 + 1))
        meta = self._capture("codex")
        staged = self._stage(meta, "workspace", "codex")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, read_input(staged, "claude")))
        retained = new_root / WORKDIR_REL / "tmp"
        self.assertEqual((retained / "gate-models" / "events.bin").read_bytes(), b"reusable-analysis-data")
        replay = subprocess.run(
            [sys.executable, "solver.py"], cwd=new_root / WORKDIR_REL,
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(replay.stdout.strip(), "reusable-analysis-data")
        self.assertFalse((retained / "gate-models" / ".env").exists())
        self.assertFalse((retained / "gate-models" / "link.bin").exists())
        self.assertFalse((retained / "cache" / "large.bin").exists())
        self.assertFalse((retained / "oversize.bin").exists())

    def test_claude_native_resume_restores_project_session(self) -> None:
        meta = self._capture("claude")
        staged = self._stage(meta, "session", "claude")
        continuation = read_input(staged, "claude")
        new_root = self._new_root()
        self.assertTrue(restore_snapshot(staged, new_root, continuation))
        self.assertEqual(len(list((new_root / "home" / "claude" / "projects").rglob("*.jsonl"))), 1)

    def test_corrupt_archive_never_restores_partial_workspace(self) -> None:
        meta = self._capture("codex")
        staged = self._stage(meta, "session", "codex")
        archive = staged / "continuation-input" / "snapshot.tar.gz"
        with archive.open("ab") as stream:
            stream.write(b"corruption")
        new_root = self._new_root()
        self.assertFalse(restore_snapshot(staged, new_root, read_input(staged, "codex")))
        self.assertFalse((new_root / WORKDIR_REL / "solver.py").exists())

    def test_codex_native_resume_is_confirmed_only_after_matching_thread(self) -> None:
        driver = object.__new__(CodexAppServer)
        driver.thread_id = None
        driver.resume_thread_id = SESSION_ID
        driver.challenge = self.workdir
        events = []
        driver.continuation_event = events.append
        driver._sandbox_parameters = lambda *args, **kwargs: {"sandbox": "workspace-write"}
        seen = []

        async def request(method, params):
            seen.append((method, params))
            return {"thread": {"id": SESSION_ID, "ephemeral": False}}

        driver.request = request
        manifest = SimpleNamespace(
            configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
            network_enabled=True,
        )
        self.assertEqual(asyncio.run(driver._thread(manifest)), SESSION_ID)
        self.assertEqual([item[0] for item in seen], ["thread/resume"])
        self.assertEqual(seen[0][1]["threadId"], SESSION_ID)
        self.assertEqual(events, ["session_resumed"])

    def test_codex_rejected_resume_keeps_workspace_and_starts_new_thread(self) -> None:
        driver = object.__new__(CodexAppServer)
        driver.thread_id = None
        driver.resume_thread_id = SESSION_ID
        driver.challenge = self.workdir
        events = []
        driver.continuation_event = events.append
        driver._sandbox_parameters = lambda *args, **kwargs: {"sandbox": "workspace-write"}
        driver.rate_limit_context = None
        seen = []

        async def request(method, params):
            seen.append(method)
            if method == "thread/resume":
                raise AppServerFailure({
                    "code": -32600,
                    "message": f"no rollout found for thread id {SESSION_ID}",
                })
            return {"thread": {"id": "new-thread"}, "model": "gpt-6-sol"}

        driver.request = request
        manifest = SimpleNamespace(
            configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
            network_enabled=True,
        )
        self.assertEqual(asyncio.run(driver._thread(manifest)), "new-thread")
        self.assertEqual(seen, ["thread/resume", "thread/start"])
        self.assertEqual(events, ["workspace_restored"])
        self.assertIsNone(driver.resume_thread_id)

    def test_codex_other_invalid_request_preserves_session(self) -> None:
        for message in (
            "invalid config",
            "no rollout found for thread id 00000000-0000-0000-0000-000000000000",
        ):
            with self.subTest(message=message):
                driver = object.__new__(CodexAppServer)
                driver.thread_id = None
                driver.resume_thread_id = SESSION_ID
                driver.challenge = self.workdir
                events = []
                driver.continuation_event = events.append
                driver._sandbox_parameters = lambda *args, **kwargs: {"sandbox": "workspace-write"}
                seen = []

                async def request(method, params):
                    seen.append(method)
                    raise AppServerFailure({"code": -32600, "message": message})

                driver.request = request
                manifest = SimpleNamespace(
                    configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
                    network_enabled=True,
                )
                with self.assertRaises(AppServerFailure) as raised:
                    asyncio.run(driver._thread(manifest))
                self.assertEqual(raised.exception.payload["message"], message)
                self.assertEqual(seen, ["thread/resume"])
                self.assertEqual(events, [])
                self.assertEqual(driver.resume_thread_id, SESSION_ID)

    def test_codex_transient_resume_failure_preserves_session(self) -> None:
        driver = object.__new__(CodexAppServer)
        driver.thread_id = None
        driver.resume_thread_id = SESSION_ID
        driver.challenge = self.workdir
        events = []
        driver.continuation_event = events.append
        driver._sandbox_parameters = lambda *args, **kwargs: {"sandbox": "workspace-write"}
        seen = []

        async def request(method, params):
            seen.append(method)
            raise AppServerFailure({"code": "provider_unavailable", "retryable": True})

        driver.request = request
        manifest = SimpleNamespace(
            configuration=ModelConfiguration("codex", "gpt-6-sol", "high"),
            network_enabled=True,
        )
        with self.assertRaises(AppServerFailure) as raised:
            asyncio.run(driver._thread(manifest))
        self.assertEqual(raised.exception.payload["code"], "provider_unavailable")
        self.assertEqual(seen, ["thread/resume"])
        self.assertEqual(events, [])
        self.assertEqual(driver.resume_thread_id, SESSION_ID)
        self.assertEqual(_snapshot_session_id(driver), SESSION_ID)
        history = self.old / "home" / "sessions" / "2026" / "11" / "04" / f"rollout-{SESSION_ID}.jsonl"
        history.parent.mkdir(parents=True)
        history.write_text('{"type":"message"}\n', encoding="utf-8")
        self.assertTrue(capture_snapshot(
            self.active, self.old, "codex", _snapshot_session_id(driver),
            INPUT_SHA256, self.baseline,
        ))
        meta = json.loads((self.active / "continuation" / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["session_id"], SESSION_ID)

    def test_claude_resume_rejection_retries_once_as_fresh_session(self) -> None:
        driver = ClaudePrintDriver(
            self.old / "home", self.workdir,
            ModelConfiguration("claude", "opus", "high"),
            expected_version="1.2.3", command_prefix=["claude"],
        )
        driver.resume_session_id = SESSION_ID
        events = []
        driver.continuation_event = events.append
        seen = []

        async def turn_once(manifest, prompt, schema, cancelled, progress):
            seen.append(driver.resume_session_id)
            if len(seen) == 1:
                raise AppServerFailure({"code": "provider_session_not_found"})
            return {"flag": "", "private_notes": "rechecked work"}

        driver._turn_once = turn_once
        manifest = SimpleNamespace(job_id="b" * 32)

        async def progress(*args, **kwargs):
            pass

        result = asyncio.run(driver._turn(manifest, "continue", {}, asyncio.Event(), progress))
        self.assertEqual(result["private_notes"], "rechecked work")
        self.assertEqual(seen, [SESSION_ID, None])
        self.assertEqual(events, ["workspace_restored"])
        self.assertTrue(driver.resume_fallback_attempted)

    def test_checkpoint_summary_keeps_bounded_subagent_observations(self) -> None:
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE solver_job_events("
            "job_id TEXT, sequence INTEGER, kind TEXT, event_json TEXT, created_at REAL)"
        )
        job_id = "c" * 32
        events = [
            {"kind": "activity", "phase": "completed", "tool": "analysis",
             "agent_id": "root", "message": "root hypothesis"},
            *(
                {"kind": "activity", "phase": "completed", "tool": "analysis",
                 "agent_id": "child-a", "message": f"child finding {index}"}
                for index in range(20)
            ),
        ]
        db.executemany(
            "INSERT INTO solver_job_events VALUES(?,?,?,?,?)",
            ((job_id, index, "activity", json.dumps(event), index)
             for index, event in enumerate(events, 1)),
        )
        summary = _activity_checkpoint_summary(db, job_id)
        self.assertIn("root hypothesis", summary)
        self.assertIn("Subagent child-a Model observation", summary)
        self.assertEqual(summary.count("Subagent child-a"), 8)
        self.assertLessEqual(len(summary.encode("utf-8")), 12 * 1024)

    def test_linked_evidence_requires_opt_in_current_source_and_accepted_flag(self) -> None:
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript(DATABASE_SCHEMA)
        db.execute("ALTER TABLE workspaces ADD COLUMN owner_user_id TEXT")
        db.executescript(SOLVER_SCHEMA)
        db.execute("INSERT INTO users(id,username,password_hash,role,created_at) "
                   "VALUES('owner','owner','hash','admin','now')")
        db.execute("INSERT INTO workspaces(id,name,created_at,updated_at,owner_user_id) "
                   "VALUES('workspace','workspace','now','now','owner')")
        for challenge_id, name, flag in (
            ("target", "Target", None), ("source", "Source", "CTF{accepted}"),
        ):
            db.execute(
                """INSERT INTO challenges(id,workspace_id,name,category,description,
                     status,completion_source,flag,notes,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (challenge_id, "workspace", name, "web", "private description",
                 "solved" if challenge_id == "source" else "pending",
                 "agent" if challenge_id == "source" else None, flag,
                 "private source notes", "now", "revision-1"),
            )
        db.execute("INSERT INTO challenge_relations VALUES('workspace','source','target','now')")
        self.assertEqual(_related_evidence_context(db, "owner", "workspace", "target"), "")
        db.execute(
            """INSERT INTO challenge_evidence_shares
               (workspace_id,target_challenge_id,source_challenge_id,
                observation,include_flag,source_updated_at,verified_by_user_id,verified_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            ("workspace", "target", "source", "The boundary check is after decode.",
             1, "revision-1", "owner", "now"),
        )
        before_proof = json.loads(_related_evidence_context(db, "owner", "workspace", "target"))
        self.assertEqual(before_proof[0]["observation"], "The boundary check is after decode.")
        self.assertNotIn("flag", before_proof[0])
        db.execute(
            """INSERT INTO solver_jobs
               (id,owner_user_id,workspace_id,challenge_id,account_id,provider,
                model,reasoning_effort,status,flag,released_ingested,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("d" * 32, "owner", "workspace", "source", "account", "codex",
             "gpt-6-sol", "high", "completed", "CTF{accepted}", 1, 1, 1),
        )
        shared = json.loads(_related_evidence_context(db, "owner", "workspace", "target"))
        self.assertEqual(shared[0]["flag"], "CTF{accepted}")
        self.assertEqual(shared[0]["flag_provenance"], "agent_accepted")
        self.assertNotIn("private description", str(shared))
        self.assertNotIn("private source notes", str(shared))
        self.assertEqual(_related_evidence_context(db, "other", "workspace", "target"), "")

        db.execute("UPDATE solver_jobs SET flag_rejected_at=2 WHERE challenge_id='source'")
        rejected = json.loads(_related_evidence_context(db, "owner", "workspace", "target"))
        self.assertNotIn("flag", rejected[0])
        db.execute("UPDATE solver_jobs SET flag_rejected_at=NULL WHERE challenge_id='source'")
        db.execute("UPDATE challenge_evidence_shares SET include_flag=0 WHERE source_challenge_id='source'")
        unselected = json.loads(_related_evidence_context(db, "owner", "workspace", "target"))
        self.assertNotIn("flag", unselected[0])
        db.execute("UPDATE challenge_evidence_shares SET include_flag=1 WHERE source_challenge_id='source'")
        db.execute("UPDATE challenges SET completion_source='manual' WHERE id='source'")
        manual = json.loads(_related_evidence_context(db, "owner", "workspace", "target"))
        self.assertNotIn("flag", manual[0])
        db.execute("UPDATE challenges SET completion_source='agent' WHERE id='source'")
        db.execute(
            "UPDATE challenge_evidence_shares SET observation=? WHERE source_challenge_id='source'",
            ("Credential sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 was pasted.",),
        )
        redacted = _related_evidence_context(db, "owner", "workspace", "target")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz0123456789", redacted)
        self.assertIn("[redacted credential]", redacted)

        db.execute("UPDATE challenges SET updated_at='revision-2' WHERE id='source'")
        self.assertEqual(_related_evidence_context(db, "owner", "workspace", "target"), "")
        db.execute("UPDATE challenges SET updated_at='revision-1',status='running' WHERE id='source'")
        self.assertEqual(_related_evidence_context(db, "owner", "workspace", "target"), "")
        db.execute("UPDATE challenges SET status='solved' WHERE id='source'")
        db.execute("DELETE FROM challenge_relations")
        self.assertEqual(_related_evidence_context(db, "owner", "workspace", "target"), "")


if __name__ == "__main__":
    unittest.main()
