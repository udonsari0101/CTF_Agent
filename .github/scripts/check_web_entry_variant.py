"""Offline contract for the opt-in web entry experiment and its job record."""

from __future__ import annotations

import json
import hashlib
import sys
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.db import Settings, connect, initialize  # noqa: E402
from ctf_agent.solver import ModelConfiguration  # noqa: E402
from ctf_agent.solver_exchange import SCHEMA, ExchangeError, SolverExchangeCoordinator  # noqa: E402
from ctf_agent.solver_service import SolveInput  # noqa: E402
from ctf_agent.solver_worker import JobManifest  # noqa: E402


class WebEntryVariantTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.settings = Settings(
            root / "data", root / "db", root / "config", root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        )
        initialize(self.settings)
        with closing(connect(self.settings)) as db, db:
            self.owner = db.execute("SELECT id FROM users LIMIT 1").fetchone()[0]
            self.workspace = uuid.uuid4().hex
            self.account = uuid.uuid4().hex
            db.execute(
                """INSERT INTO workspaces
                   (id,name,description,flag_format,open_challenge_after_create,
                    created_at,updated_at,owner_user_id)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (self.workspace, "Web entry", "", None, 0, "2026-01-01", "2026-01-01", self.owner),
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
            db.execute(
                """INSERT INTO provider_accounts
                   (id,provider,label,selected,model,reasoning_effort,snapshot,created_at,owner_user_id)
                   VALUES(?,'codex','fixture',1,'gpt-6-sol','medium',?,1,?)""",
                (self.account, json.dumps({"status": "authenticated"}), self.owner),
            )
        self.coordinator = SolverExchangeCoordinator(
            self.settings.database_path, self.settings.data_dir,
            self.settings.data_dir / "accounts", self.settings.data_dir / "solver-exchange",
            enforce_host_ownership=False,
        )

    def challenge(self) -> str:
        challenge = uuid.uuid4().hex
        with closing(connect(self.settings)) as db, db:
            db.execute(
                """INSERT INTO challenges
                   (id,workspace_id,name,category,description,status,previous_status,
                    completion_source,flag,notes,remote,remote_mode,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (challenge, self.workspace, "web fixture", "web", "Observe a normal request.",
                 "stopped", None, None, None, "", "", "none", "2026-01-01", "2026-01-01"),
            )
        return challenge

    def enqueue(self, challenge: str, **kwargs: object) -> dict:
        return self.coordinator.enqueue(
            self.owner, self.workspace, challenge,
            provider="codex", expected_account_id=self.account,
            configuration_override=ModelConfiguration("codex", "gpt-6-sol", "medium"),
            **kwargs,
        )

    def test_default_and_explicit_variant_are_persisted_and_public(self) -> None:
        self.assertIsNone(SolveInput().web_entry)
        self.assertEqual(SolveInput(web_entry="quick").web_entry, "quick")
        for requested, expected in ((None, "full"), ("full", "full"), ("quick", "quick")):
            job = self.enqueue(self.challenge(), web_entry=requested)
            self.assertEqual(job["web_entry"], expected)
            self.assertEqual(self.coordinator.get(job["id"], self.owner)["web_entry"], expected)
            with closing(connect(self.settings)) as db:
                stored = db.execute("SELECT web_entry FROM solver_jobs WHERE id=?", (job["id"],)).fetchone()[0]
            self.assertEqual(stored, expected)

    def test_invalid_variant_is_rejected_before_mutation(self) -> None:
        challenge = self.challenge()
        for bad in ("short", "", 1, False):
            with self.subTest(value=bad), self.assertRaises(ExchangeError) as caught:
                self.enqueue(challenge, web_entry=bad)
            self.assertEqual(caught.exception.code, "invalid_web_entry")
        with closing(connect(self.settings)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM solver_jobs").fetchone()[0], 0)

    def test_staged_manifest_and_worker_keep_quick_selection(self) -> None:
        job = self.enqueue(self.challenge(), web_entry="quick")
        with closing(connect(self.settings)) as db:
            row = dict(db.execute("SELECT * FROM solver_jobs WHERE id=?", (job["id"],)).fetchone())
        auth = Path(self.temp.name) / "auth.json"
        auth.write_bytes(b"{}")
        auth.chmod(0o600)

        def copy_auth(_job: dict, destination: Path, *, expected_size: int) -> str:
            self.assertEqual(expected_size, 2)
            destination.write_bytes(b"{}")
            return hashlib.sha256(b"{}").hexdigest()

        with (patch.object(self.coordinator, "_auth_source", return_value=auth),
              patch.object(self.coordinator, "_continuation_for_stage", return_value=None),
              patch.object(self.coordinator, "_copy_attachments", return_value=None),
              patch.object(self.coordinator, "_is_cancelled", return_value=False),
              patch.object(self.coordinator, "_stage_records", return_value=(
                  {"name": "web fixture", "description": "Observe a normal request.",
                   "category": "web", "remote_mode": "none"}, [])),
              patch.object(self.coordinator, "_copy_auth", side_effect=copy_auth)):
            self.coordinator._stage_initial(row, "fixture-worker")
        active = self.coordinator.exchange / "active"
        manifest_json = json.loads((active / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest_json["web_entry"], "quick")
        self.assertEqual(JobManifest.load(active).web_entry, "quick")

    def test_historical_schema_migrates_to_full(self) -> None:
        root = Path(self.temp.name) / "old"
        settings = Settings(
            root / "data", root / "db", root / "config", root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        )
        initialize(settings)
        column = "    web_entry TEXT NOT NULL DEFAULT 'full' CHECK(web_entry IN ('full','quick')),\n"
        self.assertIn(column, SCHEMA)
        old_schema = SCHEMA.replace(column, "")
        with closing(connect(settings)) as db, db:
            db.executescript(old_schema)
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,provider,
                    model,reasoning_effort,status,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','gpt-6-sol','medium','failed',1,1)""",
                (uuid.uuid4().hex, "owner", "workspace", "challenge", "account"),
            )
        SolverExchangeCoordinator(
            settings.database_path, settings.data_dir,
            settings.data_dir / "accounts", settings.data_dir / "solver-exchange",
            enforce_host_ownership=False,
        )
        with closing(connect(settings)) as db:
            self.assertEqual(db.execute("SELECT web_entry FROM solver_jobs").fetchone()[0], "full")


if __name__ == "__main__":
    unittest.main()
