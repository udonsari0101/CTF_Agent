"""A new VM address preserves a bounded continuation for the same challenge."""

from __future__ import annotations

import json
import sys
import tempfile
import uuid
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.db import Settings, connect, initialize  # noqa: E402
from ctf_agent.solver import ModelConfiguration  # noqa: E402
from ctf_agent.solver_exchange import SolverExchangeCoordinator  # noqa: E402
from ctf_agent.solver_retry import encode_checkpoint, merge_continuation  # noqa: E402


def check_rotation(*, change_brief: bool, saved_session: bool = False,
                   description_endpoint: bool = False, followup: bool = False,
                   append_unrelated: bool = False) -> None:
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        settings = Settings(
            root / "data", root / "db", root / "config", root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        )
        initialize(settings)
        workspace, challenge, account = (uuid.uuid4().hex for _ in range(3))
        with closing(connect(settings)) as db, db:
            owner = db.execute("SELECT id FROM users LIMIT 1").fetchone()[0]
            db.execute(
                """INSERT INTO workspaces
                   (id,name,description,flag_format,open_challenge_after_create,
                    created_at,updated_at,owner_user_id)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (workspace, "Endpoint rotation", "", None, 0, "2026-01-01", "2026-01-01", owner),
            )
            db.execute(
                """INSERT INTO challenges
                   (id,workspace_id,name,category,description,status,previous_status,
                    completion_source,flag,notes,remote,remote_mode,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (challenge, workspace, "Black box", "web",
                 "Find the flag at http://vm.example:1001/" if description_endpoint else "Find the flag",
                 "pending", None, None, None, "", "http://vm.example:1001/",
                 "endpoint", "2026-01-01", "2026-01-01"),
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
                   VALUES(?,'codex','test',1,'gpt-6-sol','xhigh',?,1,?)""",
                (account, json.dumps({"status": "authenticated"}), owner),
            )
        coordinator = SolverExchangeCoordinator(
            settings.database_path, settings.data_dir, settings.data_dir / "accounts",
            settings.data_dir / "solver-exchange", enforce_host_ownership=False,
        )

        def enqueue(**extra):
            return coordinator.enqueue(
                owner, workspace, challenge, provider="codex", expected_account_id=account,
                configuration_override=ModelConfiguration("codex", "gpt-6-sol", "xhigh"),
                **extra,
            )

        first = enqueue()
        with closing(connect(settings)) as db, db:
            source = db.execute(
                "SELECT challenge_input_sha256,challenge_base_sha256 FROM solver_jobs WHERE id=?",
                (first["id"],),
            ).fetchone()
            checkpoint = encode_checkpoint(merge_continuation(
                None, "Observed one route and a failed readback; inspect the next consumer.",
                "turn_limit",
            ))
            db.execute(
                "UPDATE solver_jobs SET status='refused',released_ingested=1,error_json=?,private_notes=? WHERE id=?",
                (json.dumps({"code": "flag_not_submitted"}),
                 "Observed one route and a failed readback; inspect the next consumer.",
                 first["id"]),
            )
            db.execute("UPDATE challenges SET status='failed',remote=? WHERE id=?",
                       ("http://vm.example:2002/", challenge))
            if description_endpoint:
                db.execute(
                    "UPDATE challenges SET description='Find the flag at http://vm.example:2002/' WHERE id=?",
                    (challenge,),
                )
            if append_unrelated:
                db.execute(
                    """UPDATE challenges SET description=? WHERE id=?""",
                    ("Find the flag at http://vm.example:1001/\n"
                     "Different artifact. Connect http://vm.example:2002/", challenge),
                )
            if change_brief:
                db.execute("UPDATE challenges SET description='Different source material' WHERE id=?",
                           (challenge,))
            db.execute(
                """INSERT INTO solver_retry_checkpoints
                   (challenge_id,workspace_id,owner_user_id,checkpoint_json,input_sha256,
                    base_input_sha256,source_remote_mode,source_job_id,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (challenge, workspace, owner, checkpoint, source["challenge_input_sha256"],
                 source["challenge_base_sha256"], "endpoint", first["id"], 1, 1),
            )
            if saved_session:
                db.execute(
                    """INSERT INTO solver_continuations
                       (challenge_id,workspace_id,owner_user_id,source_job_id,
                        input_sha256,archive_sha256,archive_size,session_id,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (challenge, workspace, owner, first["id"],
                     source["challenge_input_sha256"], "a" * 64, 1,
                     uuid.uuid4().hex, 1),
                )
        followup_args = {
            "followup_source_job_id": first["id"],
            "followup_prompt": "Continue with the renewed endpoint",
        } if followup else {}
        if (change_brief or append_unrelated) and followup:
            try:
                enqueue(**followup_args)
            except Exception as exc:
                assert getattr(exc, "code", None) == "followup_input_changed", exc
            else:
                raise AssertionError("changed source material accepted as a follow-up")
            return
        resumed = enqueue(**followup_args)
        if change_brief:
            assert resumed["continuation_mode"] == "fresh"
            assert resumed["continuation_source_job_id"] is None
        else:
            assert resumed["continuation_mode"] == ("session" if saved_session else "checkpoint")
            assert resumed["continuation_source_job_id"] == first["id"]
            assert coordinator.get(resumed["id"], owner)["retry_checkpoint"] is not None


if __name__ == "__main__":
    check_rotation(change_brief=False)
    check_rotation(change_brief=False, saved_session=True)
    check_rotation(change_brief=False, description_endpoint=True)
    check_rotation(change_brief=False, description_endpoint=True, followup=True)
    check_rotation(change_brief=False, description_endpoint=True, saved_session=True, followup=True)
    check_rotation(change_brief=True)
    check_rotation(change_brief=True, saved_session=True)
    check_rotation(change_brief=True, description_endpoint=True, saved_session=True, followup=True)
    check_rotation(change_brief=False, saved_session=True, followup=True, append_unrelated=True)
    print("Endpoint rotation preserves same-challenge history and rejects changed source: passed")
