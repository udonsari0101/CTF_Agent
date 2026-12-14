"""A finished solve accepts a follow-up without changing its challenge result."""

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
from ctf_agent.solver_exchange import (  # noqa: E402
    ExchangeError, SolverExchangeCoordinator, _validate_event,
)
from ctf_agent.solver_retry import decode_checkpoint  # noqa: E402
from ctf_agent.solver_worker import EXCHANGE_PROTOCOL, EventWriter, _emit_text_activity  # noqa: E402


def expect_error(action, code: str) -> None:
    try:
        action()
    except ExchangeError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected {code}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ctf-agent-followup-") as name:
        root = Path(name)
        event_job = uuid.uuid4().hex
        (root / "activity").mkdir()
        writer = EventWriter(root / "activity", event_job)
        question = "확인" * 3000
        events = []
        original_emit = writer.emit

        def capture(kind, **fields):
            event = original_emit(kind, **fields)
            events.append(event)
            return event

        writer.emit = capture
        _emit_text_activity(writer, tool="tool", summary="User follow-up", value=question)
        assert len(events) > 1
        assert len({event["activity_id"] for event in events}) == 1
        assert "".join(event["message"] for event in events) == question
        for event in events:
            _validate_event(event, event_job, event["sequence"])
        events.clear()
        _emit_text_activity(writer, tool="analysis", summary="Model response", value=question)
        assert "".join(event["message"] for event in events) == question
        for event in events:
            _validate_event(event, event_job, event["sequence"])
        settings = Settings(
            root / "data", root / "db", root / "config", root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        )
        initialize(settings)
        with closing(connect(settings)) as db, db:
            owner = db.execute("SELECT id FROM users LIMIT 1").fetchone()[0]
            workspace, challenge, account = (uuid.uuid4().hex for _ in range(3))
            db.execute(
                """INSERT INTO workspaces
                   (id,name,description,flag_format,open_challenge_after_create,
                    created_at,updated_at,owner_user_id)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (workspace, "Follow-up", "", None, 0, "2026-01-01", "2026-01-01", owner),
            )
            db.execute(
                """INSERT INTO challenges
                   (id,workspace_id,name,category,description,status,previous_status,
                    completion_source,flag,notes,remote,remote_mode,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (challenge, workspace, "Example", "rev", "Inspect artifact", "pending",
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
            db.execute(
                """UPDATE solver_jobs SET status='completed',released_ingested=1,
                   released_at=42,private_notes='Observed local result.' WHERE id=?""",
                (first["id"],),
            )
            db.execute(
                """UPDATE challenges SET status='solved',completion_source='agent',
                   flag='CTF{example}' WHERE id=?""", (challenge,),
            )
        source = coordinator.get(first["id"], owner)
        assert source["configuration"]["provider"] == "codex"
        assert source["released_at"] == 42
        assert source["followup_prompt"] is None
        followup = enqueue(followup_source_job_id=first["id"], followup_prompt="Explain step two")
        assert followup["followup_source_job_id"] == first["id"]
        assert followup["continuation_source_job_id"] == first["id"]
        assert coordinator.get(followup["id"], owner)["followup_prompt"] == "Explain step two"
        with closing(connect(settings)) as db:
            row = db.execute(
                "SELECT followup_prompt,retry_checkpoint_json FROM solver_jobs WHERE id=?",
                (followup["id"],),
            ).fetchone()
            challenge_row = db.execute(
                "SELECT status,flag FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert row["followup_prompt"] == "Explain step two"
            assert decode_checkpoint(row["retry_checkpoint_json"]).private_notes == "Observed local result."
            assert (challenge_row["status"], challenge_row["flag"]) == ("solved", "CTF{example}")
        coordinator.cancel(followup["id"], owner)
        with closing(connect(settings)) as db:
            challenge_row = db.execute(
                "SELECT status,flag FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert (challenge_row["status"], challenge_row["flag"]) == ("solved", "CTF{example}")
        staged_followup = enqueue(
            followup_source_job_id=first["id"], followup_prompt="Explain step three",
        )
        claimed = coordinator._claim_next("offline-worker")
        assert claimed and claimed["id"] == staged_followup["id"]
        with closing(connect(settings)) as db:
            challenge_row = db.execute(
                "SELECT status,flag,completion_source FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert tuple(challenge_row) == ("solved", "CTF{example}", "agent")
        running_event = {
            "protocol": EXCHANGE_PROTOCOL, "job_id": claimed["id"],
            "sequence": 1, "kind": "status", "created_at": 1.0, "status": "running",
        }
        coordinator._commit_event(claimed, _validate_event(running_event, claimed["id"], 1))
        released_event = {
            "protocol": EXCHANGE_PROTOCOL, "job_id": claimed["id"],
            "sequence": 2, "kind": "released", "created_at": 2.0,
            "status": "completed", "terminal": True,
        }
        coordinator._commit_event(claimed, _validate_event(released_event, claimed["id"], 2))
        coordinator._clear_slot(claimed["id"])
        assert coordinator.get(claimed["id"], owner)["status"] == "completed"
        with closing(connect(settings)) as db:
            challenge_row = db.execute(
                "SELECT status,flag,completion_source FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert tuple(challenge_row) == ("solved", "CTF{example}", "agent")
        failed_followup = enqueue(
            followup_source_job_id=first["id"], followup_prompt="Explain stage failure",
        )
        claimed = coordinator._claim_next("offline-worker")
        assert claimed and claimed["id"] == failed_followup["id"]
        coordinator._fail_staging(failed_followup["id"], "failed", None)
        with closing(connect(settings)) as db:
            challenge_row = db.execute(
                "SELECT status,flag,completion_source FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert tuple(challenge_row) == ("solved", "CTF{example}", "agent")
        queued_followup = enqueue(
            followup_source_job_id=first["id"], followup_prompt="Explain step four",
        )
        coordinator.cancel_owner(owner)
        assert coordinator.get(queued_followup["id"], owner)["status"] == "cancelled"
        with closing(connect(settings)) as db:
            challenge_row = db.execute(
                "SELECT status,flag,completion_source FROM challenges WHERE id=?", (challenge,),
            ).fetchone()
            assert tuple(challenge_row) == ("solved", "CTF{example}", "agent")
        expect_error(
            lambda: enqueue(followup_source_job_id=first["id"], followup_prompt=" "),
            "invalid_solver_guidance",
        )
        with closing(connect(settings)) as db, db:
            db.execute("UPDATE challenges SET description='Changed input' WHERE id=?", (challenge,))
        expect_error(
            lambda: enqueue(followup_source_job_id=first["id"], followup_prompt="Explain"),
            "followup_input_changed",
        )
        old_url = "http://vm.example:22001/"
        new_url = "http://vm.example:23001/"
        with closing(connect(settings)) as db, db:
            db.execute(
                """UPDATE challenges SET description=?,remote=?,remote_mode='endpoint',
                   status='pending',completion_source=NULL,flag=NULL WHERE id=?""",
                (f"Inspect artifact. Remote: {old_url}", old_url, challenge),
            )
        rotating_source = enqueue()
        with closing(connect(settings)) as db, db:
            db.execute(
                """UPDATE solver_jobs SET status='completed',released_ingested=1,
                   released_at=43,private_notes='Old VM observation.' WHERE id=?""",
                (rotating_source["id"],),
            )
            db.execute(
                "UPDATE challenges SET description=?,remote=? WHERE id=?",
                (f"Inspect artifact. Remote: {new_url}", new_url, challenge),
            )
        rotated_followup = enqueue(
            followup_source_job_id=rotating_source["id"],
            followup_prompt="Continue on the renewed VM",
        )
        assert rotated_followup["continuation_source_job_id"] == rotating_source["id"]
        assert rotated_followup["continuation_mode"] == "checkpoint"
        coordinator.cancel(rotated_followup["id"], owner)
        with closing(connect(settings)) as db, db:
            db.execute(
                "UPDATE challenges SET description=? WHERE id=?",
                (f"Different artifact. Remote: {new_url}", challenge),
            )
        expect_error(
            lambda: enqueue(
                followup_source_job_id=rotating_source["id"],
                followup_prompt="Continue with changed material",
            ),
            "followup_input_changed",
        )
    print("PASS: terminal follow-up uses source notes and preserves challenge result")


if __name__ == "__main__":
    main()
