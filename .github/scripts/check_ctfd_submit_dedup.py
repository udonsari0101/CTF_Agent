"""Offline checks for at-most-once CTFd submission and provenance."""

from __future__ import annotations

import sys
import hashlib
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from local_test_client import TestClient

from ctf_agent.ctfd import CTFdClient, CTFdError
from ctf_agent.ctfd_submit import CTFdSubmitService
from ctf_agent.db import Settings
from ctf_agent.main import create_app
from ctf_agent.solver_exchange import ExchangeError
from ctf_agent.writeups import merge_generated_writeup

SITE = "https://ctfd.example.test"
FLAG = "test{offline_dedup_only}"
FLAG2 = "test{newer_candidate_only}"


class SubmissionReadinessTests(unittest.TestCase):
    def test_token_readiness_does_not_depend_on_challenge_listing(self):
        client = CTFdClient(SITE, auth_type="token", token="offline-token")
        with patch.object(client, "validate") as validate, patch.object(client, "_json") as listing:
            self.assertEqual(client.submission_readiness(), (True, ""))
            validate.assert_called_once_with()
            listing.assert_not_called()
        with patch.object(client, "validate", side_effect=CTFdError("The remote request timed out.")):
            with self.assertRaises(CTFdError):
                client.submission_readiness()

    def test_transient_password_csrf_page_failure_is_not_auth_failure(self):
        client = CTFdClient(
            SITE, auth_type="password", username="offline", password="offline-password"
        )
        with patch.object(client, "validate"), patch.object(
            client, "_json", return_value=[]
        ), patch.object(client, "_get") as page:
            for message in (
                "The remote request timed out.",
                "The remote server returned HTTP 503.",
                "The remote server returned HTTP 520.",
                "The CTFd site rate limited this request.",
            ):
                with self.subTest(message=message):
                    page.side_effect = CTFdError(message)
                    with self.assertRaises(CTFdError):
                        client.submission_readiness()

            page.side_effect = CTFdError("CTFd denied access.")
            self.assertEqual(client.submission_readiness(), (False, "csrf_unavailable"))
            page.side_effect = None
            page.return_value = b'<script>{"csrfNonce":"1234567890abcdef"}</script>'
            self.assertEqual(client.submission_readiness(), (True, ""))


class FakeRemote:
    def __init__(self):
        self.submit_calls = 0
        self.submit_mode = "correct"
        self.solved = False
        self.attempt_limit = False
        self.history = None
        self.readiness = True

    def submission_readiness(self):
        return self.readiness, "ready" if self.readiness else "csrf_unavailable"

    def challenge_submission_state(self, _challenge_id):
        return {"solved_by_me": self.solved, "attempt_limit_reached": self.attempt_limit}

    def submit(self, challenge_id, flag):
        assert challenge_id == 17 and flag == FLAG
        self.submit_calls += 1
        if self.submit_mode == "response_lost":
            raise CTFdError("remote request failed")
        if self.submit_mode == "unexpected_error":
            raise RuntimeError("synthetic transport failure")
        return {"status": self.submit_mode}

    def challenge_solved_by_me(self, _challenge_id):
        return self.solved

    def submission_status_for_flag(self, _challenge_id, flag):
        assert flag == FLAG
        return self.history

    def clear_credentials(self):
        pass


class AtMostOnceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.app = create_app(Settings(
            root / "data", root / "db", root / "config", root / "logs",
            storage_min_free_bytes=0, auth_mode="nologin",
        ))
        self.remote = FakeRemote()
        self.app.state.ctfd_client_factory = lambda **_kwargs: self.remote
        self.http = TestClient(self.app)
        self.addCleanup(self.http.close)
        csrf = self.http.get("/api/auth/state").json()["csrf_token"]
        self.http.headers.update({"x-csrf-token": csrf})
        response = self.http.post("/api/workspaces", json={"name": "offline"})
        self.assertEqual(response.status_code, 201, response.text)
        self.workspace_id = response.json()["id"]
        response = self.http.post(
            f"/api/workspaces/{self.workspace_id}/challenges",
            json={"name": "offline", "category": "web", "description": "test",
                  "remote_mode": "none", "flag": FLAG},
        )
        self.assertEqual(response.status_code, 201, response.text)
        self.challenge_id = response.json()["id"]
        self.service = self.app.state.ctfd_submit
        with self.service.db() as db:
            self.owner_id = db.execute(
                "SELECT owner_user_id FROM workspaces WHERE id=?", (self.workspace_id,)
            ).fetchone()[0]
            db.execute(
                "UPDATE challenges SET ctfd_id=17,ctfd_url=?,flag=?,status='flag_found',"
                "completion_source='agent' WHERE id=?",
                (SITE, FLAG, self.challenge_id),
            )
        base = f"/api/workspaces/{self.workspace_id}/ctfd"
        response = self.http.put(base + "/connection", json={
            "url": SITE, "auth_type": "token", "token": "offline-token",
        })
        self.assertEqual(response.status_code, 200, response.text)
        response = self.http.put(base + "/settings", json={"auto_submit": True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.enqueue_flag(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG,
        ))

    def job(self):
        with self.service.db() as db:
            return dict(db.execute(
                "SELECT status,result_code,attempts,dispatch_started,source_solver_job_id "
                "FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,),
            ).fetchone())

    def _start_solver(self, *, status="running", flag=None, created_at=3.0):
        source_id = uuid.uuid4().hex
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium',?,?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, status, flag, created_at, created_at),
            )
        return source_id

    def _previous_incorrect_solver(self):
        first_id = self._start_solver(status="writing", flag=FLAG, created_at=1.0)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET completion_source='agent',"
                "source_solver_job_id=? WHERE challenge_id=?",
                (first_id, self.challenge_id),
            )
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        coordinator = self.app.state.solver_jobs
        coordinator._commit_event(
            {"id": first_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": first_id, "sequence": 1,
             "kind": "released", "created_at": 2.0, "status": "cancelled", "flag": FLAG},
        )
        with self.service.db() as db:
            old = db.execute(
                "SELECT status,solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual((old["status"], old["solver_rejection_state"]),
                         ("incorrect", "applied"))
        return first_id

    def _emit_solver_result(self, source_id, *, flag=FLAG, writeup=False):
        coordinator = self.app.state.solver_jobs
        ref = {"id": source_id, "workspace_id": self.workspace_id,
               "challenge_id": self.challenge_id}
        coordinator._commit_event(ref, {
            "protocol": 1, "job_id": source_id, "sequence": 1,
            "kind": "flag", "created_at": 3.0, "flag": flag,
        })
        if writeup:
            coordinator._commit_event(ref, {
                "protocol": 1, "job_id": source_id, "sequence": 2,
                "kind": "writeup", "created_at": 4.0,
                "flag": flag, "writeup_markdown": "# second candidate",
            })

    def _pending_first_solver(self):
        first_id = self._start_solver(created_at=1.0)
        self._emit_solver_result(first_id)
        coordinator = self.app.state.solver_jobs
        coordinator._commit_event(
            {"id": first_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": first_id, "sequence": 2,
             "kind": "released", "created_at": 2.0,
             "status": "flag_found", "flag": FLAG},
        )
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET completion_source='agent',"
                "source_solver_job_id=? WHERE challenge_id=?",
                (first_id, self.challenge_id),
            )
        return first_id

    def _release_solver(self, source_id, *, status="completed", flag=FLAG):
        self.app.state.solver_jobs._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 3,
             "kind": "released", "created_at": 5.0,
             "status": status, "flag": flag},
        )
        # The real worker records file cleanup after the release event.
        with self.service.db() as db:
            db.execute("UPDATE solver_jobs SET released_at=5.0 WHERE id=?", (source_id,))

    def _own_submission_solver(self, *, release=False):
        """Use the real flag hook to enqueue this solver's own CTFd attempt."""
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
        source_id = self._start_solver(created_at=1.0)
        coordinator = self.app.state.solver_jobs
        self._emit_solver_result(source_id)
        self.assertTrue(coordinator._deliver_pending_hooks(source_id))
        with self.service.db() as db:
            submission = db.execute(
                "SELECT status,source_solver_job_id FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNotNone(submission)
        self.assertEqual((submission["status"], submission["source_solver_job_id"]),
                         ("queued", source_id))
        coordinator._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 2,
             "kind": "writeup", "created_at": 4.0,
             "flag": FLAG, "writeup_markdown": "# first candidate"},
        )
        coordinator._deliver_pending_hooks(source_id)
        if release:
            self._release_solver(source_id)
        return source_id

    def test_own_submission_keeps_writeup_private_before_verdict(self):
        source_id = self._own_submission_solver()
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0]
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertIsNone(published)
        self.assertEqual(challenge["status"], "flag_found")
        self.assertEqual(held, 1)
        self.assertFalse(view.exists())
        self.assertEqual(self.remote.submit_calls, 0)

    def test_own_correct_verdict_restarts_then_publishes_writeup_and_file(self):
        source_id = self._own_submission_solver(release=True)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone())
            self.assertEqual(db.execute(
                "SELECT status FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0], "correct")
        restarted = CTFdSubmitService(self.app, self.service.settings)
        self.assertTrue(restarted.process_once())
        with restarted.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT status,flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT writeup_ctfd_hold,writeup_hooked FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(tuple(challenge), ("solved", FLAG))
        self.assertEqual(tuple(job), (0, 1))
        self.assertEqual(view.read_text(encoding="utf-8"), "# first candidate")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_own_already_solved_verdict_publishes_after_release(self):
        self._own_submission_solver(release=True)
        self.remote.submit_mode = "already_solved"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            status = db.execute(
                "SELECT status FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertEqual(status, "already_solved")
        self.assertEqual(published["markdown"], "# first candidate")

    def test_own_confirmed_draft_reconciles_before_unrelated_queued_submit(self):
        self._own_submission_solver(release=True)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            generation = db.execute(
                "SELECT generation FROM ctfd_submit_connections WHERE workspace_id=?",
                (self.workspace_id,),
            ).fetchone()[0]
            unrelated_id = uuid.uuid4().hex
            db.execute(
                """INSERT INTO ctfd_submit_jobs
                   (id,workspace_id,challenge_id,owner_user_id,connection_generation,
                    ctfd_id,flag_digest,completion_source,status,attempts,next_attempt_at,
                    created_at,updated_at)
                   VALUES(?,?,?,?,?,17,?,'manual','queued',0,0,'2026-12-14','2026-12-14')""",
                (unrelated_id, self.workspace_id, self.challenge_id, self.owner_id,
                 generation, hashlib.sha256(FLAG2.encode()).hexdigest()),
            )
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            unrelated_status = db.execute(
                "SELECT status FROM ctfd_submit_jobs WHERE id=?", (unrelated_id,),
            ).fetchone()[0]
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(unrelated_status, "queued")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_own_verified_writeup_file_hook_retries_after_failure(self):
        source_id = self._own_submission_solver(release=True)
        self.assertTrue(self.service.process_once())
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator.primary, "on_writeup_committed",
                          side_effect=OSError("synthetic file hook failure")):
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            hooked = db.execute(
                "SELECT writeup_hooked FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0]
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(hooked, 0)
        self.assertFalse(view.exists())
        self.assertTrue(coordinator._deliver_pending_hooks(source_id))
        self.assertEqual(view.read_text(encoding="utf-8"), "# first candidate")

    def test_own_incorrect_verdict_never_publishes_writeup(self):
        source_id = self._own_submission_solver(release=True)
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        self.service.process_once()
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT status,flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertEqual(tuple(challenge), ("pending", None))
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertEqual(job["writeup_ctfd_hold"], 0)
        self.assertIsNone(published)
        self.assertFalse(view.exists())

    def test_own_unknown_verdict_stays_private_until_exact_history_confirms(self):
        source_id = self._own_submission_solver(release=True)
        self.remote.submit_mode = "response_lost"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            submission = db.execute(
                "SELECT status,result_code FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0]
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(submission["status"], "network_error")
        self.assertEqual(held, 1)
        self.assertIsNone(published)
        self.remote.history = "correct"
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET result_code='outcome_unknown' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_own_queued_draft_releases_when_auto_submit_is_disabled(self):
        self._own_submission_solver(release=True)
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": False},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(self.remote.submit_calls, 0)

    def test_own_proven_incorrect_stays_rejected_after_auto_submit_off(self):
        source_id = self._own_submission_solver(release=True)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='incorrect',result_code='incorrect' "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": False},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertEqual(job["writeup_ctfd_hold"], 0)
        self.assertIsNone(published)

    def test_completed_noop_flag_hook_does_not_hold_after_auto_submit_on(self):
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": False},
        )
        self.assertEqual(response.status_code, 200, response.text)
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
        source_id = self._start_solver(created_at=1.0)
        coordinator = self.app.state.solver_jobs
        self._emit_solver_result(source_id)
        self.assertTrue(coordinator._deliver_pending_hooks(source_id))
        with self.service.db() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone())
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        coordinator._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 2,
             "kind": "writeup", "created_at": 4.0,
             "flag": FLAG, "writeup_markdown": "# local no-op"},
        )
        self._release_solver(source_id)
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0]
        self.assertEqual(published["markdown"], "# local no-op")
        self.assertEqual(held, 0)

    def test_held_draft_releases_if_late_flag_hook_completed_noop(self):
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
        source_id = self._start_solver(created_at=1.0)
        coordinator = self.app.state.solver_jobs
        self._emit_solver_result(source_id, writeup=True)
        self._release_solver(source_id)
        with self.service.db() as db:
            self.assertEqual(db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0], 1)
        base = f"/api/workspaces/{self.workspace_id}/ctfd/settings"
        self.assertEqual(self.http.put(base, json={"auto_submit": False}).status_code, 200)
        self.assertTrue(coordinator._deliver_pending_hooks(source_id))
        self.assertEqual(self.http.put(base, json={"auto_submit": True}).status_code, 200)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()[0]
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(held, 0)
        self.assertEqual(self.remote.submit_calls, 0)

    def test_broken_held_reconciliation_does_not_block_submit_queue(self):
        self._own_submission_solver(release=True)
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator, "finalize_ctfd_held_writeup",
                          side_effect=sqlite3.OperationalError("synthetic held DB failure")):
            self.assertTrue(self.service.process_once())
        self.assertEqual(self.remote.submit_calls, 1)
        self.assertEqual(self.job()["status"], "correct")

    def test_own_queued_draft_releases_when_connection_is_removed(self):
        self._own_submission_solver(release=True)
        response = self.http.delete(
            f"/api/workspaces/{self.workspace_id}/ctfd/connection"
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# first candidate")
        self.assertEqual(self.remote.submit_calls, 0)

    def test_own_writeup_stays_private_while_flag_hook_is_pending(self):
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
        source_id = self._start_solver(created_at=1.0)
        coordinator = self.app.state.solver_jobs
        self._emit_solver_result(source_id)
        coordinator._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 2,
             "kind": "writeup", "created_at": 4.0,
             "flag": FLAG, "writeup_markdown": "# first candidate"},
        )
        self._release_solver(source_id)
        with self.service.db() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone())
            self.assertEqual(db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()[0], 1)
        self.assertFalse(self.service.process_once())
        self.assertTrue(coordinator._deliver_pending_hooks(source_id))
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# first candidate")

    def _assert_old_connection_verdict_cannot_judge_new_solver(self, stale_status):
        # The real hook sees the existing same-digest row, but its old
        # connection generation must not verify this new solver result.
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET connection_generation=?,status=? "
                "WHERE challenge_id=?",
                ("prior-generation", stale_status, self.challenge_id),
            )
        source_id = self._start_solver(created_at=1.0)
        coordinator = self.app.state.solver_jobs
        self._emit_solver_result(source_id, writeup=True)
        coordinator._deliver_pending_hooks(source_id)
        self._release_solver(source_id)
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
        self.assertEqual(challenge["status"], "flag_found")
        self.assertIsNone(published)
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["writeup_ctfd_hold"], 1)
        self.assertFalse(self.service.process_once())
        # A local opt-out releases a draft that the new connection cannot
        # judge because the old attempt already owns the unique digest row.
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": False},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# second candidate")

    def test_old_connection_correct_cannot_publish_new_solver_writeup(self):
        self._assert_old_connection_verdict_cannot_judge_new_solver("correct")

    def test_old_connection_incorrect_cannot_reject_new_solver_writeup(self):
        self._assert_old_connection_verdict_cannot_judge_new_solver("incorrect")

    def test_unresolved_wrong_hold_does_not_starve_later_correct_hold(self):
        first_id = self._start_solver(status="completed", created_at=1.0)
        second_id = self._start_solver(status="completed", created_at=2.0)
        digest = hashlib.sha256(FLAG.encode()).hexdigest()
        with self.service.db() as db:
            db.execute(
                "UPDATE solver_jobs SET writeup_ctfd_hold=1,writeup_ctfd_flag_digest=? "
                "WHERE id IN (?,?)",
                (digest, first_id, second_id),
            )
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator, "finalize_ctfd_held_writeup",
                          side_effect=["incorrect", "published"]) as finalize, \
                patch.object(self.service, "_reject_incorrect_solver_candidate",
                             return_value=False), \
                patch.object(coordinator, "_deliver_pending_hooks", return_value=True):
            self.assertTrue(self.service._reconcile_held_writeup_once())
        self.assertEqual([call.args[0] for call in finalize.call_args_list],
                         [first_id, second_id])

    def test_held_reconciliation_advances_bounded_page_past_unknown_jobs(self):
        digest = hashlib.sha256(FLAG.encode()).hexdigest()
        for i in range(65):
            source_id = self._start_solver(status="completed", created_at=float(i + 1))
            with self.service.db() as db:
                db.execute(
                    "UPDATE solver_jobs SET writeup_ctfd_hold=1,"
                    "writeup_ctfd_flag_digest=? WHERE id=?", (digest, source_id),
                )
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator, "finalize_ctfd_held_writeup",
                          side_effect=[*["pending"] * 64, "published"]) as finalize, \
                patch.object(coordinator, "_deliver_pending_hooks", return_value=True):
            self.assertFalse(self.service._reconcile_held_writeup_once())
            self.assertEqual(finalize.call_count, 64)
            self.assertTrue(self.service._reconcile_held_writeup_once())
            self.assertEqual(finalize.call_count, 65)

    def test_new_solver_reusing_confirmed_incorrect_flag_is_rejected_by_hook(self):
        self._previous_incorrect_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        layout = self.app.state.storage_layout
        layout.write_writeup(self.workspace_id, self.challenge_id, "# second candidate")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertTrue(view.is_file())
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,cancel_requested,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            count = db.execute(
                "SELECT count(*) FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertIsNotNone(second["flag_rejected_at"])
        self.assertEqual(second["cancel_requested"], 1)
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertIsNone(writeup)
        self.assertFalse(view.exists())
        self.assertEqual(count, 1)
        self.assertEqual(self.remote.submit_calls, 1)
        self.app.state.solver_jobs._commit_event(
            {"id": second_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": second_id, "sequence": 3,
             "kind": "released", "created_at": 5.0,
             "status": "completed", "flag": FLAG,
             "writeup_markdown": "# second candidate"},
        )
        with self.service.db() as db:
            late_writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(late_writeup)
        self.assertFalse(view.exists())

    def test_second_rejection_does_not_complete_pending_first_job_reconciliation(self):
        first_id = self._start_solver(status="writing", flag=FLAG, created_at=1.0)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET completion_source='agent',"
                "source_solver_job_id=? WHERE challenge_id=?",
                (first_id, self.challenge_id),
            )
        self.remote.submit_mode = "incorrect"
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator, "reject_candidate", side_effect=OSError("transient")):
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            first_submission = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(first_submission["solver_rejection_state"])
        coordinator._commit_event(
            {"id": first_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": first_id, "sequence": 1,
             "kind": "released", "created_at": 2.0, "status": "cancelled", "flag": FLAG},
        )
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        self.assertTrue(coordinator._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            first_submission = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            second = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()
        self.assertIsNone(first_submission["solver_rejection_state"])
        self.assertIsNotNone(second["flag_rejected_at"])

    def test_duplicate_rejection_failure_keeps_hook_pending_until_retry(self):
        self._previous_incorrect_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        coordinator = self.app.state.solver_jobs
        with patch.object(coordinator, "reject_candidate", side_effect=OSError("temporary")):
            self.assertFalse(coordinator._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            pending = db.execute(
                "SELECT flag_hooked,flag_rejected_at FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertEqual(pending["flag_hooked"], 0)
        self.assertIsNone(pending["flag_rejected_at"])
        self.assertTrue(coordinator._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            rejected = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()
        self.assertIsNotNone(rejected["flag_rejected_at"])
        self.assertEqual(self.remote.submit_calls, 1)

    def test_duplicate_rejection_uses_normalized_challenge_site(self):
        self._previous_incorrect_solver()
        with self.service.db() as db:
            db.execute(
                "UPDATE challenges SET ctfd_url=? WHERE id=?",
                (SITE + "/", self.challenge_id),
            )
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()
        self.assertIsNotNone(second["flag_rejected_at"])

    def test_queued_duplicate_is_not_treated_as_confirmed_incorrect(self):
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertIsNone(second["flag_rejected_at"])
        self.assertEqual(second["flag_hooked"], 1)

    def test_pending_first_verdict_does_not_publish_duplicate_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(published)
        self.assertEqual(challenge["status"], "flag_found")
        self.assertFalse(view.exists())

    def test_retry_verdict_keeps_duplicate_private_then_publishes_after_correct(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='retry',next_attempt_at=2147483647 "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        self.assertFalse(self.service.process_once())
        with self.service.db() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone())
            self.assertEqual(db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0], 1)
            db.execute(
                "UPDATE ctfd_submit_jobs SET next_attempt_at=0 WHERE challenge_id=?",
                (self.challenge_id,),
            )
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# second candidate")

    def test_uncertain_remote_response_keeps_duplicate_private_until_checked(self):
        self._pending_first_solver()
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='network_error',"
                "result_code='outcome_unknown' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone())
            self.assertEqual(db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()[0], 1)
        self.remote.history = "incorrect"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            row = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertIsNotNone(row["flag_rejected_at"])
        self.assertEqual(row["writeup_ctfd_hold"], 0)

    def test_unverified_terminal_result_cannot_mark_held_writeup_solved(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='network_error',"
                "result_code='remote_check_unavailable' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        self.assertFalse(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0]
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(challenge["status"], "flag_found")
        self.assertEqual(held, 1)
        self.assertIsNone(published)

    def test_later_duplicate_stays_private_after_unverified_terminal_result(self):
        self._pending_first_solver()
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='network_error',"
                "result_code='remote_check_unavailable' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        with self.service.db() as db:
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()[0]
        self.assertIsNone(published)
        self.assertEqual(held, 1)

    def test_exact_remote_correct_history_releases_held_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='network_error',"
                "result_code='remote_submission_correct' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(published["markdown"], "# second candidate")

    def test_newer_unverified_flag_does_not_get_overwritten_by_older_held_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        third_id = self._start_solver(created_at=10.0)
        newer_flag = "test{newer_offline_candidate}"
        self._emit_solver_result(third_id, flag=newer_flag)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='correct',result_code='accepted' "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge_flag = db.execute(
                "SELECT flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()[0]
            second = db.execute(
                "SELECT writeup_markdown,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertIsNone(published)
        self.assertEqual(challenge_flag, newer_flag)
        # The older draft remains in its job record for review, while its
        # automatic publication request is deliberately superseded.
        self.assertEqual(second["writeup_markdown"], "# second candidate")
        self.assertEqual(second["writeup_ctfd_hold"], 0)

    def test_changed_flag_cannot_stall_later_held_wrong_duplicate(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        coordinator = self.app.state.solver_jobs
        second_ref = {"id": second_id, "workspace_id": self.workspace_id,
                      "challenge_id": self.challenge_id}
        coordinator._commit_event(second_ref, {
            "protocol": 1, "job_id": second_id, "sequence": 3,
            "kind": "flag", "created_at": 5.0,
            "flag": "test{different_offline_candidate}",
        })
        coordinator._commit_event(second_ref, {
            "protocol": 1, "job_id": second_id, "sequence": 4,
            "kind": "released", "created_at": 6.0,
            "status": "failed", "flag": "test{different_offline_candidate}",
        })
        third_id = self._start_solver(created_at=10.0)
        self._emit_solver_result(third_id, writeup=True)
        self._release_solver(third_id)
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            third = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (third_id,),
            ).fetchone()
        self.assertIsNotNone(third["flag_rejected_at"])
        self.assertEqual(third["writeup_ctfd_hold"], 0)

    def test_new_flag_clears_stale_held_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        coordinator = self.app.state.solver_jobs
        next_flag = "test{different_offline_candidate}"
        coordinator._commit_event(
            {"id": second_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": second_id, "sequence": 3,
             "kind": "flag", "created_at": 5.0, "flag": next_flag},
        )
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag,writeup_markdown,writeup_ctfd_hold,"
                "writeup_ctfd_flag_digest FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()
        self.assertEqual(job["flag"], next_flag)
        self.assertIsNone(job["writeup_markdown"])
        self.assertEqual(job["writeup_ctfd_hold"], 0)
        self.assertIsNone(job["writeup_ctfd_flag_digest"])

    def test_failed_duplicate_stays_private_after_correct_first_verdict(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id, status="failed")
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT writeup_markdown,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertIsNone(published)
        self.assertEqual(job["writeup_markdown"], "# second candidate")
        self.assertEqual(job["writeup_ctfd_hold"], 0)

    def test_no_ctfd_connection_keeps_immediate_local_writeup_behavior(self):
        response = self.http.delete(
            f"/api/workspaces/{self.workspace_id}/ctfd/connection"
        )
        self.assertEqual(response.status_code, 200, response.text)
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0]
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(held, 0)

    def test_correct_first_verdict_publishes_completed_duplicate_and_file(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE challenges SET notes=? WHERE id=?",
                ("Operator note", self.challenge_id),
            )
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT status,notes FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold,writeup_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(challenge["status"], "solved")
        self.assertIn("Operator note", challenge["notes"])
        self.assertEqual(tuple(held), (0, 1))
        self.assertEqual(view.read_text(encoding="utf-8"), "# second candidate")

    def test_removed_connection_releases_completed_duplicate_without_remote_verdict(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        response = self.http.delete(
            f"/api/workspaces/{self.workspace_id}/ctfd/connection"
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0]
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(held, 0)

    def test_replaced_connection_does_not_apply_old_incorrect_verdict_to_held_job(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='incorrect',result_code='incorrect' "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/connection",
            json={"url": SITE, "auth_type": "token", "token": "replacement-token"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        with self.service.db() as db:
            generations = db.execute(
                "SELECT s.connection_generation,x.generation FROM ctfd_submit_jobs s "
                "JOIN ctfd_submit_connections x ON x.workspace_id=s.workspace_id "
                "WHERE s.challenge_id=?", (self.challenge_id,),
            ).fetchone()
        self.assertNotEqual(generations[0], generations[1])
        self.assertTrue(self.service.process_once())
        # An older incorrect submission may still be eligible for the
        # ordinary rejection reconciler on later worker ticks.
        self.service.process_once()
        self.service.process_once()
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag_rejected_at,writeup_ctfd_hold FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["writeup_ctfd_hold"], 0)
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(view.read_text(encoding="utf-8"), "# second candidate")

    def test_restart_reconciles_durable_correct_verdict_and_writeup_file(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='correct',result_code='accepted' "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        restarted = CTFdSubmitService(self.app, self.service.settings)
        self.assertTrue(restarted.process_once())
        with restarted.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            view = self.app.state.storage_layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db,
            ) / "writeup.md"
        self.assertEqual(published["markdown"], "# second candidate")
        self.assertEqual(view.read_text(encoding="utf-8"), "# second candidate")

    def test_restart_reconciles_durable_incorrect_verdict(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='incorrect',result_code='incorrect' "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        restarted = CTFdSubmitService(self.app, self.service.settings)
        self.assertTrue(restarted.process_once())
        with restarted.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold,flag_rejected_at FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertEqual(held["writeup_ctfd_hold"], 0)
        self.assertIsNotNone(held["flag_rejected_at"])
        self.assertIsNone(published)

    def test_incorrect_first_verdict_cancels_active_duplicate_before_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        self.service.process_once()
        with self.service.db() as db:
            row = db.execute(
                "SELECT cancel_requested,writeup_ctfd_hold,flag_rejected_at "
                "FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            published = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(row["cancel_requested"], 1)
        self.assertEqual(row["writeup_ctfd_hold"], 0)
        self.assertIsNotNone(row["flag_rejected_at"])
        self.assertIsNone(published)
        self._release_solver(second_id, status="cancelled")
        self.service.process_once()
        with self.service.db() as db:
            row = db.execute(
                "SELECT writeup_ctfd_hold,flag_rejected_at FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertEqual(row["writeup_ctfd_hold"], 0)
        self.assertIsNotNone(row["flag_rejected_at"])

    def test_manual_notes_and_existing_writeup_survive_correct_duplicate(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        layout = self.app.state.storage_layout
        with self.service.db() as db:
            db.execute(
                "UPDATE challenges SET notes=? WHERE id=?",
                ("Operator note", self.challenge_id),
            )
            db.execute(
                """INSERT INTO challenge_writeups(challenge_id,markdown,created_at,updated_at)
                   VALUES(?,?,?,?)""",
                (self.challenge_id, "# operator writeup", "2026-12-14", "2026-12-14"),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# operator writeup")
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT notes FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0]
            view = layout.challenge_path(self.workspace_id, self.challenge_id, db=db) / "writeup.md"
        self.assertEqual(challenge["notes"], "Operator note")
        self.assertEqual(writeup["markdown"], "# operator writeup")
        self.assertEqual(view.read_text(encoding="utf-8"), "# operator writeup")
        self.assertEqual(held, 0)

    def test_manual_completion_skips_wrong_duplicate_without_stuck_hold(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        with self.service.db() as db:
            db.execute(
                "UPDATE challenges SET status='solved',completion_source='manual',notes=? "
                "WHERE id=?", ("Operator note", self.challenge_id),
            )
            db.execute(
                """INSERT INTO challenge_writeups(challenge_id,markdown,created_at,updated_at)
                   VALUES(?,?,?,?)""",
                (self.challenge_id, "# operator writeup", "2026-12-14", "2026-12-14"),
            )
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        self.assertFalse(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status,completion_source,notes FROM challenges WHERE id=?",
                (self.challenge_id,),
            ).fetchone()
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()[0]
        self.assertEqual(tuple(challenge), (FLAG, "solved", "manual", "Operator note"))
        self.assertEqual(writeup["markdown"], "# operator writeup")
        self.assertEqual(held, 0)

    def test_new_flag_writeup_is_not_bound_to_old_pending_verdict(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        coordinator = self.app.state.solver_jobs
        ref = {"id": second_id, "workspace_id": self.workspace_id,
               "challenge_id": self.challenge_id}
        coordinator._commit_event(ref, {
            "protocol": 1, "job_id": second_id, "sequence": 3,
            "kind": "flag", "created_at": 6.0, "flag": FLAG2,
        })
        coordinator._commit_event(ref, {
            "protocol": 1, "job_id": second_id, "sequence": 4,
            "kind": "writeup", "created_at": 7.0,
            "flag": FLAG2, "writeup_markdown": "# newer candidate",
        })
        with self.service.db() as db:
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            held = db.execute(
                "SELECT writeup_ctfd_hold,writeup_ctfd_flag_digest FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        # The old Flag's CTFd attempt cannot judge this different candidate.
        # Its own auto-submit hook has not run yet, so its draft stays private.
        self.assertIsNone(writeup)
        self.assertEqual(held["writeup_ctfd_hold"], 1)
        self.assertEqual(held["writeup_ctfd_flag_digest"],
                         hashlib.sha256(FLAG2.encode()).hexdigest())

    def test_late_incorrect_first_verdict_rejects_duplicate_completed_writeup(self):
        self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, writeup=True)
        self._release_solver(second_id)
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?",
                (self.challenge_id,),
            ).fetchone()
            second = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (second_id,),
            ).fetchone()
        self.assertIsNone(published)
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertIsNotNone(second["flag_rejected_at"])

    def test_terminal_first_job_late_writeup_cannot_follow_incorrect_verdict(self):
        first_id = self._pending_first_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        self.app.state.solver_jobs._commit_event(
            {"id": second_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": second_id, "sequence": 2,
             "kind": "released", "created_at": 5.0,
             "status": "flag_found", "flag": FLAG},
        )
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            first = db.execute(
                "SELECT status,flag_rejected_at FROM solver_jobs WHERE id=?",
                (first_id,),
            ).fetchone()
        self.assertEqual(first["status"], "failed")
        self.assertIsNone(first["flag_rejected_at"])
        self.app.state.solver_jobs._commit_event(
            {"id": first_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": first_id, "sequence": 3,
             "kind": "writeup", "created_at": 6.0,
             "flag": FLAG, "writeup_markdown": "# stale first draft"},
        )
        with self.service.db() as db:
            published = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            first = db.execute(
                "SELECT status,writeup_hooked FROM solver_jobs WHERE id=?",
                (first_id,),
            ).fetchone()
        self.assertIsNone(published)
        self.assertEqual(first["status"], "failed")
        self.assertEqual(first["writeup_hooked"], 1)

    def test_network_error_duplicate_is_not_treated_as_confirmed_incorrect(self):
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='network_error' WHERE challenge_id=?",
                (self.challenge_id,),
            )
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
        self.assertIsNone(second["flag_rejected_at"])
        self.assertEqual(second["flag_hooked"], 1)

    def test_new_digest_after_incorrect_is_queued_normally(self):
        self._previous_incorrect_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id, flag=FLAG2)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            count = db.execute(
                "SELECT count(*) FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertIsNone(second["flag_rejected_at"])
        self.assertEqual(second["flag_hooked"], 1)
        self.assertEqual(challenge["flag"], FLAG2)
        self.assertEqual(count, 2)

    def test_off_between_second_flag_and_hook_preserves_candidate(self):
        self._previous_incorrect_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/settings",
            json={"auto_submit": False},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(second["flag_rejected_at"])
        self.assertEqual(second["flag_hooked"], 1)
        self.assertEqual(challenge["flag"], FLAG)

    def test_connection_change_between_second_flag_and_hook_preserves_candidate(self):
        self._previous_incorrect_solver()
        second_id = self._start_solver()
        self._emit_solver_result(second_id)
        response = self.http.put(
            f"/api/workspaces/{self.workspace_id}/ctfd/connection",
            json={"url": SITE, "auth_type": "token", "token": "replacement-token"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(self.app.state.solver_jobs._deliver_pending_hooks(second_id))
        with self.service.db() as db:
            second = db.execute(
                "SELECT flag_rejected_at,flag_hooked FROM solver_jobs WHERE id=?",
                (second_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(second["flag_rejected_at"])
        self.assertEqual(second["flag_hooked"], 1)
        self.assertEqual(challenge["flag"], FLAG)

    def test_incorrect_agent_flag_is_rejected_before_writeup_and_view_removed(self):
        source_id = uuid.uuid4().hex
        layout = self.app.state.storage_layout
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
            db.execute(
                """INSERT INTO challenge_writeups(challenge_id,markdown,created_at,updated_at)
                   VALUES(?,?,?,?)""",
                (self.challenge_id, "# wrong draft", "2026-12-14", "2026-12-14"),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# wrong draft")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db
            ) / "writeup.md"
        self.assertTrue(view.is_file())

        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested,released_ingested "
                "FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            checkpoint = db.execute(
                "SELECT source_job_id FROM solver_retry_checkpoints WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            writeup = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            submission = db.execute(
                "SELECT status,solver_rejection_state FROM ctfd_submit_jobs "
                "WHERE challenge_id=?", (self.challenge_id,),
            ).fetchone()
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 1)
        self.assertEqual(job["released_ingested"], 0)
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertEqual(checkpoint["source_job_id"], source_id)
        self.assertIsNone(writeup)
        self.assertFalse(view.exists())
        self.assertEqual(submission["status"], "incorrect")
        self.assertEqual(submission["solver_rejection_state"], "applied")
        self.assertEqual(self.remote.submit_calls, 1)

        # A late write-up/Flag event from the cancelled worker cannot restore
        # the rejected candidate or its document.
        coordinator = self.app.state.solver_jobs
        job_ref = {"id": source_id, "workspace_id": self.workspace_id,
                   "challenge_id": self.challenge_id}
        for sequence, kind, extra in (
            (1, "flag", {"flag": FLAG}),
            (2, "writeup", {"flag": FLAG, "writeup_markdown": "# late wrong draft"}),
            (3, "released", {"status": "completed", "flag": FLAG}),
        ):
            coordinator._commit_event(job_ref, {
                "protocol": 1, "job_id": source_id, "sequence": sequence,
                "kind": kind, "created_at": float(sequence), **extra,
            })
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            writeup = db.execute(
                "SELECT 1 FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertIsNone(writeup)
        self.assertFalse(view.exists())
        self.assertFalse(self.service.process_once())
        self.assertFalse(self.service.enqueue_flag(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG,
            source_solver_job_id=source_id,
        ))
        self.assertEqual(self.remote.submit_calls, 1)

    def test_late_incorrect_verdict_does_not_reject_new_flag_from_same_job(self):
        source_id = uuid.uuid4().hex
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )

        def verdict_after_new_candidate(_challenge_id, submitted_flag):
            self.assertEqual(submitted_flag, FLAG)
            self.remote.submit_calls += 1
            coordinator._commit_event(
                {"id": source_id, "workspace_id": self.workspace_id,
                 "challenge_id": self.challenge_id},
                {"protocol": 1, "job_id": source_id, "sequence": 1,
                 "kind": "flag", "created_at": 2.0, "flag": FLAG2},
            )
            return {"status": "incorrect"}

        self.remote.submit = verdict_after_new_candidate
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            source = db.execute(
                "SELECT flag,flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            submission = db.execute(
                "SELECT status,solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(submission["status"], "incorrect")
        self.assertEqual(submission["solver_rejection_state"], "skipped")
        self.assertEqual(source["flag"], FLAG2)
        self.assertIsNone(source["flag_rejected_at"])
        self.assertEqual(source["cancel_requested"], 0)
        self.assertEqual(challenge["flag"], FLAG2)
        self.assertEqual(challenge["status"], "flag_found")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_local_rejection_error_retries_without_redispatch(self):
        source_id = uuid.uuid4().hex
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        original = coordinator.reject_candidate
        failures = iter((sqlite3.OperationalError("temporary database failure"), None))

        def fail_once(*args, **kwargs):
            failure = next(failures)
            if failure is not None:
                raise failure
            return original(*args, **kwargs)

        self.remote.submit_mode = "incorrect"
        with patch.object(coordinator, "reject_candidate", side_effect=fail_once):
            self.assertTrue(self.service.process_once())
            with self.service.db() as db:
                first = db.execute(
                    "SELECT status,solver_rejection_state FROM ctfd_submit_jobs "
                    "WHERE challenge_id=?", (self.challenge_id,),
                ).fetchone()
            self.assertEqual(first["status"], "incorrect")
            self.assertIsNone(first["solver_rejection_state"])
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            final = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            source = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
        self.assertEqual(final["solver_rejection_state"], "applied")
        self.assertIsNotNone(source["flag_rejected_at"])
        self.assertEqual(self.remote.submit_calls, 1)

    def test_unknown_rejection_code_stays_pending_then_retries(self):
        source_id = uuid.uuid4().hex
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        original = coordinator.reject_candidate
        failures = iter((ExchangeError("retry_checkpoint_full", "temporary block"), None))

        def fail_once(*args, **kwargs):
            failure = next(failures)
            if failure is not None:
                raise failure
            return original(*args, **kwargs)

        self.remote.submit_mode = "incorrect"
        with patch.object(coordinator, "reject_candidate", side_effect=fail_once):
            self.assertTrue(self.service.process_once())
            with self.service.db() as db:
                first = db.execute(
                    "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                    (self.challenge_id,),
                ).fetchone()
            self.assertIsNone(first["solver_rejection_state"])
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            final = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            source = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
        self.assertEqual(final["solver_rejection_state"], "applied")
        self.assertIsNotNone(source["flag_rejected_at"])
        self.assertEqual(self.remote.submit_calls, 1)

    def test_incorrect_solver_retries_after_release_race(self):
        source_id = uuid.uuid4().hex
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        self.remote.submit_mode = "incorrect"
        with patch.object(
            coordinator, "reject_candidate",
            side_effect=ExchangeError("candidate_still_active", "release race"),
        ), patch.object(coordinator, "cancel", wraps=coordinator.cancel) as cancel:
            self.assertTrue(self.service.process_once())
            cancel.assert_called_once_with(source_id, self.owner_id)
        with self.service.db() as db:
            state = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
            db.execute(
                "UPDATE solver_jobs SET released_ingested=1,status='completed',released_at=2 "
                "WHERE id=?", (source_id,),
            )
        self.assertIsNone(state)
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
            state = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertEqual(state, "applied")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_incorrect_solver_retries_readable_view_cleanup(self):
        source_id = uuid.uuid4().hex
        layout = self.app.state.storage_layout
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# stale")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db
            ) / "writeup.md"
        self.assertTrue(view.is_file())
        self.remote.submit_mode = "incorrect"
        with patch.object(layout, "remove_writeup", side_effect=OSError("temporary IO error")):
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag_rejected_at FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
            state = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertIsNone(state)
        self.assertTrue(view.is_file())
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            state = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertEqual(state, "applied")
        self.assertFalse(view.exists())
        self.assertEqual(self.remote.submit_calls, 1)

    def test_rejected_job_late_flag_does_not_block_file_cleanup(self):
        source_id = uuid.uuid4().hex
        layout = self.app.state.storage_layout
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# stale rejected draft")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db
            ) / "writeup.md"
        self.remote.submit_mode = "incorrect"
        with patch.object(layout, "remove_writeup", side_effect=OSError("temporary IO error")):
            self.assertTrue(self.service.process_once())
        self.assertTrue(view.is_file())
        coordinator._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 1,
             "kind": "flag", "created_at": 2.0, "flag": FLAG2},
        )
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            source = db.execute(
                "SELECT flag,flag_rejected_at FROM solver_jobs WHERE id=?", (source_id,),
            ).fetchone()
            submission = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(source["flag"], FLAG)
        self.assertIsNotNone(source["flag_rejected_at"])
        self.assertEqual(submission["solver_rejection_state"], "applied")
        self.assertFalse(view.exists())
        self.assertEqual(self.remote.submit_calls, 1)

    def test_rejected_view_cleanup_preserves_external_text_edits(self):
        source_id = uuid.uuid4().hex
        layout = self.app.state.storage_layout
        generated = "# stale rejected draft"
        original_notes = merge_generated_writeup("original note", generated)
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,writeup_markdown,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, generated, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
            db.execute(
                "UPDATE challenges SET notes=? WHERE id=?",
                (original_notes, self.challenge_id),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, generated)
        layout.write_notes(self.workspace_id, self.challenge_id, original_notes)
        with self.service.db() as db:
            folder = layout.challenge_path(self.workspace_id, self.challenge_id, db=db)
        view, notes = folder / "writeup.md", folder / "notes.md"
        self.remote.submit_mode = "incorrect"
        with patch.object(layout, "remove_writeup", side_effect=OSError("temporary IO error")):
            self.assertTrue(self.service.process_once())
        view.write_text("# external write-up edit", encoding="utf-8")
        notes.write_text(original_notes + "\nexternal note edit", encoding="utf-8")
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT notes FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            submission = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(submission["solver_rejection_state"], "applied")
        self.assertFalse(view.exists())
        preserved = list(folder.glob("writeup.external-*.md"))
        self.assertEqual(len(preserved), 1)
        self.assertEqual(preserved[0].read_text(encoding="utf-8"), "# external write-up edit")
        preserved_notes = list(folder.glob("notes.external-*.md"))
        self.assertEqual(len(preserved_notes), 1)
        self.assertEqual(
            preserved_notes[0].read_text(encoding="utf-8"),
            original_notes + "\nexternal note edit",
        )
        self.assertEqual(notes.read_text(encoding="utf-8"), "original note")
        self.assertEqual(challenge["notes"], "original note")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_rejected_view_cleanup_preserves_concurrent_new_writeup(self):
        source_id = uuid.uuid4().hex
        next_id = uuid.uuid4().hex
        next_flag = "test{new_verified_candidate}"
        next_writeup = "# new verified write-up"
        coordinator = self.app.state.solver_jobs
        layout = self.app.state.storage_layout
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,
                    released_at,released_ingested,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','completed',?,
                          2,1,1,1)""",
                (source_id, self.owner_id, self.workspace_id,
                 self.challenge_id, uuid.uuid4().hex, FLAG),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# old write-up")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db
            ) / "writeup.md"
        original_remove = layout.remove_writeup

        def publish_new_writeup_then_remove(workspace_id, challenge_id, **kwargs):
            # A second solve publishes through the real event and view paths
            # after rejection has committed but before cleanup unlinks the file.
            # Auto-submit is disabled for this local candidate; otherwise its
            # own pending verdict correctly keeps the new write-up private.
            with self.service.db() as db:
                db.execute(
                    "UPDATE ctfd_submit_connections SET auto_submit=0 WHERE workspace_id=?",
                    (self.workspace_id,),
                )
                db.execute(
                    """INSERT INTO solver_jobs
                       (id,owner_user_id,workspace_id,challenge_id,account_id,
                        provider,model,reasoning_effort,status,created_at,updated_at)
                       VALUES(?,?,?,?,?,'codex','test-model','medium','running',3,3)""",
                    (next_id, self.owner_id, self.workspace_id,
                     self.challenge_id, uuid.uuid4().hex),
                )
            job_ref = {"id": next_id, "workspace_id": self.workspace_id,
                       "challenge_id": self.challenge_id}
            coordinator._commit_event(job_ref, {
                "protocol": 1, "job_id": next_id, "sequence": 1,
                "kind": "flag", "created_at": 3.0, "flag": next_flag,
            })
            coordinator._commit_event(job_ref, {
                "protocol": 1, "job_id": next_id, "sequence": 2,
                "kind": "writeup", "created_at": 4.0,
                "flag": next_flag, "writeup_markdown": next_writeup,
            })
            with self.service.db() as db:
                db.execute("BEGIN IMMEDIATE")
                layout.sync_challenge(db, self.workspace_id, self.challenge_id)
            self.assertEqual(view.read_text(encoding="utf-8"), next_writeup)
            original_remove(workspace_id, challenge_id, **kwargs)

        self.remote.submit_mode = "incorrect"
        with patch.object(layout, "remove_writeup", side_effect=publish_new_writeup_then_remove):
            self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,)
            ).fetchone()
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            submission = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(challenge["flag"], next_flag)
        self.assertEqual(challenge["status"], "solved")
        self.assertEqual(writeup["markdown"], next_writeup)
        self.assertEqual(view.read_text(encoding="utf-8"), next_writeup)
        self.assertEqual(submission["solver_rejection_state"], "applied")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_late_incorrect_response_after_submit_disabled_keeps_candidate(self):
        source_id = uuid.uuid4().hex
        layout = self.app.state.storage_layout
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        layout.write_writeup(self.workspace_id, self.challenge_id, "# current draft")
        with self.service.db() as db:
            view = layout.challenge_path(
                self.workspace_id, self.challenge_id, db=db
            ) / "writeup.md"
        self.assertTrue(view.is_file())

        def late_incorrect(challenge_id, flag):
            self.remote.submit_calls += 1
            with self.service.db() as db:
                # Mirrors auto-submit OFF while the dispatched HTTP call is
                # still waiting. The remote response arrives after this state.
                db.execute(
                    "UPDATE ctfd_submit_connections SET auto_submit=0 "
                    "WHERE workspace_id=?", (self.workspace_id,),
                )
                db.execute(
                    "UPDATE ctfd_submit_jobs SET status='disabled',"
                    "result_code='auto_submit_disabled' "
                    "WHERE challenge_id=? AND status='running'",
                    (self.challenge_id,),
                )
            return {"status": "incorrect"}

        self.remote.submit = late_incorrect
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            submission = db.execute(
                "SELECT status,result_code,solver_rejection_state "
                "FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(submission["status"], "disabled")
        self.assertEqual(submission["result_code"], "auto_submit_disabled")
        self.assertIsNone(submission["solver_rejection_state"])
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 0)
        self.assertEqual(challenge["flag"], FLAG)
        self.assertEqual(challenge["status"], "flag_found")
        self.assertTrue(view.is_file())
        self.assertEqual(self.remote.submit_calls, 1)

    def test_late_incorrect_response_after_connection_replaced_keeps_candidate(self):
        source_id = uuid.uuid4().hex
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )

        def late_incorrect(_challenge_id, _flag):
            self.remote.submit_calls += 1
            with self.service.db() as db:
                # Connection replacement superseded this dispatched attempt.
                db.execute(
                    "UPDATE ctfd_submit_jobs SET status='superseded',"
                    "result_code='connection_replaced' "
                    "WHERE challenge_id=? AND status='running'",
                    (self.challenge_id,),
                )
            return {"status": "incorrect"}

        self.remote.submit = late_incorrect
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            submission = db.execute(
                "SELECT status,result_code,solver_rejection_state "
                "FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(submission["status"], "superseded")
        self.assertEqual(submission["result_code"], "connection_replaced")
        self.assertIsNone(submission["solver_rejection_state"])
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 0)
        self.assertEqual(challenge["flag"], FLAG)
        self.assertEqual(challenge["status"], "flag_found")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_correct_solver_flag_does_not_interrupt_writeup(self):
        source_id = uuid.uuid4().hex
        coordinator = self.app.state.solver_jobs
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
        self.remote.submit_mode = "correct"
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
        self.assertEqual(challenge["flag"], FLAG)
        self.assertEqual(challenge["status"], "solved")
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 0)
        coordinator._commit_event(
            {"id": source_id, "workspace_id": self.workspace_id,
             "challenge_id": self.challenge_id},
            {"protocol": 1, "job_id": source_id, "sequence": 1,
             "kind": "writeup", "created_at": 2.0,
             "flag": FLAG, "writeup_markdown": "# verified draft"},
        )
        with self.service.db() as db:
            writeup = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertEqual(writeup["markdown"], "# verified draft")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_incorrect_solver_preserves_manual_completion(self):
        source_id = uuid.uuid4().hex
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
            db.execute(
                "UPDATE ctfd_submit_jobs SET source_solver_job_id=? WHERE challenge_id=?",
                (source_id, self.challenge_id),
            )
            db.execute(
                "UPDATE challenges SET status='solved',completion_source='manual' WHERE id=?",
                (self.challenge_id,),
            )
        self.remote.submit_mode = "incorrect"
        self.assertTrue(self.service.process_once())
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status,completion_source FROM challenges WHERE id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            state = db.execute(
                "SELECT solver_rejection_state FROM ctfd_submit_jobs WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()[0]
        self.assertEqual(challenge["flag"], FLAG)
        self.assertEqual(challenge["status"], "solved")
        self.assertEqual(challenge["completion_source"], "manual")
        self.assertIsNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 1)
        self.assertEqual(state, "skipped")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_operator_can_reject_active_candidate_before_writeup(self):
        source_id = uuid.uuid4().hex
        with self.service.db() as db:
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,
                    provider,model,reasoning_effort,status,flag,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','medium','writing',?,?,?)""",
                (source_id, self.owner_id, self.workspace_id, self.challenge_id,
                 uuid.uuid4().hex, FLAG, 1.0, 1.0),
            )
        response = self.http.post(f"/api/solver/jobs/{source_id}/reject-flag")
        self.assertEqual(response.status_code, 200, response.text)
        with self.service.db() as db:
            job = db.execute(
                "SELECT flag_rejected_at,cancel_requested FROM solver_jobs WHERE id=?",
                (source_id,),
            ).fetchone()
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,)
            ).fetchone()
            checkpoint = db.execute(
                "SELECT source_job_id FROM solver_retry_checkpoints WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
        self.assertIsNotNone(job["flag_rejected_at"])
        self.assertEqual(job["cancel_requested"], 1)
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertEqual(checkpoint["source_job_id"], source_id)
        coordinator = self.app.state.solver_jobs
        job_ref = {"id": source_id, "workspace_id": self.workspace_id,
                   "challenge_id": self.challenge_id}
        for sequence, kind, extra in (
            (1, "flag", {"flag": FLAG}),
            (2, "writeup", {"flag": FLAG, "writeup_markdown": "# wrong candidate"}),
            (3, "released", {"status": "completed", "flag": FLAG}),
        ):
            coordinator._commit_event(job_ref, {
                "protocol": 1, "job_id": source_id, "sequence": sequence,
                "kind": kind, "created_at": float(sequence), **extra,
            })
        with self.service.db() as db:
            challenge = db.execute(
                "SELECT flag,status FROM challenges WHERE id=?", (self.challenge_id,)
            ).fetchone()
            stored = db.execute(
                "SELECT markdown FROM challenge_writeups WHERE challenge_id=?",
                (self.challenge_id,),
            ).fetchone()
            job = db.execute(
                "SELECT status FROM solver_jobs WHERE id=?", (source_id,)
            ).fetchone()
        self.assertIsNone(challenge["flag"])
        self.assertEqual(challenge["status"], "pending")
        self.assertIsNone(stored)
        self.assertEqual(job["status"], "cancelled")

    def test_lost_response_never_reposts_even_when_remote_unsolved(self):
        self.remote.submit_mode = "response_lost"
        self.assertTrue(self.service.process_once())
        self.assertEqual(self.job()["result_code"], "outcome_unknown")
        self.assertEqual(self.remote.submit_calls, 1)
        self.assertTrue(self.service.process_once())
        self.assertEqual(self.job()["result_code"], "remote_unsolved")
        self.assertFalse(self.service.process_once())
        self.assertEqual(self.remote.submit_calls, 1)

    def test_lost_response_can_reconcile_solved_status(self):
        self.remote.submit_mode = "response_lost"
        self.service.process_once()
        self.remote.solved = True
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "remote_solved")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_exact_flag_history_records_remote_result_without_repost(self):
        self.remote.submit_mode = "response_lost"
        self.service.process_once()
        self.remote.history = "correct"
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "remote_submission_correct")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_failed_reconciliation_stays_terminal(self):
        self.remote.submit_mode = "unexpected_error"
        self.service.process_once()
        self.remote.challenge_solved_by_me = lambda _id: (_ for _ in ()).throw(
            RuntimeError("synthetic read failure")
        )
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "remote_check_unavailable")
        self.assertEqual(self.remote.submit_calls, 1)

    def test_remote_attempt_limit_prevents_post(self):
        self.remote.attempt_limit = True
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "attempt_limit")
        self.assertEqual(self.remote.submit_calls, 0)

    def test_remote_solved_prevents_post(self):
        self.remote.solved = True
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "already_solved")
        self.assertEqual(self.remote.submit_calls, 0)

    def test_definitive_response_is_stored_once(self):
        self.service.process_once()
        self.assertEqual(self.job()["result_code"], "accepted")
        self.assertEqual(self.remote.submit_calls, 1)
        self.assertFalse(self.service.process_once())

    def test_preflight_failure_can_retry_before_dispatch(self):
        self.remote.submission_readiness = lambda: (_ for _ in ()).throw(
            CTFdError("remote request failed")
        )
        self.service.process_once()
        self.assertEqual(self.job()["status"], "retry")
        self.assertEqual(self.job()["dispatch_started"], 0)
        self.assertEqual(self.remote.submit_calls, 0)

    def test_preflight_http_520_can_retry_without_dispatch(self):
        self.remote.submission_readiness = lambda: (_ for _ in ()).throw(
            CTFdError("The remote server returned HTTP 520.")
        )
        self.service.process_once()
        self.assertEqual(self.job()["status"], "retry")
        self.assertEqual(self.job()["dispatch_started"], 0)
        self.assertEqual(self.remote.submit_calls, 0)

    def test_preflight_rate_limit_can_retry_without_dispatch(self):
        self.remote.submission_readiness = lambda: (_ for _ in ()).throw(
            CTFdError("The CTFd site rate limited this request.")
        )
        self.service.process_once()
        self.assertEqual(self.job()["status"], "retry")
        self.assertEqual(self.job()["result_code"], "rate_limited")
        self.assertEqual(self.job()["dispatch_started"], 0)
        self.assertEqual(self.remote.submit_calls, 0)

    def test_legacy_running_dispatch_is_not_retried(self):
        with self.service.db() as db:
            db.execute(
                "UPDATE ctfd_submit_jobs SET status='running',attempts=1,dispatch_started=1 "
                "WHERE challenge_id=?", (self.challenge_id,),
            )
        self.service.process_once()
        self.assertEqual(self.remote.submit_calls, 0)
        self.assertNotEqual(self.job()["status"], "retry")

    def test_submission_keeps_matching_solver_job_provenance(self):
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
            db.execute(
                """INSERT INTO solver_jobs
                   (id,owner_user_id,workspace_id,challenge_id,account_id,provider,
                    model,reasoning_effort,status,created_at,updated_at)
                   VALUES(?,?,?,?,?,'codex','test-model','low','completed',0,0)""",
                ("source-job", self.owner_id, self.workspace_id, self.challenge_id, "account"),
            )
        self.assertTrue(self.service.enqueue_flag(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG, "agent", "source-job",
        ))
        self.assertEqual(self.job()["source_solver_job_id"], "source-job")
        history = self.http.get(f"/api/workspaces/{self.workspace_id}/ctfd/submissions")
        self.assertEqual(history.status_code, 200, history.text)
        self.assertEqual(history.json()["submissions"][0]["source_solver_job_id"], "source-job")

    def test_submission_drops_unrelated_solver_job_provenance(self):
        with self.service.db() as db:
            db.execute("DELETE FROM ctfd_submit_jobs WHERE challenge_id=?", (self.challenge_id,))
        self.assertTrue(self.service.enqueue_flag(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG, "agent", "other-job",
        ))
        self.assertIsNone(self.job()["source_solver_job_id"])

    def test_solver_flag_hook_passes_source_job_to_submitter(self):
        submitted = []
        self.app.state.telegram_flag_found = lambda *_args: True
        self.app.state.ctfd_auto_submit_flag = lambda *args: submitted.append(args) or True
        self.assertTrue(self.app.state.solver._flag_committed(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG, "source-job",
        ))
        self.assertEqual(submitted, [(
            self.owner_id, self.workspace_id, self.challenge_id, FLAG, "agent", "source-job",
        )])


if __name__ == "__main__":
    unittest.main(verbosity=2)
