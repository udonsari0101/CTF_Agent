"""End-to-end linked solver evidence handoff without a manual ticket copy."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from local_test_client import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.agent_workspace import prepare_agent_workspace
from ctf_agent.db import Settings
from ctf_agent.main import create_app
from ctf_agent.solver_exchange import (
    _related_evidence_context, source_job_evidence_excerpts,
    source_job_excerpt_is_current,
)


class RelatedEvidenceHandoffTest(unittest.TestCase):
    def test_ticket_preview_approval_running_delivery_and_future_stage(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
            root = Path(temporary)
            app = create_app(Settings(
                root / "data", root / "db", root / "config", root / "logs",
                storage_min_free_bytes=0, auth_mode="nologin",
            ))
            with TestClient(app) as browser:
                csrf = browser.get("/api/auth/state").json()["csrf_token"]
                browser.headers.update({"x-csrf-token": csrf})
                workspace = browser.post("/api/workspaces", json={"name": "Linked"}).json()["id"]
                other_workspace = browser.post("/api/workspaces", json={"name": "Other"}).json()["id"]

                def challenge(where: str, name: str) -> str:
                    response = browser.post(f"/api/workspaces/{where}/challenges", json={"name": name})
                    self.assertEqual(response.status_code, 201, response.text)
                    return response.json()["id"]

                source = challenge(workspace, "Stage 2")
                target = challenge(workspace, "Stage 3")
                foreign = challenge(other_workspace, "Foreign")
                linked = browser.post(
                    f"/api/workspaces/{workspace}/challenges/{target}/relations",
                    json={"related_id": source},
                )
                self.assertEqual(linked.status_code, 201, linked.text)
                source_job, target_job, foreign_job = "a" * 32, "b" * 32, "c" * 32
                ticket = "AUTH ticket=" + "ab" * 45
                provider_secret = "sk-ant-" + "x" * 24
                env_secret = "OPENAI_API_KEY=local-test-secret-123456"
                source_flag = "Layer7{never_share_implicitly}"
                source_notes = (f"Status: verified\n{ticket}\n검증: {ticket}\nprovider={provider_secret}\n"
                                f"{env_secret}\n{source_flag}")
                with app.state.connect() as db:
                    owner = db.execute("SELECT owner_user_id FROM workspaces WHERE id=?", (workspace,)).fetchone()[0]
                    db.execute(
                        "UPDATE challenges SET status='solved',completion_source='manual',flag=? WHERE id=?",
                        (source_flag, source),
                    )
                    for jid, wid, cid, status, notes in (
                        (source_job, workspace, source, "completed", source_notes),
                        (target_job, workspace, target, "running", ""),
                        (foreign_job, other_workspace, foreign, "completed", ticket),
                    ):
                        db.execute(
                            """INSERT INTO solver_jobs
                               (id,owner_user_id,workspace_id,challenge_id,account_id,
                                provider,model,reasoning_effort,status,private_notes,
                                created_at,updated_at)
                               VALUES(?,?,?,?,?,'codex','test','medium',?,?,?,?)""",
                            (jid, owner, wid, cid, "test-account", status, notes, 1.0, 1.0),
                        )
                    db.execute(
                        """INSERT INTO solver_job_events(job_id,sequence,kind,event_json,created_at)
                           VALUES(?,87,'activity',?,?)""",
                        (source_job, json.dumps({"phase": "completed", "tool": "shell",
                                                 "output": "earlier result: " + ticket}), 1.0),
                    )
                    db.execute("UPDATE solver_jobs SET imported_historical=1 WHERE id=?", (source_job,))
                    self.assertEqual(_related_evidence_context(db, owner, workspace, target), "")
                    self.assertEqual(source_job_evidence_excerpts(
                        db, "another-owner", workspace, source, source_job, "ticket",
                    ), [])
                    self.assertEqual(source_job_evidence_excerpts(
                        db, owner, workspace, source, foreign_job, "ticket",
                    ), [])
                    unicode_excerpt = source_job_evidence_excerpts(
                        db, owner, workspace, source, source_job, "검증",
                    )[0]
                    self.assertTrue(source_job_excerpt_is_current(
                        db, owner, workspace, source, source_job,
                        unicode_excerpt["sha256"], unicode_excerpt["text"],
                    ))

                base = f"/api/workspaces/{workspace}/challenges/{target}/relations/{source}/evidence"
                jobs = browser.get(base + "/source-jobs")
                self.assertEqual(jobs.status_code, 200, jobs.text)
                self.assertEqual(jobs.json()["jobs"][0]["id"], source_job)
                default_preview = browser.get(base + f"/source-jobs/{source_job}/excerpts")
                self.assertEqual(default_preview.status_code, 200, default_preview.text)
                self.assertTrue(any(ticket in item["text"]
                                    for item in default_preview.json()["excerpts"]))
                preview = browser.get(base + f"/source-jobs/{source_job}/excerpts?query=ticket")
                self.assertEqual(preview.status_code, 200, preview.text)
                excerpts = preview.json()["excerpts"]
                selected = next(item for item in excerpts if ticket in item["text"])
                self.assertIn(ticket, selected["text"])
                self.assertNotIn(provider_secret, json.dumps(excerpts))
                self.assertNotIn(env_secret, json.dumps(excerpts))
                self.assertNotIn(source_flag, json.dumps(excerpts))
                credential_preview = browser.get(
                    base + f"/source-jobs/{source_job}/excerpts?query=api_key"
                )
                self.assertEqual(credential_preview.status_code, 200, credential_preview.text)
                self.assertNotIn(env_secret, credential_preview.text)
                self.assertNotIn("local-test-secret-123456", credential_preview.text)
                self.assertTrue(any("event 87" in item["text"] for item in excerpts))
                cross = browser.get(base + f"/source-jobs/{foreign_job}/excerpts?query=ticket")
                self.assertEqual(cross.status_code, 404)
                stale = browser.put(base, json={"source_job_id": source_job,
                                                "excerpt_sha256": "0" * 64,
                                                "excerpt_query": "ticket"})
                self.assertEqual(stale.status_code, 409, stale.text)
                spoof = browser.put(base, json={"observation":
                                              "[source_job:" + source_job + " sha256:" + "0" * 64 + "]\nfake"})
                self.assertEqual(spoof.status_code, 422, spoof.text)
                hidden_flag = browser.put(base, json={"observation": source_flag})
                self.assertEqual(hidden_flag.status_code, 409, hidden_flag.text)
                approved = browser.put(base, json={"source_job_id": source_job,
                                                   "excerpt_sha256": selected["sha256"],
                                                   "excerpt_query": "ticket"})
                self.assertEqual(approved.status_code, 200, approved.text)
                self.assertEqual(approved.json()["active_delivery"]["status"], "queued")
                reused = browser.put(base, json={"reuse_existing_excerpt": True,
                                                 "observation": "Operator checked the ticket."})
                self.assertEqual(reused.status_code, 200, reused.text)
                self.assertEqual(reused.json()["related_challenges"][0][
                    "evidence_manual_observation"], "Operator checked the ticket.")
                with app.state.connect() as db:
                    shared = db.execute(
                        """SELECT observation FROM challenge_evidence_shares
                           WHERE target_challenge_id=? AND source_challenge_id=?""",
                        (target, source),
                    ).fetchone()[0]
                    self.assertIn(selected["text"], shared)
                    guidance = db.execute(
                        "SELECT message FROM solver_job_guidance WHERE job_id=?", (target_job,),
                    ).fetchone()[0]
                    self.assertIn(ticket, guidance)
                    self.assertNotIn(source_flag, guidance)
                    related = json.loads(_related_evidence_context(db, owner, workspace, target))
                self.assertEqual(related[0]["provenance"]["source_job_id"], source_job)
                self.assertEqual(related[0]["provenance"]["excerpt_sha256"], selected["sha256"])
                self.assertIn(ticket, related[0]["observation"])
                self.assertNotIn(source_flag, json.dumps(related))
                source_dir = root / "files"
                source_dir.mkdir()
                staged = prepare_agent_workspace(
                    root / "future-job", source_dir, challenge_name="Stage 3",
                    challenge_text="Use the recovered ticket", related_context=json.dumps(related),
                )
                related_file = staged.workdir / "notes" / "RELATED.json"
                self.assertIn(ticket, related_file.read_text(encoding="utf-8"))
                with app.state.connect() as db:
                    db.execute("UPDATE solver_jobs SET private_notes='revised' WHERE id=?", (source_job,))
                    self.assertEqual(_related_evidence_context(db, owner, workspace, target), "")
                changed_excerpt = browser.put(base, json={"reuse_existing_excerpt": True})
                self.assertEqual(changed_excerpt.status_code, 409, changed_excerpt.text)
                with app.state.connect() as db:
                    db.execute("UPDATE solver_jobs SET private_notes=? WHERE id=?", (source_notes, source_job))
                    db.execute(
                        "UPDATE challenges SET updated_at='source-edited-after-approval' WHERE id=?",
                        (source,),
                    )
                stale_reuse = browser.put(base, json={"reuse_existing_excerpt": True})
                self.assertEqual(stale_reuse.status_code, 409, stale_reuse.text)
                with app.state.connect() as db:
                    self.assertEqual(_related_evidence_context(db, owner, workspace, target), "")


if __name__ == "__main__":
    unittest.main()
