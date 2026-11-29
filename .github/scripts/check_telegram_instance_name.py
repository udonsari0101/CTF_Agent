"""Regression for per-user Telegram installation labels and notification rendering."""

from __future__ import annotations

import ast
import asyncio
import sqlite3
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi import FastAPI, HTTPException

ROOT = Path(__file__).resolve().parents[2] if ".github" in Path(__file__).parts else Path.cwd()
sys.path.insert(0, str(ROOT))

from ctf_agent.telegram import (  # noqa: E402
    TelegramAPIError, _KNOWN_SOLVER_ALERT_CODES, register_telegram,
)


class TelegramInstanceNameTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        path = root / "state.sqlite3"

        @contextmanager
        def database():
            db = sqlite3.connect(path)
            db.row_factory = sqlite3.Row
            try:
                with db:
                    yield db
            finally:
                db.close()

        self.database = database
        with database() as db:
            db.execute("CREATE TABLE users(id TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
            db.executemany("INSERT INTO users(id) VALUES(?)", [("owner-a",), ("owner-b",)])
            # Simulate a pre-upgrade installation with existing per-user settings.
            db.execute("""CREATE TABLE telegram_settings(
                user_id TEXT PRIMARY KEY,chat_id INTEGER,enabled INTEGER NOT NULL DEFAULT 0,
                linked_at TEXT,last_success_at TEXT,last_failure_at TEXT,last_failure_code TEXT
            )""")
            db.execute("INSERT INTO telegram_settings(user_id,chat_id,enabled) VALUES('owner-a',123,1)")
        settings = SimpleNamespace(config_dir=root, public_origin="")
        self.service = register_telegram(FastAPI(), lambda: None, settings, database)

    def test_migration_and_owner_specific_setting(self) -> None:
        self.assertEqual(self.service.settings_for("owner-a")["instance_name"], "")
        self.service.set_instance_name("owner-a", "  Desktop <Lab>  ")
        self.assertEqual(self.service.settings_for("owner-a")["instance_name"], "Desktop <Lab>")
        self.assertEqual(self.service.settings_for("owner-b")["instance_name"], "")
        with self.database() as db:
            self.assertEqual(db.execute("SELECT chat_id,enabled FROM telegram_settings WHERE user_id='owner-a'").fetchone()[:], (None, 0))
            self.assertEqual(db.execute("SELECT instance_name FROM telegram_settings WHERE user_id='owner-b'").fetchone(), None)
        self.service.set_instance_name("owner-b", "Local")
        self.assertEqual(self.service.settings_for("owner-b")["instance_name"], "Local")

    def test_rejects_unbounded_or_multiline_names(self) -> None:
        for value in ("a" * 81, "bad\nname", "bad\x7fname"):
            with self.subTest(value=value), self.assertRaises(HTTPException):
                self.service.set_instance_name("owner-a", value)

    def test_every_notification_uses_escaped_instance_name(self) -> None:
        common = {
            "instance_name": "Lab <One>", "chat_id": 123, "workspace_id": "w", "challenge_id": "c",
            "workspace_name": "Demo", "challenge_name": "Question", "created_at": "2026-11-03",
            "solver_provider": None,
        }
        for event, additions in (
            ("flag_found", {"flag": "CTF{x}"}),
            ("writeup_ready", {"writeup_markdown": "# note"}),
            ("solver_alert", {"solver_status": "needs_input", "solver_error_code": "remote_input_required"}),
        ):
            with self.subTest(event=event):
                _, payload = self.service._notification({**common, "event_type": event, **additions})
                self.assertTrue(payload["text"].startswith("📍 <b>Lab &lt;One&gt;</b>\n"))
                self.assertNotIn("<One>", payload["text"])

    def test_test_alert_uses_saved_name_and_reports_delivery(self) -> None:
        self.service.set_instance_name("owner-a", "Lab <One>")
        with self.database() as db:
            db.execute("UPDATE telegram_settings SET chat_id=123,enabled=0 WHERE user_id='owner-a'")
        self.service._token_for = lambda user_id: "test-bot-token"  # type: ignore[method-assign]
        self.service._api = AsyncMock(return_value={"ok": True})  # type: ignore[method-assign]

        result = asyncio.run(self.service.send_test("owner-a"))

        self.assertTrue(result["sent"])
        self.assertEqual(result["instance_name"], "Lab <One>")
        args, kwargs = self.service._api.call_args
        self.assertEqual(args[0], "sendMessage")
        self.assertEqual(args[1]["chat_id"], 123)
        self.assertIn("📍 <b>Lab &lt;One&gt;</b>", args[1]["text"])
        self.assertNotIn("<One>", args[1]["text"])
        self.assertEqual(kwargs["token"], "test-bot-token")
        self.assertIsNotNone(self.service.settings_for("owner-a")["last_success_at"])

    def test_solver_alert_names_the_actual_outcome(self) -> None:
        base = {
            "event_type": "solver_alert", "instance_name": "Local", "chat_id": 123,
            "workspace_id": "w", "challenge_id": "c", "workspace_name": "Demo",
            "challenge_name": "Question", "created_at": "2026-11-03",
            "solver_provider": None,
        }
        cases = (
            ("refused", "flag_not_submitted", "풀이 실패"),
            ("refused", "premature_progress_response", "풀이 실패"),
            ("refused", "invalid_flag_candidate", "Flag 검증 실패"),
            ("refused", "flag_watcher_stopped", "Flag 처리 오류"),
            ("refused", "usage_limit_exceeded", "계정 사용량 확인 필요"),
            ("refused", "credential_required", "계정·모델 설정 확인 필요"),
            ("refused", "provider_event_overflow", "공급자 오류"),
            ("refused", "invalid_solver_output", "모델 출력 오류"),
            ("refused", "unsupported_remote_request", "원격 정보 요청 오류"),
            ("refused", "unexpected_remote_tool", "도구 사용 제한"),
            ("refused", "too_many_challenge_files", "문제 파일 처리 오류"),
            ("refused", "invalid_runtime", "실행 환경 오류"),
            ("refused", "invalid_exchange_inventory", "실행 환경 오류"),
            ("refused", "status_refused", "풀이 중단"),
            ("needs_input", "remote_input_required", "추가 입력 필요"),
            ("failed", "status_failed", "풀이 실행 오류"),
        )
        for status, code, title in cases:
            with self.subTest(status=status, code=code):
                _, payload = self.service._notification({
                    **base, "solver_status": status, "solver_error_code": code,
                })
                self.assertIn(f"<b>{title}</b>", payload["text"])
                if code == "flag_not_submitted":
                    self.assertIn("이어서 풀 수 있습니다", payload["text"])
                if code == "status_refused":
                    self.assertNotIn("풀이 실행 거부", payload["text"])
        self.assertEqual(
            self.service._solver_alert_code('{"code":"invalid_flag_candidate"}', "refused"),
            "invalid_flag_candidate",
        )

    def test_worker_refusal_codes_have_named_alert_categories(self) -> None:
        source = (ROOT / "ctf_agent" / "solver_worker.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        literal_codes = {
            node.args[0].value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "WorkerRefusal"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        }
        self.assertEqual(literal_codes - _KNOWN_SOLVER_ALERT_CODES, set())

    def test_test_alert_requires_link_and_reports_api_failure(self) -> None:
        with self.assertRaises(HTTPException) as unlinked:
            asyncio.run(self.service.send_test("owner-b"))
        self.assertEqual(unlinked.exception.status_code, 409)
        with self.database() as db:
            db.execute("UPDATE telegram_settings SET chat_id=123 WHERE user_id='owner-a'")
        self.service._token_for = lambda user_id: "test-bot-token"  # type: ignore[method-assign]
        self.service._api = AsyncMock(side_effect=TelegramAPIError("api_403"))  # type: ignore[method-assign]

        with self.assertRaises(HTTPException) as failed:
            asyncio.run(self.service.send_test("owner-a"))

        self.assertEqual(failed.exception.status_code, 502)
        self.assertEqual(self.service.settings_for("owner-a")["last_failure_code"], "api_403")


if __name__ == "__main__":
    unittest.main()
