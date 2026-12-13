"""Check the opt-in guest input path with real Linux processes and log files."""

from __future__ import annotations

import json
from contextlib import redirect_stdout
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from io import StringIO
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


HELPER = Path(__file__).resolve().parents[2] / "deploy" / "ctf-guest"
CURSOR = re.compile(r"cursor=(serial-[0-9]+:[0-9]+)")
END = re.compile(r"end=(serial-[0-9]+:[0-9]+)")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux FIFO and procfs required")
class GuestFifo(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ctf-guest-fifo-")
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)
        (self.workdir / "AGENTS.md").write_text("test\n", encoding="utf-8")
        self.guests: list[str] = []
        self.addCleanup(self._stop_all)
        self.echo = self.workdir / "echo.py"
        self.echo.write_text(
            "import sys\n"
            "print('READY', flush=True)\n"
            "for line in sys.stdin:\n"
            " line = line.rstrip('\\n')\n"
            " if line == 'quit': break\n"
            " print('OUT:' + line[::-1], flush=True)\n",
            encoding="utf-8",
        )

    def _run(self, *args: str, timeout: float = 10) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(HELPER), *args], cwd=self.workdir,
            capture_output=True, text=True, timeout=timeout,
        )

    def _start(self, name: str, *, fifo: bool = True, command: list[str] | None = None) -> None:
        self.guests.append(name)
        args = ["start", *(["--stdin", "fifo"] if fifo else []), name, "--",
                *(command or [sys.executable, "-u", str(self.echo)])]
        result = self._run(*args)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def _wait(self, name: str, marker: str, after: str | None = None, deadline: str = "3") -> subprocess.CompletedProcess[str]:
        args = ["wait", name, "--contains", marker, "--deadline", deadline]
        if after is not None:
            args += ["--after", after]
        return self._run(*args, timeout=8)

    def _state(self, name: str) -> dict[str, object]:
        return json.loads((self.workdir / "tmp" / "guests" / name / "state.json").read_text())

    def _fifo(self, name: str) -> Path:
        return self.workdir / "tmp" / "guests" / name / "stdin.fifo"

    def _log(self, name: str) -> Path:
        state = self._state(name)
        return self.workdir / "tmp" / "guests" / name / str(state["log"])

    def _stop_all(self) -> None:
        for name in self.guests:
            fifo = self._fifo(name)
            if fifo.is_symlink() or (fifo.exists() and not stat.S_ISFIFO(fifo.lstat().st_mode)):
                fifo.unlink()
                os.mkfifo(fifo, 0o600)
            self._run("stop", name)

    @staticmethod
    def _cursor(output: str) -> str:
        match = CURSOR.search(output)
        if not match:
            raise AssertionError(f"missing cursor: {output!r}")
        return match.group(1)

    def test_default_path_keeps_null_stdin_and_old_state_shape(self) -> None:
        self._start("plain", fifo=False, command=[sys.executable, "-c", "import time;time.sleep(30)"])
        state = self._state("plain")
        self.assertEqual(set(state), {"pid", "start_ticks", "started_monotonic", "log"})
        self.assertEqual(os.readlink(f"/proc/{state['pid']}/fd/0"), "/dev/null")
        self.assertFalse(self._fifo("plain").exists())
        refused = self._run("send", "plain", "--text", "hello")
        self.assertEqual(refused.returncode, 2, refused.stderr)

    def test_roundtrip_cursor_stale_marker_capture_and_restart(self) -> None:
        self._start("shell")
        self.assertEqual(self._wait("shell", "READY").returncode, 0)
        fifo = self._fifo("shell")
        self.assertTrue(stat.S_ISFIFO(fifo.lstat().st_mode))
        self.assertEqual(stat.S_IMODE(fifo.lstat().st_mode), 0o600)
        send = self._run("send", "shell", "--text", "abc")
        self.assertEqual(send.returncode, 0, send.stderr)
        cursor = self._cursor(send.stdout)
        self.assertIn("sent=4", send.stdout)
        observed = self._wait("shell", "OUT:cba", cursor)
        self.assertEqual(observed.returncode, 0, observed.stderr + observed.stdout)
        self.assertIn("match_end=", observed.stdout)
        stale = self._wait("shell", "READY", cursor, "0.3")
        self.assertEqual(stale.returncode, 3, stale.stderr + stale.stdout)
        self.assertNotIn("READY", stale.stdout)
        self.assertEqual(self._wait("shell", "READY").returncode, 0)
        capture = self._run("capture", "shell", "--after", cursor, "--max-bytes", "4")
        self.assertEqual(capture.returncode, 0, capture.stderr)
        self.assertIn("more=1", capture.stdout.splitlines()[0])
        self.assertEqual(capture.stdout.splitlines()[1], "OUT:")
        end = END.search(capture.stdout.splitlines()[0]).group(1)
        remainder = self._run("capture", "shell", "--after", end)
        self.assertEqual(remainder.returncode, 0, remainder.stderr)
        self.assertIn("cba", remainder.stdout)
        second = self._run("send", "shell", "--hex", "6465660a")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self._wait("shell", "OUT:fed", self._cursor(second.stdout)).returncode, 0)
        self.assertEqual(self._run("stop", "shell").returncode, 0)
        self.assertFalse(fifo.exists())
        self.assertFalse((fifo.parent / "state.json").exists())
        self._start("shell")
        old = self._run("capture", "shell", "--after", cursor)
        self.assertEqual(old.returncode, 2, old.stderr + old.stdout)

    def test_invalid_input_and_hostile_fifo_are_rejected(self) -> None:
        self._start("guard")
        self.assertEqual(self._wait("guard", "READY").returncode, 0)
        log = self._log("guard")
        size = log.stat().st_size
        for args in [
            ("--text", "a" * 4096),
            ("--text", "bad\x03"),
            ("--hex", "abc"),
            ("--hex", "zz"),
        ]:
            result = self._run("send", "guard", *args)
            self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
            self.assertEqual(log.stat().st_size, size)
        fifo = self._fifo("guard")
        fifo.unlink()
        fifo.symlink_to(log)
        result = self._run("send", "guard", "--text", "no")
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        self.assertEqual(log.stat().st_size, size)
        fifo.unlink()
        fifo.write_text("not a fifo")
        result = self._run("send", "guard", "--text", "no")
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)

    def test_match_cursor_points_past_marker_across_read_boundary(self) -> None:
        command = (
            "import time;print('x'*65534+'TARGET',flush=True);time.sleep(30)"
        )
        self._start("boundary", command=[sys.executable, "-u", "-c", command])
        state = self._state("boundary")
        start = str(state["log"])[:-4] + ":0"
        observed = self._wait("boundary", "TARGET", start)
        self.assertEqual(observed.returncode, 0, observed.stderr + observed.stdout[:200])
        self.assertIn("match_end=65540", observed.stdout)
        after = self._cursor(observed.stdout)
        self.assertTrue(after.endswith(":65540"))
        no_repeat = self._wait("boundary", "TARGET", after, "0.2")
        self.assertEqual(no_repeat.returncode, 3, no_repeat.stderr + no_repeat.stdout[:200])

    def test_replaced_fifo_does_not_strand_stop(self) -> None:
        self._start("swap")
        self.assertEqual(self._wait("swap", "READY").returncode, 0)
        fifo = self._fifo("swap")
        fifo.unlink()
        fifo.write_text("not a fifo")
        stopped = self._run("stop", "swap")
        self.assertEqual(stopped.returncode, 0, stopped.stderr + stopped.stdout)
        self.assertFalse((fifo.parent / "state.json").exists())

    def test_stray_input_path_does_not_break_default_start(self) -> None:
        self.guests.append("plain_swap")
        path = self._fifo("plain_swap")
        path.parent.mkdir(parents=True)
        path.write_text("not a fifo")
        started = self._run("start", "plain_swap", "--", sys.executable,
                            "-c", "import time;time.sleep(30)")
        self.assertEqual(started.returncode, 0, started.stderr + started.stdout)

    def test_timeout_cursor_preserves_split_marker_prefix(self) -> None:
        command = (
            "import sys,time;sys.stdout.write('TAR');sys.stdout.flush();"
            "time.sleep(1.5);print('GET',flush=True);time.sleep(30)"
        )
        self._start("split", command=[sys.executable, "-u", "-c", command])
        log = self._log("split")
        until = time.monotonic() + 3
        while log.stat().st_size < 3 and time.monotonic() < until:
            time.sleep(0.02)
        self.assertEqual(log.stat().st_size, 3)
        start = str(self._state("split")["log"])[:-4] + ":0"
        first = self._wait("split", "TARGET", start, "0.3")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        again = self._wait("split", "TARGET", self._cursor(first.stdout), "4")
        self.assertEqual(again.returncode, 0, again.stderr + again.stdout)
        self.assertIn("match_end=6", again.stdout)

    def test_send_refuses_substituted_owner_fifo(self) -> None:
        self._start("ident")
        self.assertEqual(self._wait("ident", "READY").returncode, 0)
        fifo = self._fifo("ident")
        fifo.unlink()
        os.mkfifo(fifo, 0o600)
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        sent = self._run("send", "ident", "--text", "no")
        self.assertEqual(sent.returncode, 2, sent.stderr + sent.stdout)
        try:
            received = os.read(reader, 16)
        except BlockingIOError:
            received = b""
        self.assertEqual(received, b"", "input reached a substituted FIFO")

    def test_backpressure_never_blocks_and_dead_guest_rejects_input(self) -> None:
        self._start("blocked", command=[sys.executable, "-c", "import time;time.sleep(30)"])
        before = time.monotonic()
        errors = []
        for _ in range(64):
            result = self._run("send", "blocked", "--hex", "41" * 4096, timeout=2)
            if result.returncode == 5:
                errors.append(result)
                break
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(errors, "FIFO never reported backpressure")
        self.assertLess(time.monotonic() - before, 10)
        self.assertIn("sent=0", errors[0].stdout)
        self._start("dying")
        self.assertEqual(self._wait("dying", "READY").returncode, 0)
        self.assertEqual(self._run("send", "dying", "--text", "quit").returncode, 0)
        until = time.monotonic() + 3
        while self._run("status", "dying").returncode == 0 and time.monotonic() < until:
            time.sleep(0.05)
        self.assertEqual(self._run("send", "dying", "--text", "again").returncode, 4)

    def test_stop_reaps_child_that_changes_process_group(self) -> None:
        script = (
            "import os,time;os.setpgid(0,0);"
            "print('CHILD:'+str(os.getpid()),flush=True);time.sleep(30)"
        )
        self._start("separated", fifo=False, command=[
            "/bin/sh", "-c", f"{sys.executable} -u -c {script!r}; :",
        ])
        observed = self._wait("separated", "CHILD:")
        self.assertEqual(observed.returncode, 0, observed.stderr + observed.stdout)
        match = re.search(r"CHILD:(\d+)", self._log("separated").read_text())
        self.assertIsNotNone(match)
        child_pid = int(match.group(1))
        try:
            state = self._state("separated")
            self.assertEqual(os.getsid(child_pid), state["pid"])
            self.assertNotEqual(os.getpgid(child_pid), state["pid"])
            stopped = self._run("stop", "separated")
            self.assertEqual(stopped.returncode, 0, stopped.stderr + stopped.stdout)
            try:
                stat_text = Path(f"/proc/{child_pid}/stat").read_text()
            except FileNotFoundError:
                pass
            else:
                self.assertIn(stat_text[stat_text.rfind(") ") + 2], "ZX")
        finally:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def test_status_keeps_session_child_after_leader_exits(self) -> None:
        script = (
            "import os,time\n"
            "child=os.fork()\n"
            "if child:\n"
            " time.sleep(0.5);print('CHILD:'+str(child),flush=True);os._exit(0)\n"
            "os.setpgid(0,0);time.sleep(30)\n"
        )
        self._start("orphan", fifo=False, command=[sys.executable, "-u", "-c", script])
        self.assertEqual(self._wait("orphan", "CHILD:").returncode, 0)
        match = re.search(r"CHILD:(\d+)", self._log("orphan").read_text())
        self.assertIsNotNone(match)
        child_pid = int(match.group(1))
        try:
            state = self._state("orphan")
            self.assertEqual(os.getsid(child_pid), state["pid"])
            self.assertNotEqual(os.getpgid(child_pid), state["pid"])
            self.assertEqual(self._run("status", "orphan").returncode, 0)
            self.assertEqual(self._run("stop", "orphan").returncode, 0)
        finally:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux FIFO and procfs required")
class GuestFifoEdgeCases(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ctf-guest-fifo-edge-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.log = self.directory / "serial-1.log"
        self.log.write_bytes(b"")
        self.state = {"pid": 1, "start_ticks": 1, "started_monotonic": 0,
                      "log": self.log.name}
        loader = SourceFileLoader("ctf_guest_fifo_subject", str(HELPER))
        spec = spec_from_loader(loader.name, loader)
        self.subject = module_from_spec(spec)
        loader.exec_module(self.subject)

    def _patch_state(self):
        return mock.patch.multiple(
            self.subject,
            _paths=mock.DEFAULT,
            _read_state=mock.DEFAULT,
        )

    def test_wait_scans_marker_written_at_death(self) -> None:
        output = StringIO()

        def exit_with_marker(_state):
            self.log.write_bytes(b"TARGET")
            return False

        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = self.state
            with mock.patch.object(self.subject, "_same_guest_group", side_effect=exit_with_marker):
                with redirect_stdout(output):
                    result = self.subject._wait("edge", "TARGET", 0)
        self.assertEqual(result, 0, output.getvalue())
        self.assertIn("marker=observed", output.getvalue())

    def test_wait_deadline_crossed_before_sleep_returns_cursor(self) -> None:
        output = StringIO()

        def checked_sleep(duration):
            if duration < 0:
                raise ValueError("negative sleep")

        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = self.state
            with mock.patch.object(self.subject, "_same_guest_group", return_value=True), \
                 mock.patch.object(self.subject.time, "monotonic",
                                   side_effect=[0.0, 0.5, 1.1, 1.2]), \
                 mock.patch.object(self.subject.time, "sleep", side_effect=checked_sleep):
                with redirect_stdout(output):
                    result = self.subject._wait("edge", "TARGET", 1, "serial-1:0")
        self.assertEqual(result, 3, output.getvalue())
        self.assertIn("cursor=serial-1:0", output.getvalue())

    def test_send_broken_pipe_does_not_label_live_guest_dead(self) -> None:
        fifo = self.directory / "stdin.fifo"
        os.mkfifo(fifo, 0o600)
        info = fifo.lstat()
        self.state.update(stdin="fifo", stdin_id=[info.st_dev, info.st_ino])
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        output = StringIO()
        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = self.state
            with mock.patch.object(self.subject, "_same_guest_group", return_value=True), \
                 mock.patch.object(self.subject.os, "write", side_effect=BrokenPipeError()):
                with redirect_stdout(output):
                    result = self.subject._send("edge", "hello", None, False)
        self.assertEqual(result, 5, output.getvalue())
        self.assertIn("state=running input=closed", output.getvalue())

    def test_oversized_cumulative_log_allows_new_cursor_span(self) -> None:
        fifo = self.directory / "stdin.fifo"
        os.mkfifo(fifo, 0o600)
        info = fifo.lstat()
        self.state.update(stdin="fifo", stdin_id=[info.st_dev, info.st_ino])
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        self.log.write_bytes(b"x" * 5000)
        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = self.state
            with mock.patch.object(self.subject, "MAX_LOG_SCAN", 4096), \
                 mock.patch.object(self.subject, "_same_guest_group", return_value=True):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(self.subject._send("edge", "ping", None, False), 0)
                cursor = CURSOR.search(output.getvalue()).group(1)
                self.assertEqual(cursor, "serial-1:5000")
                self.assertEqual(os.read(reader, 5), b"ping\n")
                with self.log.open("ab") as stream:
                    stream.write(b"TARGET")
                observed = StringIO()
                with redirect_stdout(observed):
                    self.assertEqual(self.subject._wait("edge", "TARGET", 0, cursor), 0)
                self.assertIn("marker=observed", observed.getvalue())
                captured = StringIO()
                with redirect_stdout(captured):
                    self.assertEqual(self.subject._capture("edge", cursor, 10), 0)
                self.assertIn("TARGET", captured.getvalue())
                with self.assertRaisesRegex(ValueError, r"cursor=serial-1:5006"):
                    self.subject._wait("edge", "missing", 0)

    def test_retry_cursor_works_when_next_marker_is_longer(self) -> None:
        self.log.write_bytes(b"log")
        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = self.state
            with mock.patch.object(self.subject, "_same_guest_group", return_value=True):
                first = StringIO()
                with redirect_stdout(first):
                    self.assertEqual(self.subject._wait("edge", "X", 0, "serial-1:0"), 3)
                cursor = CURSOR.search(first.getvalue()).group(1)
                with self.log.open("ab") as stream:
                    stream.write(b"in: ")
                second = StringIO()
                with redirect_stdout(second):
                    result = self.subject._wait("edge", "login: ", 0, cursor)
        self.assertEqual(result, 0, second.getvalue())

    def test_failed_mkfifo_preserves_colliding_file(self) -> None:
        fifo = self.directory / "stdin.fifo"

        def collide(path, _mode):
            Path(path).write_text("belongs to another process", encoding="utf-8")
            raise FileExistsError("colliding path")

        with self._patch_state() as patched:
            patched["_paths"].return_value = (self.directory, self.directory / ".lock",
                                               self.directory / "state.json")
            patched["_read_state"].return_value = None
            with mock.patch.object(self.subject.os, "mkfifo", side_effect=collide):
                with self.assertRaises(FileExistsError):
                    self.subject._start("edge", [sys.executable, "-c", "pass"], "fifo")
        self.assertEqual(fifo.read_text(encoding="utf-8"), "belongs to another process")


if __name__ == "__main__":
    unittest.main()
