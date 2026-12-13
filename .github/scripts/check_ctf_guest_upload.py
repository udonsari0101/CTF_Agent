"""Exercise bounded, resumable guest file transfer with a real FIFO and shell."""

from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[2] / "deploy" / "ctf-guest"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux FIFO and procfs required")
class GuestUpload(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ctf-guest-upload-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "AGENTS.md").write_text("test\n", encoding="utf-8")
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self.shell = self.root / "shell.py"
        self.shell.write_text(
            "import os,subprocess,sys,time\n"
            "print('READY',flush=True)\n"
            "drop=len(sys.argv)>3 and sys.argv[3]=='drop-final'\n"
            "for line in sys.stdin:\n"
            " sys.stdout.write(line);sys.stdout.flush()\n"
            " time.sleep(float(sys.argv[1]))\n"
            " env=os.environ.copy()\n"
            " if len(sys.argv)>2 and sys.argv[2]: env['PATH']=sys.argv[2]+':'+env['PATH']\n"
            " result=subprocess.run(['/bin/sh','-c',line],capture_output=True,text=True,env=env,check=False)\n"
            " if drop and 'finalize_' in line: drop=False\n"
            " else: sys.stdout.write(result.stdout+result.stderr);sys.stdout.flush()\n",
            encoding="utf-8",
        )
        self.started = False
        self.addCleanup(self._stop)

    def _run(self, *args: str, timeout: float = 12) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(HELPER), *args],
                              cwd=self.root, text=True, capture_output=True, timeout=timeout)

    def _start(self, delay: str = "0", path_prefix: str | None = None,
               drop_final_ack: bool = False) -> None:
        result = self._run("start", "--stdin", "fifo", "vm", "--",
                           sys.executable, "-u", str(self.shell), delay,
                           *([path_prefix or "", "drop-final"] if drop_final_ack
                             else ([path_prefix] if path_prefix else [])))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.started = True
        ready = self._run("wait", "vm", "--contains", "READY", "--deadline", "3")
        self.assertEqual(ready.returncode, 0, ready.stderr + ready.stdout)

    def _stop(self) -> None:
        if self.started:
            self._run("stop", "vm")

    def _upload(self, source: str, dest: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return self._run("upload", "vm", "--source", source, "--dest", str(dest), *args,
                         timeout=15)

    def test_plain_upload_resumes_across_short_calls_and_ignores_serial_echo(self) -> None:
        self._start("0.25")
        data = bytes(range(256)) * 32
        (self.root / "payload.bin").write_bytes(data)
        dest = self.remote / "payload.bin"
        first = self._upload("payload.bin", dest, "--compress", "never", "--deadline", "0.6")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        self.assertIn("guest_verified=0", first.stdout)
        blocked = self._run("send", "vm", "--text", "not now")
        self.assertEqual(blocked.returncode, 2, blocked.stderr + blocked.stdout)
        result = first
        for _ in range(20):
            result = self._upload("payload.bin", dest, "--compress", "never", "--deadline", "1.2")
            if result.returncode != 3:
                break
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("upload=verified", result.stdout)
        self.assertEqual(dest.read_bytes(), data)
        self.assertIn(hashlib.sha256(data).hexdigest(), result.stdout)
        sent = self._run("send", "vm", "--text", "echo DONE")
        self.assertEqual(sent.returncode, 0, sent.stderr + sent.stdout)

    def test_gzip_upload_and_existing_destination_are_checked(self) -> None:
        self._start()
        data = b"ABCD" * 10000
        (self.root / "compressible.bin").write_bytes(data)
        dest = self.remote / "compact.bin"
        result = self._upload("compressible.bin", dest, "--deadline", "20")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(dest.read_bytes(), data)
        overwrite = self._upload("compressible.bin", dest, "--deadline", "3")
        self.assertEqual(overwrite.returncode, 5, overwrite.stderr + overwrite.stdout)
        self.assertEqual(dest.read_bytes(), data)

    def test_changed_source_requires_reset_and_does_not_publish_partial(self) -> None:
        self._start("0.3")
        source = self.root / "mutable.bin"
        source.write_bytes(bytes(range(256)) * 16)
        dest = self.remote / "mutable.bin"
        first = self._upload("mutable.bin", dest, "--compress", "never", "--deadline", "0.2")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        source.write_bytes(b"changed")
        changed = self._upload("mutable.bin", dest, "--compress", "never", "--deadline", "3")
        self.assertEqual(changed.returncode, 2, changed.stderr + changed.stdout)
        self.assertIn("inputs or guest boot changed", changed.stderr)
        self.assertFalse(dest.exists())
        restart = self._upload("mutable.bin", dest, "--reset", "--deadline", "5")
        self.assertEqual(restart.returncode, 0, restart.stderr + restart.stdout)
        self.assertEqual(dest.read_bytes(), b"changed")

    def test_symlink_source_and_invalid_destination_are_rejected_before_send(self) -> None:
        self._start()
        source = self.root / "data.bin"
        source.write_bytes(b"test")
        (self.root / "link.bin").symlink_to(source)
        invalid = self._upload("link.bin", self.remote / "linked.bin")
        self.assertEqual(invalid.returncode, 2, invalid.stderr + invalid.stdout)
        self.assertIn("cannot contain a link", invalid.stderr)
        bad_dest = self._upload("data.bin", Path("/tmp/bad;name"))
        self.assertEqual(bad_dest.returncode, 2, bad_dest.stderr + bad_dest.stdout)

    def test_checksum_command_failure_never_reports_verified(self) -> None:
        fake = self.root / "fakebin"
        fake.mkdir()
        checksum = fake / "sha256sum"
        checksum.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        checksum.chmod(0o755)
        self._start(path_prefix=str(fake))
        (self.root / "sample.bin").write_bytes(b"sample")
        dest = self.remote / "sample.bin"
        result = self._upload("sample.bin", dest, "--deadline", "5")
        self.assertEqual(result.returncode, 5, result.stderr + result.stdout)
        self.assertIn("guest_verified=0", result.stdout)
        self.assertFalse(dest.exists())

    def test_abort_discards_local_state_without_stopping_guest(self) -> None:
        self._start("0.3")
        (self.root / "partial.bin").write_bytes(bytes(range(256)) * 12)
        dest = self.remote / "partial.bin"
        first = self._upload("partial.bin", dest, "--compress", "never", "--deadline", "0.1")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        aborted = self._run("upload-abort", "vm")
        self.assertEqual(aborted.returncode, 0, aborted.stderr + aborted.stdout)
        self.assertIn("upload=aborted", aborted.stdout)
        self.assertFalse(dest.exists())
        self.assertEqual(self._run("send", "vm", "--text", "echo STILL_RUNNING").returncode, 0)

    def test_final_ack_loss_recovers_from_verified_existing_destination(self) -> None:
        self._start(drop_final_ack=True)
        data = b"short transfer\n"
        (self.root / "ack.bin").write_bytes(data)
        dest = self.remote / "ack.bin"
        first = self._upload("ack.bin", dest, "--deadline", "1")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        self.assertEqual(dest.read_bytes(), data)
        second = self._upload("ack.bin", dest, "--deadline", "3")
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        self.assertIn("upload=verified", second.stdout)
        self.assertEqual(dest.read_bytes(), data)

    def test_stop_clears_malformed_upload_state(self) -> None:
        self._start()
        directory = self.root / "tmp" / "guests" / "vm"
        upload = directory / "upload.json"
        upload.symlink_to(self.root / "AGENTS.md")
        stopped = self._run("stop", "vm")
        self.assertEqual(stopped.returncode, 0, stopped.stderr + stopped.stdout)
        self.assertFalse(upload.is_symlink())
        self.assertFalse((directory / "state.json").exists())
        self.started = False
        self._start()


if __name__ == "__main__":
    unittest.main()
