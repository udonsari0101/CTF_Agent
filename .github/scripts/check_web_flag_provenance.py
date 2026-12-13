"""Regression cases for source-literal flag handoff on remote web challenges."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ctf_agent.flag_provenance import literal_in_supplied_inputs, scan_supplied_inputs


class WebFlagProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workdir = Path(temporary.name)
        (self.workdir / "attachments").mkdir()
        (self.workdir / "extracted" / "source").mkdir(parents=True)

    def test_source_literal_is_detected_across_read_chunks(self) -> None:
        candidate = "CTF{source_placeholder_not_remote}"
        (self.workdir / "extracted" / "source" / "bot.ts").write_bytes(
            b"x" * (64 * 1024 - 8) + candidate.encode() + b"\n"
        )
        self.assertTrue(literal_in_supplied_inputs(self.workdir, candidate))

    def test_source_literal_is_detected_when_reads_are_short(self) -> None:
        candidate = "CTF{short_reads_cross_chunk_boundary}"
        (self.workdir / "attachments" / "binary").write_bytes(
            b"prefix:" + candidate.encode("utf-8") + b":suffix"
        )
        original_read = os.read
        with patch(
            "ctf_agent.flag_provenance.os.read",
            side_effect=lambda fd, size: original_read(fd, min(size, 1)),
        ):
            self.assertTrue(literal_in_supplied_inputs(self.workdir, candidate))

    def test_large_input_prefix_hit_and_negative_coverage(self) -> None:
        source_literal = "CTF{literal_hidden_in_large_input}"
        (self.workdir / "attachments" / "large.bin").write_bytes(
            source_literal.encode("utf-8") + b"x" * (8 * 1024 * 1024)
        )
        hit = scan_supplied_inputs(self.workdir, source_literal)
        self.assertEqual((hit.found, hit.origin), (True, "attachments"))
        missing = scan_supplied_inputs(self.workdir, "CTF{not_in_large_input}")
        self.assertEqual((missing.found, missing.complete), (False, False))

    def test_trusted_attachment_source_and_extracted_files_are_both_scanned(self) -> None:
        # Production stages raw attachments as symlinks to a read-only input
        # mount. Scan the trusted source itself, not agent-writable links.
        trusted = self.workdir / "readonly-input" / "attachments"
        trusted.mkdir(parents=True)
        (trusted / "raw.bin").write_bytes(b"CTF{raw_source_literal}")
        (self.workdir / "extracted" / "source" / "expanded.txt").write_bytes(
            b"CTF{extracted_literal}"
        )
        raw = scan_supplied_inputs(
            self.workdir, "CTF{raw_source_literal}", attachments_root=trusted
        )
        expanded = scan_supplied_inputs(
            self.workdir, "CTF{extracted_literal}", attachments_root=trusted
        )
        self.assertEqual((raw.found, raw.origin), (True, "attachments"))
        self.assertEqual((expanded.found, expanded.origin), (True, "extracted"))

    def test_trusted_attachment_source_keeps_byte_budget(self) -> None:
        trusted = self.workdir / "readonly-input" / "attachments"
        trusted.mkdir(parents=True)
        (trusted / "large.bin").write_bytes(b"CTF{hidden}" + b"x" * 32)
        with patch("ctf_agent.flag_provenance.MAX_FILE_BYTES", 8):
            result = scan_supplied_inputs(
                self.workdir, "CTF{hidden}", attachments_root=trusted
            )
        self.assertEqual((result.found, result.complete), (False, False))

    def test_file_growth_cannot_exceed_charged_bytes(self) -> None:
        (self.workdir / "attachments" / "growing.bin").write_bytes(b"x" * 10)
        served = 0

        def endless(_descriptor: int, size: int) -> bytes:
            nonlocal served
            served += size
            return b"x" * size

        with patch("ctf_agent.flag_provenance.os.read", side_effect=endless):
            result = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertEqual((result.found, result.complete), (False, False))
        self.assertLessEqual(served, 11)

    def test_exact_file_and_total_limits_are_complete(self) -> None:
        for name in ("a", "b", "c"):
            (self.workdir / "attachments" / name).write_bytes(b"data")
        with patch("ctf_agent.flag_provenance.MAX_FILES", 3), patch(
            "ctf_agent.flag_provenance.MAX_TOTAL_BYTES", 12
        ):
            result = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertEqual((result.found, result.complete), (False, True))

    def test_oversized_prefix_literal_is_still_detected(self) -> None:
        candidate = "CTF{oversized_prefix}"
        (self.workdir / "attachments" / "large.bin").write_bytes(
            candidate.encode() + b"x" * 32
        )
        with patch("ctf_agent.flag_provenance.MAX_FILE_BYTES", 32):
            result = scan_supplied_inputs(self.workdir, candidate)
        self.assertEqual((result.found, result.origin), (True, "attachments"))

    @unittest.skipUnless(hasattr(os, "O_BINARY"), "Windows binary mode only")
    def test_ctrl_z_does_not_hide_source_literal(self) -> None:
        candidate = "CTF{after_ctrl_z}"
        (self.workdir / "attachments" / "bytes.bin").write_bytes(
            b"before\x1a" + candidate.encode()
        )
        self.assertTrue(scan_supplied_inputs(self.workdir, candidate).found)

    def test_file_limit_reports_incomplete(self) -> None:
        for name in ("a", "b", "c"):
            (self.workdir / "attachments" / name).write_text("ordinary data", encoding="utf-8")
        with patch("ctf_agent.flag_provenance.MAX_FILES", 2):
            result = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertFalse(result.found)
        self.assertFalse(result.complete)

    def test_complete_negative_and_read_failure_are_distinct(self) -> None:
        (self.workdir / "attachments" / "source.txt").write_text(
            "ordinary data", encoding="utf-8"
        )
        clean = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertEqual((clean.found, clean.complete), (False, True))
        with patch("ctf_agent.flag_provenance.os.open", side_effect=OSError("read failed")):
            failed = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertEqual((failed.found, failed.complete), (False, False))

    def test_file_growth_does_not_escape_the_read_budget(self) -> None:
        (self.workdir / "attachments" / "growing.bin").write_bytes(b"xx")
        original_read = os.read

        def grow_after_scan(fd: int, size: int) -> bytes:
            return b"x" if size == 1 else original_read(fd, size)

        with patch("ctf_agent.flag_provenance.MAX_FILE_BYTES", 2), patch(
            "ctf_agent.flag_provenance.os.read", side_effect=grow_after_scan
        ):
            result = scan_supplied_inputs(self.workdir, "CTF{not_here}")
        self.assertEqual((result.found, result.complete), (False, False))

    def test_remote_unique_value_does_not_match_local_source(self) -> None:
        (self.workdir / "extracted" / "source" / "bot.ts").write_text(
            'const FLAG="CTF{source_placeholder}";', encoding="utf-8"
        )
        self.assertFalse(
            literal_in_supplied_inputs(self.workdir, "CTF{remote_random_value}")
        )

    def test_model_generated_files_are_not_evidence_of_local_literal(self) -> None:
        (self.workdir / "solver.py").write_text('print("CTF{model_result}")')
        (self.workdir / "notes.md").write_text("CTF{model_result}")
        self.assertFalse(literal_in_supplied_inputs(self.workdir, "CTF{model_result}"))

    def test_description_literal_and_symlink_boundaries(self) -> None:
        candidate = "CTF{example_only}"
        self.assertTrue(
            literal_in_supplied_inputs(self.workdir, candidate, "Example: " + candidate)
        )
        outside = self.workdir / "outside"
        outside.write_text(candidate)
        try:
            (self.workdir / "attachments" / "outside-link").symlink_to(outside)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink unavailable: {exc}")
        self.assertFalse(literal_in_supplied_inputs(self.workdir, candidate))


if __name__ == "__main__":
    unittest.main()
