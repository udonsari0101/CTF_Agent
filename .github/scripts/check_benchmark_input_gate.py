"""Offline checks for frozen public benchmark inputs."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.benchmark_input_gate import (  # noqa: E402
    InputGateError, digest_served_bytes, verify_public_input,
)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class InputGateTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"schema_version": 1, "profile": "source_handout",
                         "description_sha256": digest("Public question"),
                         "remote": "http://target.example/",
                         "attachments": [{"name": "for_user.zip", "size": 3,
                                          "sha256": digest("abc")} ]}
        self.challenge = {"description": "Public question", "remote": "http://target.example/",
                          "attachments": [{"id": "file1", "original_name": "for_user.zip", "size": 3}]}
        self.served = {"file1": digest("abc")}

    def test_complete_handout_passes_without_content_in_result(self):
        result = verify_public_input(self.manifest, self.challenge, self.served)
        self.assertEqual(result["attachment_count"], 1)
        self.assertEqual(result["declared_profile"], "source_handout")
        self.assertNotIn("Public question", str(result))

    def test_missing_handout_fails_before_start(self):
        self.challenge["attachments"] = []
        with self.assertRaisesRegex(InputGateError, "attachment count"):
            verify_public_input(self.manifest, self.challenge, {})

    def test_metadata_match_with_different_served_bytes_fails(self):
        with self.assertRaisesRegex(InputGateError, "bytes differ"):
            verify_public_input(self.manifest, self.challenge, {"file1": digest("xyz")})

    def test_description_or_remote_change_fails(self):
        self.challenge["description"] = "Public question plus hint"
        with self.assertRaisesRegex(InputGateError, "description changed"):
            verify_public_input(self.manifest, self.challenge, self.served)
        self.challenge["description"] = "Public question"
        self.challenge["remote"] = "http://elsewhere.example/"
        with self.assertRaisesRegex(InputGateError, "remote changed"):
            verify_public_input(self.manifest, self.challenge, self.served)

    def test_black_box_without_attachments_is_explicit(self):
        self.manifest["profile"] = "black_box"
        self.manifest["attachments"] = []
        self.manifest["remote"] = None
        self.challenge["attachments"] = []
        self.challenge["remote"] = None
        self.assertEqual(verify_public_input(self.manifest, self.challenge, {})["attachment_count"], 0)

    def test_handout_profile_requires_attachment(self):
        self.manifest["attachments"] = []
        with self.assertRaisesRegex(InputGateError, "requires an attachment"):
            verify_public_input(self.manifest, self.challenge, self.served)

    def test_stream_hash_rejects_partial_or_oversize_download(self):
        self.assertEqual(digest_served_bytes([b"a", b"bc"], 3), digest("abc"))
        with self.assertRaisesRegex(InputGateError, "shorter"):
            digest_served_bytes([b"ab"], 3)
        with self.assertRaisesRegex(InputGateError, "exceed"):
            digest_served_bytes([b"abcd"], 3)
        with self.assertRaisesRegex(InputGateError, "limit"):
            digest_served_bytes([], 4, max_bytes=3)


if __name__ == "__main__":
    unittest.main()
