"""Check that the declared public input reached a benchmark challenge.

This module is deliberately offline. A caller must hash the bytes served by
the challenge attachment endpoint and pass those digests here. Attachment
metadata alone cannot establish that the model received the declared handout.
The manifest describes supplied material, not whether a puzzle is solvable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable


class InputGateError(ValueError):
    """The live challenge does not match its frozen public input."""


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_PROFILES = frozenset({"black_box", "artifact_handout", "source_handout"})


def digest_served_bytes(chunks: Iterable[bytes], declared_size: int, *,
                        max_bytes: int = 512 * 1024 * 1024) -> str:
    """Hash a bounded download without storing its contents or trusting its length."""
    if (type(declared_size) is not int or declared_size < 0
            or type(max_bytes) is not int or max_bytes < 0 or declared_size > max_bytes):
        raise InputGateError("attachment: declared size exceeds verification limit")
    total = 0
    digest = hashlib.sha256()
    for chunk in chunks:
        if not isinstance(chunk, bytes):
            raise InputGateError("attachment: expected byte chunks")
        total += len(chunk)
        if total > declared_size:
            raise InputGateError("attachment: served bytes exceed declared size")
        digest.update(chunk)
    if total != declared_size:
        raise InputGateError("attachment: served bytes shorter than declared size")
    return digest.hexdigest()


def _sha(value: Any, field: str) -> str:
    if not isinstance(value, str) or _SHA.fullmatch(value) is None:
        raise InputGateError(f"{field}: expected SHA-256 hex digest")
    return value


def _attachment(value: Any, field: str) -> tuple[str, int, str]:
    if not isinstance(value, dict) or set(value) != {"name", "size", "sha256"}:
        raise InputGateError(f"{field}: expected name, size and sha256")
    name = value["name"]
    size = value["size"]
    if not isinstance(name, str) or not name or len(name) > 255 or any(ord(c) < 32 for c in name):
        raise InputGateError(f"{field}.name: invalid value")
    if type(size) is not int or size < 0:
        raise InputGateError(f"{field}.size: invalid value")
    return name, size, _sha(value["sha256"], f"{field}.sha256")


def verify_public_input(manifest: Any, challenge: Any,
                        served_attachment_digests: dict[str, str]) -> dict[str, Any]:
    """Return a content-free attestation, or fail before starting a paid solver.

    ``served_attachment_digests`` is keyed by attachment ID. The caller must
    compute it from the authenticated download response, not a local ZIP or DB
    metadata. This also detects stale or partial uploads.
    """
    if (not isinstance(manifest, dict)
            or set(manifest) != {"schema_version", "profile", "description_sha256", "remote", "attachments"}
            or manifest["schema_version"] != 1
            or type(manifest["schema_version"]) is not int):
        raise InputGateError("manifest: unsupported fields or schema version")
    profile = manifest["profile"]
    if not isinstance(profile, str) or profile not in _PROFILES:
        raise InputGateError("manifest.profile: invalid value")
    _sha(manifest["description_sha256"], "manifest.description_sha256")
    if manifest["remote"] is not None and not isinstance(manifest["remote"], str):
        raise InputGateError("manifest.remote: expected string or null")
    declared = manifest["attachments"]
    if not isinstance(declared, list):
        raise InputGateError("manifest.attachments: expected array")
    if profile != "black_box" and not declared:
        raise InputGateError("manifest: handout profile requires an attachment")
    expected = Counter(_attachment(item, f"manifest.attachments[{index}]")
                       for index, item in enumerate(declared))

    if not isinstance(challenge, dict):
        raise InputGateError("challenge: expected object")
    description = challenge.get("description")
    if not isinstance(description, str) or hashlib.sha256(description.encode("utf-8")).hexdigest() != manifest["description_sha256"]:
        raise InputGateError("challenge: description changed")
    if challenge.get("remote") != manifest["remote"]:
        raise InputGateError("challenge: remote changed")
    attached = challenge.get("attachments")
    if not isinstance(attached, list) or len(attached) != len(declared):
        raise InputGateError("challenge: attachment count differs")
    if not isinstance(served_attachment_digests, dict):
        raise InputGateError("served_attachment_digests: expected object")
    observed = []
    used_ids: set[str] = set()
    for index, item in enumerate(attached):
        if not isinstance(item, dict):
            raise InputGateError(f"challenge.attachments[{index}]: expected object")
        attachment_id = item.get("id")
        if not isinstance(attachment_id, str) or not attachment_id or attachment_id in used_ids:
            raise InputGateError("challenge: invalid or repeated attachment ID")
        used_ids.add(attachment_id)
        observed.append(_attachment({"name": item.get("original_name"),
                                     "size": item.get("size"),
                                     "sha256": served_attachment_digests.get(attachment_id)},
                                    f"challenge.attachments[{index}]"))
    if set(served_attachment_digests) != used_ids:
        raise InputGateError("challenge: unexpected attachment digest keys")
    if Counter(observed) != expected:
        raise InputGateError("challenge: attachment name, size or bytes differ")

    canonical = {"schema_version": 1, "profile": profile,
                 "description_sha256": manifest["description_sha256"],
                 "remote": manifest["remote"],
                 "attachments": [dict(name=name, size=size, sha256=digest)
                                 for name, size, digest in sorted(expected.elements())]}
    frozen_digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":"),
                                              ensure_ascii=False).encode("utf-8")).hexdigest()
    return {"declared_profile": profile, "input_sha256": frozen_digest,
            "description_sha256": manifest["description_sha256"],
            "attachment_count": len(declared),
            "attachment_sha256": [entry["sha256"] for entry in canonical["attachments"]]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("challenge", type=Path,
                        help="authenticated challenge metadata snapshot")
    parser.add_argument("served_digests", type=Path,
                        help="attachment ID to SHA-256, computed from served bytes")
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        challenge = json.loads(args.challenge.read_text(encoding="utf-8"))
        digests = json.loads(args.served_digests.read_text(encoding="utf-8"))
        result = verify_public_input(manifest, challenge, digests)
    except (InputGateError, OSError, ValueError) as exc:
        parser.exit(2, f"benchmark public input: {exc}\n")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
