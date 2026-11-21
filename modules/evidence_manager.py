import hashlib
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

# The project folder (the one that contains app.py)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = PROJECT_ROOT / "data" / "evidence"


def utc_now():
    """Current time in UTC, for example '2026-11-19 10:15:30 UTC'."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def generate_investigation_id():
    """A unique case ID such as PT-20261119-A3F9C1."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"PT-{stamp}-{secrets.token_hex(3).upper()}"


def sha256_of_file(path):
    """SHA-256 of a file on disk, read in small chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def preserve_original(case_id, file_bytes):
    """Write the uploaded bytes, unchanged, into the evidence store.

    The file is created with mode 'xb' (it can never overwrite an existing file),
    then marked read-only, then re-read from disk and hashed.
    """
    folder = EVIDENCE_DIR / case_id
    folder.mkdir(parents=True, exist_ok=False)

    stored = folder / "original.eml"
    with open(stored, "xb") as file:
        file.write(file_bytes)
    os.chmod(stored, stat.S_IREAD)

    return {
        "relative_path": stored.relative_to(PROJECT_ROOT).as_posix(),
        "stored_hash": sha256_of_file(stored),
    }


def verify_evidence(relative_path, expected_hash):
    """Re-hash the stored file and compare it with the recorded hash."""
    path = PROJECT_ROOT / relative_path
    if not path.exists():
        return {"status": "MISSING", "current_hash": "", "matches": False}
    try:
        current = sha256_of_file(path)
    except OSError:
        return {"status": "UNREADABLE", "current_hash": "", "matches": False}

    matches = current == expected_hash
    return {
        "status": "VERIFIED" if matches else "MISMATCH",
        "current_hash": current,
        "matches": matches,
    }


def make_event(event_type, description, actor, hash_before="", hash_after="", status=""):
    """One entry in the chain-of-custody log."""
    return {
        "timestamp": utc_now(),
        "event_type": event_type,
        "actor": actor or "Not recorded",
        "description": description,
        "hash_before": hash_before,
        "hash_after": hash_after,
        "status": status,
    }