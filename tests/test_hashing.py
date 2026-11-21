import os
import re
import stat

import pytest

import modules.evidence_manager as evidence
from modules.attachment_analyzer import calculate_sha256

SAMPLE_EMAIL = b"From: a@example.com\nSubject: Test\n\nBody\n"


def make_writable(path):
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


@pytest.fixture
def evidence_store(tmp_path, monkeypatch):
    """Point the evidence manager at a temporary folder, so real evidence is never touched."""
    monkeypatch.setattr(evidence, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(evidence, "EVIDENCE_DIR", tmp_path / "data" / "evidence")
    return tmp_path


def test_known_sha256_values():
    assert calculate_sha256(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert calculate_sha256(b"hello world") == (
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")


def test_hash_format_and_repeatability():
    digest = calculate_sha256(b"Hello world")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert digest.startswith("64ec88ca")
    assert digest == calculate_sha256(b"Hello world")


def test_changing_one_character_changes_the_hash():
    assert calculate_sha256(b"Hello world") != calculate_sha256(b"Hello World")


def test_file_hash_matches_bytes_hash(tmp_path):
    data = b"x" * 200_000      # larger than one read chunk
    path = tmp_path / "big.bin"
    path.write_bytes(data)
    assert evidence.sha256_of_file(path) == calculate_sha256(data)


def test_original_is_preserved_unchanged_and_read_only(evidence_store):
    result = evidence.preserve_original("PT-TEST-000001", SAMPLE_EMAIL)
    stored = evidence_store / result["relative_path"]

    assert stored.read_bytes() == SAMPLE_EMAIL
    assert result["stored_hash"] == calculate_sha256(SAMPLE_EMAIL)
    assert not (os.stat(stored).st_mode & stat.S_IWRITE)
    assert evidence.verify_evidence(result["relative_path"], result["stored_hash"])["status"] == "VERIFIED"
    make_writable(stored)


def test_tampering_is_detected(evidence_store):
    result = evidence.preserve_original("PT-TEST-000002", SAMPLE_EMAIL)
    stored = evidence_store / result["relative_path"]

    make_writable(stored)
    with open(stored, "ab") as file:
        file.write(b"tampered")

    check = evidence.verify_evidence(result["relative_path"], result["stored_hash"])
    assert check["status"] == "MISMATCH"
    assert check["matches"] is False
    assert check["current_hash"] != result["stored_hash"]


def test_missing_evidence_is_reported(evidence_store):
    result = evidence.preserve_original("PT-TEST-000003", SAMPLE_EMAIL)
    stored = evidence_store / result["relative_path"]
    make_writable(stored)
    stored.unlink()
    assert evidence.verify_evidence(result["relative_path"], result["stored_hash"])["status"] == "MISSING"


def test_evidence_is_never_overwritten(evidence_store):
    evidence.preserve_original("PT-TEST-000004", SAMPLE_EMAIL)
    with pytest.raises(FileExistsError):
        evidence.preserve_original("PT-TEST-000004", b"different content")


def test_investigation_ids_have_the_expected_format_and_are_unique():
    ids = {evidence.generate_investigation_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(re.fullmatch(r"PT-\d{8}-[0-9A-F]{6}", i) for i in ids)


def test_custody_event_defaults():
    event = evidence.make_event("TEST", "description", "")
    assert event["actor"] == "Not recorded"
    assert event["timestamp"].endswith("UTC")