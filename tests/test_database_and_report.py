import sqlite3

import pytest

import database.db_manager as db
from modules.evidence_manager import make_event
from modules.report_generator import generate_pdf_report


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Use a throw-away database file, so real cases are never touched."""
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    db.init_db()


def test_save_and_load_case(temp_db, build_case):
    case = build_case()
    db.save_case(case)
    loaded = db.get_case(case["id"])

    assert loaded["investigation"]["risk_score"] == 85
    assert loaded["investigation"]["severity"] == "High"
    assert loaded["email"]["reply_to"] == "helpdesk@different-domain.example"
    assert len(loaded["urls"]) == 1
    assert len(loaded["attachments"]) == 1
    assert loaded["attachments"][0]["sha256"].startswith("64ec88ca")
    assert loaded["evidence"][0]["sha256"] == case["evidence_sha256"]
    assert len(loaded["events"]) == 1


def test_custody_events_stats_and_lookup(temp_db, build_case):
    case = build_case()
    db.save_case(case)
    digest = case["evidence_sha256"]
    db.add_custody_event(case["id"], make_event("INTEGRITY_CHECK", "test", "Tester", digest, digest, "VERIFIED"))

    loaded = db.get_case(case["id"])
    assert [e["event_type"] for e in loaded["events"]] == ["EVIDENCE_RECEIVED", "INTEGRITY_CHECK"]

    stats = db.get_stats()
    assert stats == {"total_cases": 1, "high_risk": 1, "urls": 1, "attachments": 1}
    assert db.find_cases_by_hash(digest) == [case["id"]]
    assert db.get_case("PT-DOES-NOT-EXIST") is None


def test_hostile_text_is_stored_as_plain_data(temp_db, build_case):
    case = build_case()
    case["analyst"] = "Robert'); DROP TABLE investigations;--"
    db.save_case(case)

    assert db.get_case(case["id"])["investigation"]["analyst"] == case["analyst"]
    assert db.get_stats()["total_cases"] == 1


def test_duplicate_case_id_is_rejected(temp_db, build_case):
    case = build_case()
    db.save_case(case)
    with pytest.raises(sqlite3.IntegrityError):
        db.save_case(case)
    assert db.get_stats()["total_cases"] == 1


def test_pdf_report_is_created(temp_db, build_case):
    case = build_case()
    db.save_case(case)
    pdf = generate_pdf_report(db.get_case(case["id"]), {"status": "VERIFIED"})
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 2000


def test_pdf_report_survives_hostile_text(temp_db, build_case):
    case = build_case()
    case["email"]["subject"] = "<b>Unclosed & <i>markup</b> 🚀 नमस्ते"
    case["original_filename"] = "<script>alert(1)</script>.eml"
    case["evidence"][0]["name"] = case["original_filename"]
    db.save_case(case)

    pdf = generate_pdf_report(db.get_case(case["id"]), {"status": "MISMATCH"})
    assert pdf.startswith(b"%PDF")