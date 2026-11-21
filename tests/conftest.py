from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parent.parent / "data" / "sample_emails"


@pytest.fixture
def load_sample():
    """Return a function that reads a sample .eml file as bytes."""
    def _load(name):
        return (SAMPLES / name).read_bytes()
    return _load


@pytest.fixture
def build_case(load_sample):
    """Return a function that runs the full pipeline and builds a case dictionary."""
    def _build(filename="phishing_sample_1.eml", case_id="PT-TEST-000001"):
        from modules.attachment_analyzer import analyze_attachments, calculate_sha256
        from modules.email_parser import parse_email
        from modules.evidence_manager import make_event
        from modules.header_analyzer import analyze_headers
        from modules.risk_engine import calculate_risk, collect_findings
        from modules.url_analyzer import analyze_urls

        raw = load_sample(filename)
        email = parse_email(raw)
        header = analyze_headers(email)
        urls = analyze_urls(email["body_text"], email["body_html"])
        attachments = analyze_attachments(email["attachments"])
        risk = calculate_risk(header, urls, attachments)
        digest = calculate_sha256(raw)

        return {
            "id": case_id,
            "created_at": "2026-11-20 10:00:00 UTC",
            "analyst": "Tester",
            "original_filename": filename,
            "file_size": len(raw),
            "evidence_sha256": digest,
            "risk": risk,
            "email": email,
            "header_result": header,
            "url_results": urls,
            "attachment_results": attachments,
            "findings": collect_findings(header, urls, attachments),
            "evidence": [{
                "evidence_type": "Original email",
                "name": filename,
                "sha256": digest,
                "size_bytes": len(raw),
                "stored_path": "data/evidence/test/original.eml",
                "recorded_at": "2026-11-20 10:00:00 UTC",
            }],
            "events": [make_event("EVIDENCE_RECEIVED", "test", "Tester", "", digest, "RECORDED")],
        }
    return _build