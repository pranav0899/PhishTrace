import pytest

from modules.attachment_analyzer import analyze_attachments
from modules.email_parser import parse_email
from modules.header_analyzer import analyze_headers
from modules.risk_engine import calculate_risk
from modules.url_analyzer import analyze_urls


def run_pipeline(raw):
    email = parse_email(raw)
    header = analyze_headers(email)
    urls = analyze_urls(email["body_text"], email["body_html"])
    attachments = analyze_attachments(email["attachments"])
    return calculate_risk(header, urls, attachments)


@pytest.mark.parametrize("filename, score, severity", [
    ("normal_email.eml", 0, "Minimal"),
    ("phishing_sample_1.eml", 85, "High"),
    ("phishing_sample_2.eml", 63, "High"),
    ("attachments_sample.eml", 60, "High"),
])
def test_sample_scores(load_sample, filename, score, severity):
    risk = run_pipeline(load_sample(filename))
    assert risk["score"] == score
    assert risk["severity"] == severity


def test_normal_email_scores_lower_than_phishing(load_sample):
    normal = run_pipeline(load_sample("normal_email.eml"))
    phishing = run_pipeline(load_sample("phishing_sample_1.eml"))
    assert normal["score"] < phishing["score"]


def test_malformed_email_still_gets_an_assessment(load_sample):
    risk = run_pipeline(load_sample("malformed_email.eml"))
    assert 0 <= risk["score"] <= 100