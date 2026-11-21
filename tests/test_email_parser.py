import pytest

from modules.email_parser import parse_email

UNCLOSED_MULTIPART = (
    b"From: a@example.com\nSubject: Broken\n"
    b'Content-Type: multipart/mixed; boundary="X"\n\n--X\nContent-Type: text/plain\n\nHello\n'
)


def test_normal_email_has_no_attachments(load_sample):
    result = parse_email(load_sample("normal_email.eml"))
    assert "priya.sharma@example.com" in result["sender"]
    assert result["subject"] == "Notes from today's lecture"
    assert "lecture" in result["body_text"]
    assert result["attachments"] == []


def test_phishing_sample_fields(load_sample):
    result = parse_email(load_sample("phishing_sample_1.eml"))
    assert "support@secure-bank-alerts.example" in result["sender"]
    assert result["reply_to"] == "helpdesk@different-domain.example"
    assert result["subject"] == "URGENT: Verify your account now"
    assert "Your bank account will be blocked" in result["body_text"]
    assert "192.0.2.10" in result["body_html"]


def test_attachment_is_read_but_not_executed(load_sample):
    result = parse_email(load_sample("phishing_sample_1.eml"))
    assert len(result["attachments"]) == 1
    attachment = result["attachments"][0]
    assert attachment["filename"] == "invoice.pdf.exe"
    assert attachment["size"] == 11
    assert attachment["content"] == b"Hello world"


def test_all_received_headers_are_kept(load_sample):
    result = parse_email(load_sample("phishing_sample_1.eml"))
    assert len(result["received"]) == 2
    names = [name for name, _ in result["headers"]]
    assert names.count("Received") == 2


def test_email_with_several_attachments(load_sample):
    result = parse_email(load_sample("attachments_sample.eml"))
    names = [a["filename"] for a in result["attachments"]]
    assert names == [
        "invoice.pdf.exe", "report.pdf", "photo.jpg",
        "macro.docm", "notes.txt", "archive.zip",
    ]


@pytest.mark.parametrize("data", [
    b"",
    b"   \n\n  ",
    b"hello this is not an email",
    bytes(range(256)),
])
def test_invalid_input_is_rejected_cleanly(data):
    with pytest.raises(ValueError):
        parse_email(data)


def test_malformed_email_file_does_not_crash(load_sample):
    result = parse_email(load_sample("malformed_email.eml"))
    assert result["subject"] == "Malformed test email"
    assert "broken.sender@example.com" in result["sender"]


def test_unclosed_multipart_does_not_crash():
    result = parse_email(UNCLOSED_MULTIPART)
    assert result["subject"] == "Broken"