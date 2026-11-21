from modules.domain_utils import get_base_domain, get_domain_from_address
from modules.header_analyzer import analyze_headers, get_reported_auth_results

ALL_PASS = [("Authentication-Results", "mx.example; spf=pass; dkim=pass; dmarc=pass")]


def make_email(**overrides):
    email = {
        "sender": "Bank <help@bank.example>",
        "reply_to": "",
        "message_id": "<1@bank.example>",
        "headers": ALL_PASS,
        "received": ["from a by b"],
    }
    email.update(overrides)
    return email


def titles(result):
    return [f["indicator"] for f in result["findings"]]


def test_consistent_email_has_no_findings():
    assert analyze_headers(make_email())["findings"] == []


def test_reply_to_domain_mismatch():
    result = analyze_headers(make_email(reply_to="other@evil.example"))
    assert "Sender and Reply-To domains differ" in titles(result)


def test_subdomain_of_same_organisation_is_not_a_mismatch():
    result = analyze_headers(make_email(sender="a@mail.bank.example", reply_to="b@bank.example"))
    assert "Sender and Reply-To domains differ" not in titles(result)


def test_reported_authentication_results():
    headers = [("Authentication-Results", "mx; spf=fail; dkim=pass; dmarc=fail")]
    assert get_reported_auth_results(headers) == {"spf": "fail", "dkim": "pass", "dmarc": "fail"}

    found = titles(analyze_headers(make_email(headers=headers)))
    assert "SPF reported as 'fail'" in found
    assert "DMARC reported as 'fail'" in found
    assert "DKIM reported as 'pass'" not in found


def test_missing_information_is_info_not_a_warning():
    result = analyze_headers(make_email(headers=[], received=[]))
    assert "No authentication results reported" in titles(result)
    assert "No Received headers found" in titles(result)
    assert all(f["severity"] == "info" for f in result["findings"])


def test_display_name_containing_another_address():
    result = analyze_headers(make_email(
        sender='"support@paypal.com" <x@evil.example>', message_id="<1@evil.example>"))
    assert "Display name shows a different email address" in titles(result)


def test_missing_sender():
    assert "Sender address missing or unreadable" in titles(analyze_headers(make_email(sender="")))


def test_base_domain_helper():
    assert get_base_domain("mail.login.example.com") == "example.com"
    assert get_base_domain("www.bbc.co.uk") == "bbc.co.uk"
    assert get_base_domain("192.0.2.10") == "192.0.2.10"


def test_domain_from_address():
    assert get_domain_from_address('"Bank" <help@Example.COM>') == "example.com"
    assert get_domain_from_address("") == ""