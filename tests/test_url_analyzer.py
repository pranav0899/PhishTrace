from modules.email_parser import parse_email
from modules.url_analyzer import analyze_url, analyze_urls, extract_urls


def indicators(result):
    return [f["indicator"] for f in result["findings"]]


def test_ip_address_host_and_http():
    found = indicators(analyze_url("http://192.0.2.10/verify"))
    assert "IP address used as host" in found
    assert "Unencrypted HTTP" in found


def test_url_shortener():
    assert "URL shortener" in indicators(analyze_url("https://bit.ly/3AbCdEf"))


def test_punycode_host():
    assert "Punycode hostname" in indicators(analyze_url("https://xn--pypal-4ve.example/signin"))


def test_at_sign_trick():
    found = indicators(analyze_url("https://www.paypal.com@203.0.113.99/secure"))
    assert "Username section in URL" in found
    assert "IP address used as host" in found


def test_brand_name_in_subdomain():
    found = indicators(analyze_url("https://paypal.com.account-check.example/login"))
    assert "Brand name in host but not in main domain" in found


def test_link_text_that_does_not_match_destination():
    result = analyze_url("http://192.0.2.10/verify", "https://secure-bank.example/login")
    assert "Link text does not match destination" in indicators(result)


def test_matching_link_text_is_not_flagged():
    result = analyze_url("https://www.example.com/", "example.com")
    assert "Link text does not match destination" not in indicators(result)


def test_clean_url_has_no_findings():
    assert analyze_url("https://www.google.com/")["findings"] == []


def test_unusual_port():
    assert "Unusual port number" in indicators(analyze_url("https://example.com:8080/"))


def test_javascript_link_is_flagged():
    assert "Non-web link type" in indicators(analyze_url("javascript:alert(1)"))


def test_malformed_url_does_not_crash():
    assert "Malformed URL" in indicators(analyze_url("http://[::1"))


def test_extract_urls_removes_duplicates_and_ignores_mailto():
    text = "Visit http://a.example/x."
    html = '<a href="http://a.example/x">A</a> <a href="mailto:x@example.com">Mail</a>'
    urls = extract_urls(text, html)
    assert len(urls) == 1
    assert urls[0]["source"] == "HTML link"
    assert urls[0]["display_text"] == "A"


def test_no_urls():
    assert analyze_urls("Hello, no links here.", "") == []


def test_single_url_in_phishing_sample_1(load_sample):
    email = parse_email(load_sample("phishing_sample_1.eml"))
    results = analyze_urls(email["body_text"], email["body_html"])
    assert len(results) == 1
    assert results[0]["url"] == "http://192.0.2.10/verify"


def test_multiple_urls_in_phishing_sample_2(load_sample):
    email = parse_email(load_sample("phishing_sample_2.eml"))
    results = analyze_urls(email["body_text"], email["body_html"])
    assert len(results) == 5
    by_url = {r["url"]: r for r in results}
    assert by_url["https://www.google.com/"]["findings"] == []
    assert "URL shortener" in indicators(by_url["https://bit.ly/3AbCdEf"])