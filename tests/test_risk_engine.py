import pytest

from modules.risk_engine import MAX_POINTS_PER_CATEGORY, calculate_risk, get_severity


def finding(category, severity, indicator, item=None):
    return {"category": category, "severity": severity, "indicator": indicator,
            "detail": "test data", "item": item or indicator}


def header(*findings):
    return {"findings": list(findings)}


def url_result(url, *findings):
    return {"url": url, "findings": list(findings)}


def attachment(*findings):
    return {"findings": list(findings)}


def test_no_findings_gives_zero():
    risk = calculate_risk(header(), [], [])
    assert risk["score"] == 0
    assert risk["severity"] == "Minimal"
    assert risk["reasons"] == []


def test_info_observations_score_zero():
    risk = calculate_risk(header(finding("Header", "info", "No Received headers found")), [], [])
    assert risk["score"] == 0
    assert len(risk["unscored"]) == 1


def test_unknown_indicator_is_unscored():
    risk = calculate_risk(header(finding("Header", "medium", "Some future indicator")), [], [])
    assert risk["score"] == 0
    assert risk["unscored"][0]["indicator"] == "Some future indicator"


def test_single_rule_points():
    risk = calculate_risk(header(finding("Header", "high", "Sender and Reply-To domains differ")), [], [])
    assert risk["score"] == 15
    assert risk["severity"] == "Low"


def test_rule_counts_once_even_with_many_urls():
    urls = [
        url_result(f"http://192.0.2.{n}/x", finding("URL", "high", "IP address used as host"))
        for n in range(1, 6)
    ]
    risk = calculate_risk(header(), urls, [])
    assert risk["score"] == 15
    assert len(risk["reasons"]) == 1
    assert len(risk["reasons"][0]["evidence"]) == 5


def test_related_authentication_results_count_once():
    risk = calculate_risk(header(
        finding("Header", "high", "SPF reported as 'fail'"),
        finding("Header", "low", "DKIM reported as 'none'"),
        finding("Header", "high", "DMARC reported as 'fail'"),
    ), [], [])
    assert risk["score"] == 15
    counted = [r for r in risk["reasons"] if r["counted"]]
    assert len(counted) == 1
    assert [r["points"] for r in risk["reasons"] if not r["counted"]] == [0]


def test_name_tricks_on_one_file_count_once():
    name = "invoice.pdf.exe"
    risk = calculate_risk(header(), [], [attachment(
        finding("Attachment", "high", "Risky file extension", name),
        finding("Attachment", "high", "Double file extension", name),
    )])
    assert risk["score"] == 22


ATTACHMENT_FINDINGS = [
    finding("Attachment", "high", "Executable content disguised as another file type", "photo.jpg"),
    finding("Attachment", "high", "Double file extension", "invoice.pdf.exe"),
    finding("Attachment", "medium", "Macro-enabled Office file", "macro.docm"),
    finding("Attachment", "low", "Archive file", "archive.zip"),
]


def test_area_is_capped():
    risk = calculate_risk(header(), [], [attachment(*ATTACHMENT_FINDINGS)])
    assert risk["category_raw"]["Attachment"] == 61
    assert risk["category_points"]["Attachment"] == MAX_POINTS_PER_CATEGORY
    assert risk["score"] == 60
    assert len(risk["notes"]) == 1


def test_total_score_is_capped_at_100():
    header_findings = [
        finding("Header", "high", "Sender and Reply-To domains differ"),
        finding("Header", "medium", "Display name shows a different email address"),
        finding("Header", "medium", "Sender address missing or unreadable"),
        finding("Header", "low", "Message-ID domain differs from sender domain"),
        finding("Header", "high", "SPF reported as 'fail'"),
    ]
    url_findings = [
        finding("URL", "high", "Non-web link type"),
        finding("URL", "high", "IP address used as host"),
        finding("URL", "high", "Username section in URL"),
        finding("URL", "high", "Brand name in host but not in main domain"),
        finding("URL", "high", "Link text does not match destination"),
    ]
    risk = calculate_risk(
        header(*header_findings),
        [url_result("http://many.example/", *url_findings)],
        [attachment(*ATTACHMENT_FINDINGS)],
    )
    assert risk["category_points"]["Header"] == 51
    assert risk["score"] == 100
    assert risk["severity"] == "High"


@pytest.mark.parametrize("score, expected", [
    (0, "Minimal"), (9, "Minimal"), (10, "Low"), (29, "Low"),
    (30, "Medium"), (59, "Medium"), (60, "High"), (100, "High"),
])
def test_severity_bands(score, expected):
    assert get_severity(score) == expected