import re

from modules.domain_utils import (
    get_base_domain,
    get_display_name,
    get_domain_from_address,
)

# Finds things like "spf=fail" or "dmarc=pass" inside Authentication-Results
AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

# How serious each reported authentication result is
AUTH_SEVERITY = {
    "fail": "high",
    "softfail": "medium",
    "permerror": "medium",
    "temperror": "medium",
    "none": "low",
    "neutral": "low",
}


def _finding(severity, indicator, detail):
    return {
        "category": "Header",
        "severity": severity,
        "indicator": indicator,
        "detail": detail,
    }


def get_reported_auth_results(headers):
    """Read SPF / DKIM / DMARC results reported in the email's headers."""
    results = {}
    for name, value in headers:
        if name.lower() == "authentication-results":
            for mechanism, result in AUTH_PATTERN.findall(value):
                results.setdefault(mechanism.lower(), result.lower())
    return results


def parse_received(received_headers):
    """Turn each Received header into a row with the IP addresses it mentions."""
    hops = []
    for number, header in enumerate(received_headers, start=1):
        clean = " ".join(header.split())
        ips = IP_PATTERN.findall(clean)
        hops.append({
            "hop": number,
            "ips": ", ".join(ips) if ips else "(none found)",
            "header": clean,
        })
    return hops


def analyze_headers(email_data):
    """Look for suspicious inconsistencies in the email's headers."""
    findings = []

    sender = email_data.get("sender", "")
    sender_domain = get_domain_from_address(sender)
    reply_domain = get_domain_from_address(email_data.get("reply_to", ""))
    display_name = get_display_name(sender)
    message_id_domain = get_domain_from_address(email_data.get("message_id", ""))

    # 1. Missing sender
    if not sender_domain:
        findings.append(_finding(
            "medium", "Sender address missing or unreadable",
            "No valid sender domain could be read from the From header."))

    # 2. Reply-To domain differs from sender domain
    if sender_domain and reply_domain:
        if get_base_domain(sender_domain) != get_base_domain(reply_domain):
            findings.append(_finding(
                "high", "Sender and Reply-To domains differ",
                f"Email is from '{sender_domain}' but replies would go to '{reply_domain}'."))

    # 3. Display name contains a different email address
    match = EMAIL_IN_TEXT.search(display_name)
    if match and sender_domain:
        shown_domain = match.group(1).lower()
        if get_base_domain(shown_domain) != get_base_domain(sender_domain):
            findings.append(_finding(
                "medium", "Display name shows a different email address",
                f"The display name mentions '{shown_domain}' but the real sender is '{sender_domain}'."))

    # 4. Message-ID domain differs from sender domain
    if sender_domain and message_id_domain:
        if get_base_domain(sender_domain) != get_base_domain(message_id_domain):
            findings.append(_finding(
                "low", "Message-ID domain differs from sender domain",
                f"Message-ID uses '{message_id_domain}' while the sender uses '{sender_domain}'. "
                "Legitimate bulk-mail services can cause this, so it is a weak indicator."))

    # 5. Reported SPF / DKIM / DMARC results
    auth = get_reported_auth_results(email_data.get("headers", []))
    if not auth:
        findings.append(_finding(
            "info", "No authentication results reported",
            "No SPF, DKIM or DMARC results were found. Missing information is not proof of "
            "anything suspicious."))
    else:
        for mechanism in ("spf", "dkim", "dmarc"):
            result = auth.get(mechanism)
            severity = AUTH_SEVERITY.get(result)
            if severity:
                findings.append(_finding(
                    severity, f"{mechanism.upper()} reported as '{result}'",
                    "This is the result written in the email's own headers. "
                    "PhishTrace did not verify it."))

    # 6. Received chain
    received = email_data.get("received", [])
    hops = parse_received(received)
    if not hops:
        findings.append(_finding(
            "info", "No Received headers found",
            "The path the email took could not be traced from its headers."))

    return {
        "sender_domain": sender_domain,
        "reply_to_domain": reply_domain,
        "display_name": display_name,
        "auth_results": auth,
        "received_hops": hops,
        "findings": findings,
    }