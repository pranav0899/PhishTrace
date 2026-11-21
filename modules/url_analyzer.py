import ipaddress
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from modules.domain_utils import get_base_domain

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

# Does a piece of link text look like a web address? (e.g. "paypal.com")
LOOKS_LIKE_URL = re.compile(
    r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", re.IGNORECASE
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

# Brand names attackers often pretend to be
BRANDS = [
    "paypal", "amazon", "google", "microsoft", "apple", "netflix",
    "facebook", "instagram", "whatsapp", "sbi", "hdfc", "icici", "paytm",
]

# Words often used to rush people into entering credentials
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "wallet", "bank"]


def extract_urls(body_text, body_html):
    """Collect links from the HTML (with their visible text) and from plain text."""
    records = []
    seen = set()

    # 1. Real links in the HTML: <a href="...">text</a>
    if body_html:
        soup = BeautifulSoup(body_html, "html.parser")
        for link in soup.find_all("a", href=True):
            href = link["href"].strip()
            scheme = href.split(":", 1)[0].lower() if ":" in href else ""
            if scheme not in ("http", "https", "javascript", "data"):
                continue   # ignore mailto:, tel:, #anchors, etc.
            records.append({
                "url": href,
                "display_text": link.get_text(strip=True),
                "source": "HTML link",
            })
            seen.add(href)

    # 2. Web addresses written in the plain-text body
    if body_text:
        for match in URL_PATTERN.findall(body_text):
            url = match.rstrip(".,;:!?)]}>\"'")
            if url not in seen:
                records.append({"url": url, "display_text": "", "source": "Plain text"})
                seen.add(url)

    return records


def analyze_url(url, display_text=""):
    """Examine one URL's structure. Nothing is ever opened or visited."""
    findings = []

    def add(severity, indicator, detail):
        findings.append({
            "category": "URL",
            "severity": severity,
            "indicator": indicator,
            "detail": detail,
        })

    # Dangerous non-web links
    scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    if scheme in ("javascript", "data"):
        add("high", "Non-web link type",
            f"The link uses '{scheme}:' instead of a normal web address.")
        return {"host": "", "findings": findings}

    # Break the URL into parts
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        add("medium", "Malformed URL", "The URL could not be read correctly.")
        return {"host": "", "findings": findings}

    if not hostname:
        add("medium", "Missing hostname", "The URL has no readable host name.")
        return {"host": "", "findings": findings}

    # IP address used instead of a domain name
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("high", "IP address used as host",
            f"The link goes to the IP address {hostname} instead of a named website.")

    # Unencrypted HTTP
    if parsed.scheme == "http":
        add("low", "Unencrypted HTTP", "The link does not use HTTPS.")

    # Text before an @ sign (https://paypal.com@evil.example)
    if parsed.username:
        add("high", "Username section in URL",
            f"Everything before the @ ('{parsed.username}') is ignored by the browser. "
            f"The real destination is '{hostname}'.")

    # Unusual port number
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port and port not in (80, 443):
        add("low", "Unusual port number", f"The link uses port {port}.")

    # URL shortener
    if any(hostname == s or hostname.endswith("." + s) for s in URL_SHORTENERS):
        add("medium", "URL shortener",
            f"'{hostname}' hides the real destination. It cannot be expanded offline.")

    # Punycode (internationalized domain names, sometimes used for look-alikes)
    if any(label.startswith("xn--") for label in hostname.split(".")):
        try:
            decoded = hostname.encode("ascii").decode("idna")
        except Exception:
            decoded = "(could not decode)"
        add("medium", "Punycode hostname",
            f"'{hostname}' decodes to '{decoded}'. Look-alike characters can imitate real brands.")

    # Misleading domain patterns (only for named hosts, not IP addresses)
    if not is_ip:
        base = get_base_domain(hostname)

        for brand in BRANDS:
            if brand in hostname and brand not in base:
                add("high", "Brand name in host but not in main domain",
                    f"'{brand}' appears in '{hostname}', but the real domain is '{base}'.")
                break

        if hostname.count(".") >= 4:
            add("low", "Many subdomains", f"'{hostname}' has an unusually long chain of subdomains.")

        if hostname.count("-") >= 3:
            add("low", "Many hyphens in host", f"'{hostname}' contains several hyphens.")

        found = [k for k in KEYWORDS if k in hostname]
        if found:
            add("low", "Credential-related words in host",
                f"The host contains: {', '.join(found)}. Legitimate sites can also use these words.")

    # Link text vs real destination
    shown = (display_text or "").strip()
    if shown and LOOKS_LIKE_URL.match(shown):
        shown_url = shown if "://" in shown else "http://" + shown
        try:
            shown_host = (urlparse(shown_url).hostname or "").lower()
        except ValueError:
            shown_host = ""
        if shown_host and get_base_domain(shown_host) != get_base_domain(hostname):
            add("high", "Link text does not match destination",
                f"The text shows '{shown_host}' but the link goes to '{hostname}'.")

    return {"host": hostname, "findings": findings}


def analyze_urls(body_text, body_html):
    """Find every URL in the email and analyze each one."""
    results = []
    for record in extract_urls(body_text, body_html):
        analysis = analyze_url(record["url"], record["display_text"])
        results.append({
            "url": record["url"],
            "display_text": record["display_text"],
            "source": record["source"],
            "host": analysis["host"],
            "findings": analysis["findings"],
        })
    return results