import re

# No single area (Header, URL or Attachment) can add more than this
MAX_POINTS_PER_CATEGORY = 60

CATEGORIES = ["Header", "URL", "Attachment"]

# Matches indicator titles like "SPF reported as 'fail'"
AUTH_PATTERN = re.compile(r"^(SPF|DKIM|DMARC) reported as '([a-z]+)'$", re.IGNORECASE)


def _rule(rule_id, category, points, reason, indicators=None, group=None):
    """One scoring rule. 'indicators' are the exact titles the analyzers produce."""
    return {
        "id": rule_id,
        "category": category,
        "points": points,
        "reason": reason,
        "indicators": indicators or [],
        "group": group or rule_id,   # rules with the same group are "related"
    }


RULES = [
    # ---------------- Header rules ----------------
    _rule("reply_to_mismatch", "Header", 15,
          "Sender and Reply-To domains differ",
          ["Sender and Reply-To domains differ"]),
    _rule("display_name_address", "Header", 10,
          "Display name shows a different email address",
          ["Display name shows a different email address"]),
    _rule("sender_missing", "Header", 8,
          "Sender address missing or unreadable",
          ["Sender address missing or unreadable"]),
    _rule("message_id_mismatch", "Header", 3,
          "Message-ID domain differs from sender domain",
          ["Message-ID domain differs from sender domain"]),
    # The three authentication rules are matched in find_rule() below
    _rule("auth_fail", "Header", 15,
          "Reported authentication failure (SPF, DKIM or DMARC)",
          group="authentication"),
    _rule("auth_soft", "Header", 7,
          "Reported authentication soft-failure or error",
          group="authentication"),
    _rule("auth_none", "Header", 2,
          "Authentication result reported as none or neutral",
          group="authentication"),

    # ---------------- URL rules ----------------
    _rule("url_non_web", "URL", 20,
          "Link is not a normal web address",
          ["Non-web link type"]),
    _rule("url_ip_host", "URL", 15,
          "Link points to an IP address instead of a named website",
          ["IP address used as host"]),
    _rule("url_userinfo", "URL", 15,
          "Link uses the '@' trick to hide its real destination",
          ["Username section in URL"]),
    _rule("url_brand_mismatch", "URL", 15,
          "Brand name used in a domain it does not belong to",
          ["Brand name in host but not in main domain"]),
    _rule("url_text_mismatch", "URL", 15,
          "Link text does not match where the link goes",
          ["Link text does not match destination"]),
    _rule("url_punycode", "URL", 10,
          "Link uses punycode (possible look-alike domain)",
          ["Punycode hostname"]),
    _rule("url_shortener", "URL", 8,
          "Link uses a URL shortener that hides the destination",
          ["URL shortener"]),
    _rule("url_unreadable", "URL", 5,
          "Link could not be read properly",
          ["Malformed URL", "Missing hostname"]),
    _rule("url_http", "URL", 3,
          "Link uses unencrypted HTTP",
          ["Unencrypted HTTP"], group="url_transport"),
    _rule("url_port", "URL", 3,
          "Link uses an unusual port number",
          ["Unusual port number"], group="url_transport"),
    _rule("url_naming", "URL", 3,
          "Link domain has a suspicious naming pattern",
          ["Many subdomains", "Many hyphens in host",
           "Credential-related words in host"]),

    # ---------------- Attachment rules ----------------
    _rule("att_disguised_exec", "Attachment", 25,
          "Executable content disguised as another file type",
          ["Executable content disguised as another file type"],
          group="attachment_content"),
    _rule("att_ext_mismatch", "Attachment", 12,
          "File extension does not match file content",
          ["File extension does not match content"],
          group="attachment_content"),
    _rule("att_double_ext", "Attachment", 22,
          "Double file extension hides the real file type",
          ["Double file extension"], group="attachment_name"),
    _rule("att_rlo", "Attachment", 22,
          "Hidden right-to-left character disguises the filename",
          ["Right-to-left override in filename"], group="attachment_name"),
    _rule("att_risky_ext", "Attachment", 18,
          "Attachment has a risky file extension",
          ["Risky file extension"], group="attachment_name"),
    _rule("att_macro", "Attachment", 10,
          "Macro-enabled Office attachment",
          ["Macro-enabled Office file"]),
    _rule("att_web", "Attachment", 10,
          "Web page sent as an attachment",
          ["Web page attachment"]),
    _rule("att_medium_ext", "Attachment", 8,
          "Attachment has a potentially risky file extension",
          ["Potentially risky file extension"]),
    _rule("att_archive", "Attachment", 4,
          "Archive attachment (contents not inspected)",
          ["Archive file"]),
    _rule("att_declared_diff", "Attachment", 3,
          "Declared file type differs from the file name",
          ["Declared type differs from file name"]),
    _rule("att_empty", "Attachment", 2,
          "Empty attachment",
          ["Empty attachment"]),
]

RULES_BY_ID = {rule["id"]: rule for rule in RULES}

RULES_BY_INDICATOR = {}
for _r in RULES:
    for _name in _r["indicators"]:
        RULES_BY_INDICATOR[_name] = _r

SEVERITY_MEANING = {
    "Minimal": "Few or no scored indicators were found.",
    "Low": "A small number of weak indicators were found.",
    "Medium": "Several indicators were found that deserve a closer look.",
    "High": "Multiple or strong indicators were found. Treat this email as suspicious "
            "and investigate further.",
}

DISCLAIMER = (
    "The risk score is an investigative indicator, not proof that an email is phishing "
    "or safe. Points come from project-defined rules, and missing information is not "
    "treated as evidence."
)


def get_severity(score):
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Minimal"


def find_rule(finding):
    """Return the scoring rule that matches a finding, or None if it carries no points."""
    indicator = finding.get("indicator", "")

    # SPF / DKIM / DMARC findings look like: SPF reported as 'fail'
    match = AUTH_PATTERN.match(indicator)
    if match:
        result = match.group(2).lower()
        if result == "fail":
            return RULES_BY_ID["auth_fail"]
        if result in ("softfail", "permerror", "temperror"):
            return RULES_BY_ID["auth_soft"]
        if result in ("none", "neutral"):
            return RULES_BY_ID["auth_none"]
        return None

    return RULES_BY_INDICATOR.get(indicator)


def collect_findings(header_result, url_results, attachment_results):
    """Put every finding from every module into one flat list.

    Each finding gets an 'item' label naming the evidence it came from.
    """
    collected = []

    for finding in header_result.get("findings", []):
        entry = dict(finding)
        entry["item"] = finding["indicator"]
        collected.append(entry)

    for url_result in url_results:
        for finding in url_result.get("findings", []):
            entry = dict(finding)
            entry["item"] = url_result["url"]
            collected.append(entry)

    for attachment in attachment_results:
        for finding in attachment.get("findings", []):
            collected.append(dict(finding))   # already has an 'item' (the filename)

    return collected


def _make_reason(entry, counted, note):
    rule = entry["rule"]
    return {
        "category": rule["category"],
        "reason": rule["reason"],
        "points": rule["points"] if counted else 0,
        "possible_points": rule["points"],
        "counted": counted,
        "evidence": entry["evidence"],
        "note": note,
    }


def calculate_risk(header_result, url_results, attachment_results):
    """Combine all findings into one explainable risk assessment."""

    # Step 1: collect every finding
    findings = collect_findings(header_result, url_results, attachment_results)

    # Steps 2 and 3: match findings to rules. Each rule is stored only once,
    # with a list of the evidence that triggered it.
    triggered = {}
    unscored = []
    for finding in findings:
        rule = find_rule(finding)
        if rule is None:
            unscored.append({
                "indicator": finding["indicator"],
                "severity": finding.get("severity", ""),
                "detail": finding.get("detail", ""),
            })
            continue
        entry = triggered.setdefault(rule["id"], {"rule": rule, "evidence": []})
        if finding["item"] not in entry["evidence"]:
            entry["evidence"].append(finding["item"])

    # Step 4: related rules share a group, and only the strongest counts
    groups = {}
    for entry in triggered.values():
        groups.setdefault(entry["rule"]["group"], []).append(entry)

    reasons = []
    for entries in groups.values():
        entries.sort(key=lambda e: e["rule"]["points"], reverse=True)
        strongest = entries[0]
        reasons.append(_make_reason(strongest, counted=True, note=""))
        for other in entries[1:]:
            note = (f"Related to '{strongest['rule']['reason']}', "
                    "so it is not counted again.")
            reasons.append(_make_reason(other, counted=False, note=note))

    # Counted reasons first, biggest first
    reasons.sort(key=lambda r: (not r["counted"], -r["points"]))

    # Step 5: add up each area, apply the per-area cap, then cap the total
    category_raw = {}
    category_points = {}
    notes = []
    for category in CATEGORIES:
        raw = sum(r["points"] for r in reasons if r["category"] == category)
        category_raw[category] = raw
        category_points[category] = min(raw, MAX_POINTS_PER_CATEGORY)
        if raw > MAX_POINTS_PER_CATEGORY:
            notes.append(
                f"{category} points were capped at {MAX_POINTS_PER_CATEGORY} "
                f"(raw total {raw}) so that one area cannot dominate the score.")

    score = min(100, sum(category_points.values()))
    severity = get_severity(score)

    return {
        "score": score,
        "severity": severity,
        "summary": SEVERITY_MEANING[severity],
        "reasons": reasons,
        "category_raw": category_raw,
        "category_points": category_points,
        "notes": notes,
        "unscored": unscored,
        "disclaimer": DISCLAIMER,
    }