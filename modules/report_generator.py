from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from modules.evidence_manager import PROJECT_ROOT, utc_now
from modules.risk_engine import CATEGORIES, DISCLAIMER, MAX_POINTS_PER_CATEGORY

REPORTS_DIR = PROJECT_ROOT / "reports"

NAVY = colors.HexColor("#1f2d3d")
LIGHT = colors.HexColor("#f2f4f7")
GRID = colors.HexColor("#c5ccd6")
SEVERITY_COLORS = {
    "High": "#c0392b", "Medium": "#d68910", "Low": "#b7950b", "Minimal": "#1e8449",
}
INTEGRITY_TEXT = {
    "VERIFIED": "VERIFIED - the stored file matches its recorded SHA-256",
    "MISMATCH": "MISMATCH - the stored file differs from its recorded SHA-256",
    "MISSING": "MISSING - the stored file could not be found",
    "UNREADABLE": "UNREADABLE - the stored file could not be read",
}

_base = getSampleStyleSheet()


def _style(name, parent, **kwargs):
    return ParagraphStyle(name, parent=_base[parent], **kwargs)


STYLES = {
    "title": _style("pt_title", "Title", fontSize=22, textColor=NAVY, alignment=0, spaceAfter=2),
    "subtitle": _style("pt_subtitle", "Normal", fontSize=10, textColor=colors.grey, spaceAfter=8),
    "h1": _style("pt_h1", "Heading2", fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=6),
    "h2": _style("pt_h2", "Heading3", fontSize=10.5, textColor=NAVY, spaceBefore=8, spaceAfter=4),
    "body": _style("pt_body", "Normal", fontSize=9, leading=12),
    "note": _style("pt_note", "Normal", fontSize=8, leading=10.5,
                   textColor=colors.HexColor("#555555"), spaceBefore=3),
    # wordWrap="CJK" lets long hashes and URLs break inside table cells
    "small": _style("pt_small", "Normal", fontSize=7.5, leading=9.5, wordWrap="CJK"),
    "small_bold": _style("pt_small_bold", "Normal", fontSize=7.5, leading=9.5,
                         fontName="Helvetica-Bold", wordWrap="CJK"),
    "head": _style("pt_head", "Normal", fontSize=7.5, leading=9.5,
                   fontName="Helvetica-Bold", textColor=colors.white, wordWrap="CJK"),
}


def clean(text):
    """Make any text safe for ReportLab: escape markup, drop control characters,
    and replace characters the built-in PDF font cannot draw with '?'."""
    text = "" if text is None else str(text)
    text = "".join(ch for ch in text if ch == "\n" or ch >= " ")
    text = text.encode("latin-1", "replace").decode("latin-1")
    return escape(text)


def shorten(text, limit=300):
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[:limit] + "..."


def cell(text, style="small"):
    return Paragraph(clean(text), STYLES[style])


def make_table(header, rows, widths_mm):
    data = [[cell(h, "head") for h in header]]
    for row in rows:
        data.append([c if isinstance(c, Paragraph) else cell(c) for c in row])
    table = Table(data, colWidths=[w * mm for w in widths_mm], repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for i in range(2, len(data), 2):
        style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    table.setStyle(TableStyle(style))
    return table


def kv_table(pairs):
    """A two-column 'label: value' table."""
    data = [[cell(k, "small_bold"), cell(v)] for k, v in pairs]
    table = Table(data, colWidths=[48 * mm, 132 * mm])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("BACKGROUND", (0, 0), (0, -1), LIGHT),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def _hash_short(value):
    return (value[:16] + "...") if value else "-"


def _footer(case_id):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 9 * mm, f"PhishTrace investigation report - {clean(case_id)}")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def generate_pdf_report(case, integrity):
    """Build the PDF from a saved case. Returns the PDF as bytes."""
    inv = case["investigation"]
    email = case["email"]
    story = []

    story.append(Paragraph("PhishTrace", STYLES["title"]))
    story.append(Paragraph(
        "Email Phishing Investigation &amp; Digital Forensics Report", STYLES["subtitle"]))

    # 1. Investigation details
    story.append(Paragraph("1. Investigation details", STYLES["h1"]))
    story.append(kv_table([
        ("Investigation ID", inv["id"]),
        ("Created (UTC)", inv["created_at"]),
        ("Analyst", inv["analyst"]),
        ("Original file name", inv["original_filename"]),
        ("File size", f"{inv['file_size']} bytes"),
        ("Evidence SHA-256", inv["evidence_sha256"]),
        ("Report generated (UTC)", utc_now()),
        ("Evidence integrity at report time",
         INTEGRITY_TEXT.get(integrity.get("status"), "Not checked")),
    ]))

    # 2. Risk assessment
    story.append(Paragraph("2. Risk assessment", STYLES["h1"]))
    severity = inv["severity"]
    color = SEVERITY_COLORS.get(severity, "#333333")
    story.append(Paragraph(
        f'<b>Risk score: {int(inv["risk_score"])} / 100</b> &nbsp;&nbsp; '
        f'<font color="{color}"><b>{clean(severity)}</b></font>', STYLES["body"]))
    story.append(Paragraph(clean(inv["risk_summary"]), STYLES["body"]))

    counted = [r for r in case["reasons"] if r["counted"]]
    parts = []
    for category in CATEGORIES:
        raw = sum(r["points"] for r in counted if r["category"] == category)
        parts.append(f"{category} {min(raw, MAX_POINTS_PER_CATEGORY)}")
    story.append(Paragraph(
        f"Points by area (each area capped at {MAX_POINTS_PER_CATEGORY}): "
        + ", ".join(parts) + ".", STYLES["note"]))
    story.append(Spacer(1, 4))

    if case["reasons"]:
        rows = []
        for r in case["reasons"]:
            reason_text = clean(r["reason"])
            if r["note"]:
                reason_text += f"<br/><i>{clean(r['note'])}</i>"
            rows.append((
                r["category"],
                Paragraph(reason_text, STYLES["small"]),
                r["points"],
                "Yes" if r["counted"] else "No",
                shorten(r["evidence"], 300),
            ))
        story.append(make_table(
            ["Area", "Reason", "Points", "Counted", "Evidence"],
            rows, [16, 62, 14, 16, 72]))
    else:
        story.append(Paragraph(
            "No scored indicators were found. This does not prove the email is safe.",
            STYLES["body"]))
    story.append(Paragraph(clean(DISCLAIMER), STYLES["note"]))

    # 3. Email information
    story.append(Paragraph("3. Email information", STYLES["h1"]))
    story.append(kv_table([
        ("From", email.get("sender", "")),
        ("To", email.get("receiver", "")),
        ("Subject", email.get("subject", "")),
        ("Date", email.get("date", "")),
        ("Reply-To", email.get("reply_to", "") or "(none)"),
        ("Message-ID", email.get("message_id", "") or "(none)"),
        ("Sender domain", email.get("sender_domain", "") or "(unknown)"),
        ("Reply-To domain", email.get("reply_to_domain", "") or "(none)"),
    ]))

    # 4. Analysis results
    story.append(Paragraph("4. Analysis results", STYLES["h1"]))

    story.append(Paragraph("4.1 Indicators found", STYLES["h2"]))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    if case["findings"]:
        rows = []
        for f in sorted(case["findings"], key=lambda f: order.get(f["severity"], 9)):
            text = f"<b>{clean(f['indicator'])}</b>"
            if f["item"] and f["item"] != f["indicator"]:
                text += f"<br/>{clean(shorten(f['item'], 200))}"
            rows.append((
                f["category"],
                f["severity"].capitalize(),
                Paragraph(text, STYLES["small"]),
                f["detail"],
            ))
        story.append(make_table(
            ["Area", "Severity", "Indicator and evidence", "Detail"],
            rows, [15, 16, 55, 94]))
    else:
        story.append(Paragraph("No indicators were found.", STYLES["body"]))

    story.append(Paragraph("4.2 URLs found", STYLES["h2"]))
    if case["urls"]:
        rows = [(u["url"], u["display_text"] or "(none)", u["source"],
                 u["host"] or "(none)", u["indicator_count"]) for u in case["urls"]]
        story.append(make_table(
            ["URL", "Link text", "Source", "Host", "Indicators"],
            rows, [66, 36, 20, 38, 20]))
        story.append(Paragraph(
            "URLs were analyzed as text only. No link was opened or looked up.",
            STYLES["note"]))
    else:
        story.append(Paragraph("No URLs were found.", STYLES["body"]))

    story.append(Paragraph("4.3 Attachments", STYLES["h2"]))
    if case["attachments"]:
        rows = [(a["filename"], a["detected_type"], a["size_bytes"],
                 a["highest_severity"].capitalize(), a["sha256"])
                for a in case["attachments"]]
        story.append(make_table(
            ["Filename", "Detected content", "Size (bytes)", "Severity", "SHA-256"],
            rows, [32, 30, 16, 16, 86]))
        story.append(Paragraph(
            "Attachments were examined as bytes in memory. None was opened or executed.",
            STYLES["note"]))
    else:
        story.append(Paragraph("No attachments were found.", STYLES["body"]))

    # 5. Evidence records
    story.append(Paragraph("5. Evidence records", STYLES["h1"]))
    rows = [(e["evidence_type"], e["name"], e["sha256"], e["size_bytes"], e["recorded_at"])
            for e in case["evidence"]]
    story.append(make_table(
        ["Evidence", "Name", "SHA-256", "Size (bytes)", "Recorded (UTC)"],
        rows, [26, 28, 78, 14, 34]))
    for e in case["evidence"]:
        story.append(Paragraph(
            f"Preserved copy (read-only, stored unchanged), relative to the project "
            f"folder: {clean(e['stored_path'])}", STYLES["note"]))
    story.append(Paragraph(
        "A hash alone does not prove the original email's authenticity or who sent it. "
        "It helps verify that the preserved file has not changed since its recorded "
        "hash was calculated.", STYLES["note"]))

    # 6. Investigation history
    story.append(Paragraph("6. Investigation history (chain of custody)", STYLES["h1"]))
    rows = [(e["timestamp"], e["event_type"], e["actor"], e["description"],
             _hash_short(e["hash_before"]), _hash_short(e["hash_after"]), e["status"])
            for e in case["events"]]
    story.append(make_table(
        ["Time (UTC)", "Event", "Actor", "Description", "Hash before", "Hash after", "Status"],
        rows, [26, 26, 18, 46, 24, 24, 16]))
    story.append(Paragraph(
        "Hashes are shortened to 16 characters here. Full hashes are in section 5.",
        STYLES["note"]))

    # 7. Notes and limitations
    story.append(Paragraph("7. Notes and limitations", STYLES["h1"]))
    for line in [
        "The risk score is an investigative indicator, not proof of phishing.",
        "SPF, DKIM and DMARC values are results reported inside the email headers. "
        "PhishTrace did not verify them.",
        "Analysis was performed offline. No claim is made about the current reputation "
        "of any URL.",
        "The investigation history is an application record in a local database. It "
        "documents handling actions but is not tamper-proof and is not a legal certification.",
        "Characters the built-in PDF font cannot display are shown as '?'.",
    ]:
        story.append(Paragraph("- " + clean(line), STYLES["body"]))

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=15 * mm, bottomMargin=16 * mm,
        title=f"PhishTrace report {inv['id']}", author="PhishTrace",
    )
    footer = _footer(inv["id"])
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def save_report(case_id, pdf_bytes):
    """Save the PDF in the reports folder and return its relative path."""
    REPORTS_DIR.mkdir(exist_ok=True)
    path = REPORTS_DIR / f"{case_id}_report.pdf"
    path.write_bytes(pdf_bytes)
    return path.relative_to(PROJECT_ROOT).as_posix()