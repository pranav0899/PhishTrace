import pandas as pd
import streamlit as st

from database.db_manager import (
    add_custody_event, find_cases_by_hash, get_case, get_stats,
    init_db, list_investigations, save_case,
)
from modules.attachment_analyzer import analyze_attachments, calculate_sha256
from modules.email_parser import parse_email
from modules.evidence_manager import (
    generate_investigation_id, make_event, preserve_original, utc_now, verify_evidence,
)
from modules.header_analyzer import analyze_headers
from modules.report_generator import generate_pdf_report, save_report
from modules.risk_engine import MAX_POINTS_PER_CATEGORY, calculate_risk, collect_findings
from modules.ui_style import (
    apply_style, footer, hero, risk_badge, risk_card, risk_distribution,
    sidebar_brand, stat_card, workflow_strip,
)
from modules.url_analyzer import analyze_urls

init_db()

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

SEVERITY_LABELS = {
    "high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low",
    "info": "🔵 Info", "none": "🟢 None",
}
RISK_LABELS = {
    "High": "🔴 High", "Medium": "🟠 Medium", "Low": "🟡 Low", "Minimal": "🟢 Minimal",
}


def table(rows):
    """Show a list of dictionaries as a table (one place to change table settings)."""
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def format_evidence(items, limit=3):
    text = "; ".join(items[:limit])
    if len(items) > limit:
        text += f" … and {len(items) - limit} more"
    return text


# ---------------------------------------------------------------------------
# Pieces of the Email Investigation page
# ---------------------------------------------------------------------------

def render_risk_headline(risk):
    st.markdown("### Risk assessment")
    st.markdown(risk_card(risk["score"], risk["severity"], risk["summary"]),
                unsafe_allow_html=True)

    counted = [r for r in risk["reasons"] if r["counted"]]
    if counted:
        st.markdown("**Main reasons**")
        for r in counted[:5]:
            st.write(f"- {r['reason']} (+{r['points']})")
    st.caption(risk["disclaimer"])


def save_current_case(name, file_bytes, email_data, header_result,
                      url_results, attachment_results, risk, analyst):
    """Preserve the evidence, log the handling steps, and save the case."""
    actor = analyst.strip() or "Not recorded"
    received_hash = calculate_sha256(file_bytes)
    case_id = generate_investigation_id()
    created_at = utc_now()

    # Write the original file unchanged and re-hash it from disk
    preserved = preserve_original(case_id, file_bytes)
    preserved_ok = preserved["stored_hash"] == received_hash
    check = verify_evidence(preserved["relative_path"], received_hash)

    events = [
        make_event(
            "EVIDENCE_RECEIVED",
            f"Original file '{name}' received ({len(file_bytes)} bytes). "
            "SHA-256 calculated from the uploaded bytes.",
            actor, "", received_hash, "RECORDED"),
        make_event(
            "EVIDENCE_PRESERVED",
            "Uploaded bytes written unchanged to the evidence store, set to read-only, "
            "and re-hashed from disk.",
            actor, received_hash, preserved["stored_hash"],
            "VERIFIED" if preserved_ok else "MISMATCH"),
        make_event(
            "ANALYSIS_SAVED",
            "Header, URL and attachment analysis and the risk assessment were saved. "
            "Analysis ran on a copy in memory. Stored file re-hashed.",
            actor, preserved["stored_hash"], check["current_hash"], check["status"]),
    ]

    case = {
        "id": case_id,
        "created_at": created_at,
        "analyst": actor,
        "original_filename": name,
        "file_size": len(file_bytes),
        "evidence_sha256": received_hash,
        "risk": risk,
        "email": email_data,
        "header_result": header_result,
        "url_results": url_results,
        "attachment_results": attachment_results,
        "findings": collect_findings(header_result, url_results, attachment_results),
        "evidence": [{
            "evidence_type": "Original email",
            "name": name,
            "sha256": received_hash,
            "size_bytes": len(file_bytes),
            "stored_path": preserved["relative_path"],
            "recorded_at": created_at,
        }],
        "events": events,
    }
    save_case(case)
    return case_id


def render_save_panel(name, file_bytes, email_data, header_result,
                      url_results, attachment_results, risk, analyst):
    evidence_hash = calculate_sha256(file_bytes)
    st.markdown("### Save this investigation")
    st.write("**SHA-256 of the original file**")
    st.code(evidence_hash, language=None)

    saved = st.session_state.get("saved_cases", {})
    if evidence_hash in saved:
        st.success(
            f"Saved as case **{saved[evidence_hash]}**. "
            "Open Case History, Evidence Management or Reports in the sidebar."
        )
        return

    earlier = find_cases_by_hash(evidence_hash)
    if earlier:
        st.warning(
            "This exact file (same SHA-256) is already saved as: "
            + ", ".join(earlier) + ". Saving again creates a new case."
        )

    st.caption(
        "Saving stores the original file unchanged in data/evidence, records its hash, "
        "writes the analysis to the database, and starts the chain-of-custody log."
    )
    if st.button("💾 Save investigation"):
        case_id = save_current_case(
            name, file_bytes, email_data, header_result,
            url_results, attachment_results, risk, analyst)
        st.session_state.setdefault("saved_cases", {})[evidence_hash] = case_id
        st.rerun()


def render_analysis_tabs(email_data, header_result, url_results, attachment_results, risk):
    (tab_risk, tab_body, tab_html, tab_headers,
     tab_header_analysis, tab_urls, tab_attach) = st.tabs([
        "Risk Assessment", "Plain-text body", "HTML source", "All headers",
        "Header Analysis", "URL Intelligence", "Attachment Analysis",
    ])

    with tab_risk:
        st.markdown("#### Score by area")
        table([
            {
                "Area": category,
                "Raw points": risk["category_raw"][category],
                "Points counted": risk["category_points"][category],
                "Area limit": MAX_POINTS_PER_CATEGORY,
            }
            for category in risk["category_points"]
        ])
        for note in risk["notes"]:
            st.caption(f"ℹ️ {note}")

        st.markdown("#### Reasons behind the score")
        if risk["reasons"]:
            table([
                {
                    "Area": r["category"],
                    "Reason": r["reason"],
                    "Points": r["points"],
                    "Counted": "Yes" if r["counted"] else "No",
                    "Evidence": format_evidence(r["evidence"]),
                    "Note": r["note"],
                }
                for r in risk["reasons"]
            ])
        else:
            st.info("No scored indicators were found. This does not prove the email is safe.")

        with st.expander(f"Observations not scored ({len(risk['unscored'])})"):
            st.caption(
                "These were noted but carry 0 points, because missing or unrecognised "
                "information is not proof of anything."
            )
            if risk["unscored"]:
                table([
                    {
                        "Severity": SEVERITY_LABELS.get(u["severity"], u["severity"]),
                        "Observation": u["indicator"],
                        "Detail": u["detail"],
                    }
                    for u in risk["unscored"]
                ])
            else:
                st.write("None.")

        with st.expander("How is the score calculated?"):
            st.markdown(
                "1. Every indicator from the header, URL and attachment analyzers is collected.\n"
                "2. Each indicator is matched to a project-defined rule with fixed points. "
                "Informational observations have no rule, so they score 0.\n"
                "3. A rule counts **once per email**, however many links or attachments trigger it.\n"
                "4. Related rules are grouped, and only the **strongest rule in a group** counts.\n"
                f"5. Each area is capped at {MAX_POINTS_PER_CATEGORY} points, and the total at 100.\n"
                "6. Bands: 0-9 Minimal, 10-29 Low, 30-59 Medium, 60-100 High."
            )

    with tab_body:
        st.text(email_data["body_text"] or "(no plain-text body)")

    with tab_html:
        # Shown as code, never rendered, so any suspicious HTML cannot run
        st.code(email_data["body_html"] or "(no HTML body)", language="html")

    with tab_headers:
        table([{"Header": name, "Value": value} for name, value in email_data["headers"]])

    with tab_header_analysis:
        c1, c2 = st.columns(2)
        c1.metric("Sender domain", header_result["sender_domain"] or "(unknown)")
        c2.metric("Reply-To domain", header_result["reply_to_domain"] or "(none)")

        st.markdown("#### Reported authentication results")
        st.caption(
            "These values are reported inside the email's headers. PhishTrace did not verify them."
        )
        if header_result["auth_results"]:
            table([
                {"Mechanism": m.upper(), "Reported result": r}
                for m, r in header_result["auth_results"].items()
            ])
        else:
            st.write("No SPF, DKIM or DMARC results found.")

        st.markdown("#### Received chain (newest server first)")
        if header_result["received_hops"]:
            table([
                {"Hop": h["hop"], "IP addresses": h["ips"], "Header": h["header"]}
                for h in header_result["received_hops"]
            ])
        else:
            st.write("No Received headers found.")

        st.markdown("#### Indicators found")
        if header_result["findings"]:
            table([
                {
                    "Severity": SEVERITY_LABELS.get(f["severity"], f["severity"]),
                    "Indicator": f["indicator"],
                    "Detail": f["detail"],
                }
                for f in header_result["findings"]
            ])
        else:
            st.info("No header indicators found. This does not prove the email is safe.")

    with tab_urls:
        if not url_results:
            st.info("No URLs found in this email.")
        else:
            st.markdown(f"#### {len(url_results)} URL(s) found")
            st.caption("URLs are only analyzed as text. PhishTrace never opens them.")
            table([
                {
                    "URL": r["url"],
                    "Link text": r["display_text"] or "(none)",
                    "Source": r["source"],
                    "Host": r["host"] or "(none)",
                    "Indicators": len(r["findings"]),
                }
                for r in url_results
            ])
            detail_rows = [
                {
                    "URL": r["url"],
                    "Severity": SEVERITY_LABELS.get(f["severity"], f["severity"]),
                    "Indicator": f["indicator"],
                    "Detail": f["detail"],
                }
                for r in url_results for f in r["findings"]
            ]
            st.markdown("#### Indicators found")
            if detail_rows:
                table(detail_rows)
            else:
                st.info("No URL indicators found. This does not prove the links are safe.")

    with tab_attach:
        if not attachment_results:
            st.info("No attachments found in this email.")
        else:
            st.markdown(f"#### {len(attachment_results)} attachment(s) found")
            st.caption(
                "Attachments are examined as bytes in memory only. "
                "PhishTrace never opens or executes them."
            )
            table([
                {
                    "Filename": a["filename"],
                    "Extension": a["extension"],
                    "Declared type": a["declared_type"],
                    "Detected content": a["detected_type"],
                    "Size": a["size_text"],
                    "Highest severity": SEVERITY_LABELS.get(
                        a["highest_severity"], a["highest_severity"]),
                    "SHA-256 (first 16)": a["sha256"][:16] + "…",
                }
                for a in attachment_results
            ])
            st.markdown("#### Details per attachment")
            for a in attachment_results:
                with st.expander(f"{a['filename']} — {len(a['findings'])} indicator(s)"):
                    st.write("**Full SHA-256 hash**")
                    st.code(a["sha256"], language=None)
                    st.write(
                        f"**Size:** {a['size']} bytes  |  "
                        f"**Declared type:** {a['declared_type']}  |  "
                        f"**Type implied by name:** {a['guessed_type']}"
                    )
                    if a["findings"]:
                        table([
                            {
                                "Severity": SEVERITY_LABELS.get(f["severity"], f["severity"]),
                                "Indicator": f["indicator"],
                                "Detail": f["detail"],
                            }
                            for f in a["findings"]
                        ])
                    else:
                        st.info("No indicators found. This does not prove the file is safe.")


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def page_overview():
    hero()
    stats = get_stats()
    cases = list_investigations()

    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(stat_card("Total cases", stats["total_cases"], "🗂️", "blue"), unsafe_allow_html=True)
    c2.markdown(stat_card("High-risk cases", stats["high_risk"], "🚨", "red"), unsafe_allow_html=True)
    c3.markdown(stat_card("URLs analyzed", stats["urls"], "🔗", "cyan"), unsafe_allow_html=True)
    c4.markdown(stat_card("Attachments analyzed", stats["attachments"], "📎", "amber"),
                unsafe_allow_html=True)

    st.markdown("#### How PhishTrace works")
    st.markdown(workflow_strip(), unsafe_allow_html=True)

    if not cases:
        st.info("No investigations saved yet. Use Email Investigation to analyze and save one.")
        return

    left, right = st.columns([2, 3])
    with left:
        st.markdown("#### Cases by risk level")
        counts = {level: sum(1 for c in cases if c["severity"] == level) for level in RISK_LABELS}
        st.markdown(risk_distribution(counts), unsafe_allow_html=True)
    with right:
        st.markdown("#### Recent investigations")
        table([
            {
                "Case ID": c["id"],
                "Created (UTC)": c["created_at"],
                "File": c["original_filename"],
                "Risk score": c["risk_score"],
                "Severity": RISK_LABELS.get(c["severity"], c["severity"]),
                "Analyst": c["analyst"],
            }
            for c in cases[:10]
        ])


def page_investigation(analyst):
    st.header("Email Investigation")
    uploaded = st.file_uploader("Upload a suspicious email (.eml file)", type=["eml"])
    if uploaded is None:
        st.info("Upload a .eml file to begin.")
        return

    file_bytes = uploaded.getvalue()
    if len(file_bytes) > MAX_FILE_SIZE:
        st.error("File is too large. Maximum allowed size is 5 MB.")
        return

    try:
        email_data = parse_email(file_bytes)
    except ValueError as error:
        st.error(f"Could not read this file: {error}")
        return

    try:
        header_result = analyze_headers(email_data)
        url_results = analyze_urls(email_data["body_text"], email_data["body_html"])
        attachment_results = analyze_attachments(email_data["attachments"])
        risk = calculate_risk(header_result, url_results, attachment_results)
    except Exception as error:   # keep the app alive whatever the email contains
        st.error(f"The email was read, but the analysis failed: {error}")
        return

    st.success(f"Parsed '{uploaded.name}' successfully ({len(file_bytes)} bytes).")

    render_risk_headline(risk)
    render_save_panel(uploaded.name, file_bytes, email_data, header_result,
                      url_results, attachment_results, risk, analyst)

    st.markdown("### Basic information")
    col1, col2 = st.columns(2)
    with col1:
        st.write("**From:**", email_data["sender"])
        st.write("**To:**", email_data["receiver"])
        st.write("**Subject:**", email_data["subject"])
    with col2:
        st.write("**Date:**", email_data["date"])
        st.write("**Reply-To:**", email_data["reply_to"] or "(none)")
        st.write("**Message-ID:**", email_data["message_id"] or "(none)")

    render_analysis_tabs(email_data, header_result, url_results, attachment_results, risk)


def case_selector(key):
    """A drop-down of saved cases. Returns the selected case, or None."""
    cases = list_investigations()
    if not cases:
        st.info("No investigations saved yet. Analyze an email and click Save first.")
        return None
    options = {
        f"{c['id']}  |  {c['original_filename']}  |  {c['severity']} ({c['risk_score']})": c["id"]
        for c in cases
    }
    choice = st.selectbox("Select a case", list(options.keys()), key=key)
    return get_case(options[choice])


def page_history():
    st.header("Case History")
    case = case_selector("history_case")
    if case is None:
        return

    inv = case["investigation"]
    email = case["email"]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Risk score", f"{inv['risk_score']} / 100")
    c2.markdown("**Severity**")
    c2.markdown(risk_badge(inv["severity"]), unsafe_allow_html=True)
    c3.metric("Indicators recorded", len(case["findings"]))
    c4.metric("Custody events", len(case["events"]))

    st.write("**Case:**", inv["id"], "  |  **Saved (UTC):**", inv["created_at"],
             "  |  **Analyst:**", inv["analyst"])
    st.write("**From:**", email.get("sender", ""))
    st.write("**Subject:**", email.get("subject", ""))
    st.caption("Everything below is read from the saved database record. No new analysis is run.")

    tab_reasons, tab_findings, tab_urls, tab_files = st.tabs(
        ["Risk reasons", "All indicators", "URLs", "Attachments"])

    with tab_reasons:
        if case["reasons"]:
            table([
                {
                    "Area": r["category"],
                    "Reason": r["reason"],
                    "Points": r["points"],
                    "Counted": "Yes" if r["counted"] else "No",
                    "Evidence": r["evidence"],
                    "Note": r["note"],
                }
                for r in case["reasons"]
            ])
        else:
            st.info("No scored indicators were recorded for this case.")

    with tab_findings:
        if case["findings"]:
            table([
                {
                    "Area": f["category"],
                    "Severity": SEVERITY_LABELS.get(f["severity"], f["severity"]),
                    "Indicator": f["indicator"],
                    "Evidence": f["item"],
                    "Detail": f["detail"],
                }
                for f in case["findings"]
            ])
        else:
            st.info("No indicators were recorded for this case.")

    with tab_urls:
        if case["urls"]:
            table([
                {
                    "URL": u["url"],
                    "Link text": u["display_text"] or "(none)",
                    "Source": u["source"],
                    "Host": u["host"] or "(none)",
                    "Indicators": u["indicator_count"],
                }
                for u in case["urls"]
            ])
        else:
            st.info("No URLs were recorded for this case.")

    with tab_files:
        if case["attachments"]:
            table([
                {
                    "Filename": a["filename"],
                    "Detected content": a["detected_type"],
                    "Size (bytes)": a["size_bytes"],
                    "Severity": SEVERITY_LABELS.get(a["highest_severity"], a["highest_severity"]),
                    "SHA-256": a["sha256"],
                }
                for a in case["attachments"]
            ])
        else:
            st.info("No attachments were recorded for this case.")


def page_evidence(analyst):
    st.header("Evidence Management")
    case = case_selector("evidence_case")
    if case is None:
        return

    inv = case["investigation"]
    case_id = inv["id"]
    actor = analyst.strip() or "Not recorded"

    st.write(f"**Case:** {case_id}   |   **Analyst:** {inv['analyst']}   |   "
             f"**Created (UTC):** {inv['created_at']}")
    st.write(f"**Original file:** {inv['original_filename']}   |   **Size:** {inv['file_size']} bytes")
    st.write("**Evidence SHA-256 (recorded when the file was received)**")
    st.code(inv["evidence_sha256"], language=None)

    st.markdown("#### Evidence records")
    table([
        {
            "Evidence": e["evidence_type"],
            "Name": e["name"],
            "SHA-256": e["sha256"],
            "Size (bytes)": e["size_bytes"],
            "Stored at": e["stored_path"],
            "Recorded (UTC)": e["recorded_at"],
        }
        for e in case["evidence"]
    ])

    st.markdown("#### Integrity check")
    st.caption(
        "Re-hashes the preserved file and compares it with the hash recorded when it "
        "was received. Each check is added to the chain-of-custody log."
    )
    if case["evidence"] and st.button("🔍 Verify evidence integrity now"):
        record = case["evidence"][0]
        result = verify_evidence(record["stored_path"], record["sha256"])
        add_custody_event(case_id, make_event(
            "INTEGRITY_CHECK",
            "Preserved original email re-hashed and compared with the recorded hash.",
            actor, record["sha256"], result["current_hash"], result["status"]))
        if result["matches"]:
            st.success("VERIFIED: the stored file matches the hash recorded at collection.")
        else:
            st.error(f"{result['status']}: the stored file does not match its recorded hash. "
                     "It may have been changed, moved or deleted.")
        case = get_case(case_id)   # reload so the new event appears below

    st.markdown("#### Chain-of-custody log")
    table([
        {
            "Time (UTC)": e["timestamp"],
            "Event": e["event_type"],
            "Actor": e["actor"],
            "Description": e["description"],
            "Hash before": e["hash_before"],
            "Hash after": e["hash_after"],
            "Status": e["status"],
        }
        for e in case["events"]
    ])
    st.caption(
        "This log is an application record in a local database. It documents handling "
        "actions but is not tamper-proof."
    )


def page_reports(analyst):
    st.header("Reports")
    case = case_selector("report_case")
    if case is None:
        return

    inv = case["investigation"]
    case_id = inv["id"]
    actor = analyst.strip() or "Not recorded"

    st.write(f"**Case:** {case_id}   |   **File:** {inv['original_filename']}")
    st.write(f"**Risk:** {inv['risk_score']} / 100 ({inv['severity']})")
    st.caption(
        "Generating a report re-checks the preserved file's hash, adds an entry to the "
        "chain-of-custody log, and saves the PDF in the reports folder."
    )

    if case["evidence"] and st.button("📄 Generate PDF report"):
        record = case["evidence"][0]
        check = verify_evidence(record["stored_path"], record["sha256"])
        add_custody_event(case_id, make_event(
            "REPORT_GENERATED",
            "PDF report generated after re-checking the preserved original email.",
            actor, record["sha256"], check["current_hash"], check["status"]))

        fresh_case = get_case(case_id)   # includes the event we just added
        pdf_bytes = generate_pdf_report(fresh_case, check)
        saved_path = save_report(case_id, pdf_bytes)
        st.session_state["report"] = {"case_id": case_id, "bytes": pdf_bytes, "path": saved_path}

    report = st.session_state.get("report")
    if report and report["case_id"] == case_id:
        st.success(f"Report saved to {report['path']}")
        st.download_button(
            "⬇️ Download PDF report",
            data=report["bytes"],
            file_name=f"{case_id}_report.pdf",
            mime="application/pdf",
        )


# ---------------------------------------------------------------------------
# App layout
# ---------------------------------------------------------------------------

st.set_page_config(page_title="PhishTrace", page_icon="🛡️", layout="wide")
apply_style()

PAGES = ["Overview", "Email Investigation", "Case History", "Evidence Management", "Reports"]
PAGE_ICONS = {
    "Overview": "📊", "Email Investigation": "🔎", "Case History": "🗂️",
    "Evidence Management": "🧾", "Reports": "📄",
}

with st.sidebar:
    sidebar_brand()
    page = st.radio(
        "Go to", PAGES,
        format_func=lambda name: f"{PAGE_ICONS[name]}  {name}",
        label_visibility="collapsed",
    )
    st.divider()
    analyst_name = st.text_input(
        "Analyst name (optional)",
        help="Recorded in the chain-of-custody log. If left empty, it is logged as 'Not recorded'.",
    )
    st.caption("Offline-first · Evidence preserved · No links opened")

if page == "Overview":
    page_overview()
elif page == "Email Investigation":
    page_investigation(analyst_name)
elif page == "Case History":
    page_history()
elif page == "Evidence Management":
    page_evidence(analyst_name)
else:
    page_reports(analyst_name)

footer()