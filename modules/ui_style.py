import html

import streamlit as st

# One colour per risk level, used everywhere
RISK_COLORS = {
    "High": "#e5534b",
    "Medium": "#e0912f",
    "Low": "#d4b106",
    "Minimal": "#3fb950",
}

ACCENTS = {
    "blue": "#3b82f6",
    "cyan": "#06b6d4",
    "red": "#e5534b",
    "amber": "#e0912f",
    "green": "#3fb950",
}

CSS = """
<style>
.stApp {
    background: radial-gradient(1100px 520px at 12% -8%, #16264a 0%, #0b1220 58%);
}
html, body, .stApp, [data-testid="stMarkdownContainer"], button, input, label, textarea {
    font-family: "Segoe UI", Inter, system-ui, -apple-system, sans-serif;
}
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 2rem; padding-bottom: 3rem; max-width: 1280px; }
h1, h2, h3, h4 { letter-spacing: 0.2px; font-weight: 700; }
h2 { border-bottom: 1px solid #1f2d44; padding-bottom: 8px; }

[data-testid="stSidebar"] { background: #0d1626; border-right: 1px solid #1f2d44; }
[data-testid="stSidebar"] [role="radiogroup"] label {
    padding: 8px 12px; border-radius: 10px; margin-bottom: 2px;
}
[data-testid="stSidebar"] [role="radiogroup"] label:hover { background: #162238; }

[data-testid="stMetric"] {
    background: linear-gradient(180deg, #121c30, #0f1829);
    border: 1px solid #1f2d44; border-radius: 14px; padding: 14px 18px;
}

.stTabs [data-baseweb="tab-list"] { gap: 6px; border-bottom: 1px solid #1f2d44; }
.stTabs [data-baseweb="tab"] {
    height: 44px; padding: 0 16px; border-radius: 10px 10px 0 0;
    color: #8b9bb4; font-weight: 600;
}
.stTabs [aria-selected="true"] { color: #ffffff; background: #111a2c; }

.stButton > button, .stDownloadButton > button {
    background: linear-gradient(135deg, #3b82f6, #06b6d4);
    color: #ffffff; border: 0; border-radius: 10px;
    padding: 0.55rem 1.3rem; font-weight: 600;
    box-shadow: 0 4px 14px rgba(59, 130, 246, 0.35);
    transition: transform 0.12s ease, box-shadow 0.12s ease;
}
.stButton > button p, .stDownloadButton > button p { color: #ffffff; }
.stButton > button:hover, .stDownloadButton > button:hover {
    transform: translateY(-1px); box-shadow: 0 8px 20px rgba(6, 182, 212, 0.4); color: #ffffff;
}

[data-testid="stDataFrame"] { border: 1px solid #1f2d44; border-radius: 12px; overflow: hidden; }
[data-testid="stExpander"] { border: 1px solid #1f2d44; border-radius: 12px; background: #0f1829; }
[data-testid="stFileUploaderDropzone"] {
    border: 1.5px dashed #2c4a7a; border-radius: 14px; background: #0f1829;
}
[data-testid="stAlert"] { border-radius: 12px; }

.pt-hero {
    display: flex; align-items: center; gap: 22px; padding: 28px 32px;
    border-radius: 18px; margin-bottom: 22px;
    background: linear-gradient(135deg, #13213f 0%, #0f2a4a 50%, #0b3b52 100%);
    border: 1px solid #20365a; box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
}
.pt-hero-logo {
    width: 68px; height: 68px; border-radius: 18px; font-size: 36px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    background: linear-gradient(135deg, #3b82f6, #06b6d4);
    box-shadow: 0 6px 18px rgba(6, 182, 212, 0.35);
}
.pt-hero-title { font-size: 2.1rem; font-weight: 800; color: #ffffff; line-height: 1.1; }
.pt-hero-sub { color: #a9bad3; font-size: 1.02rem; margin-top: 4px; }
.pt-chips { margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px; }
.pt-chip {
    font-size: 0.75rem; font-weight: 600; padding: 4px 12px; border-radius: 999px;
    background: rgba(59, 130, 246, 0.15); border: 1px solid rgba(96, 165, 250, 0.35);
    color: #bcd4ff;
}

.pt-card {
    background: linear-gradient(180deg, #121c30, #0f1829); border: 1px solid #1f2d44;
    border-radius: 14px; padding: 18px 20px; box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
}
.pt-card-icon { font-size: 1.4rem; }
.pt-card-value { font-size: 2.3rem; font-weight: 800; color: #ffffff; line-height: 1.1; margin-top: 6px; }
.pt-card-label {
    color: #8b9bb4; font-size: 0.78rem; text-transform: uppercase;
    letter-spacing: 0.09em; margin-top: 4px; font-weight: 600;
}

.pt-panel {
    background: #0f1829; border: 1px solid #1f2d44; border-radius: 14px; padding: 12px 22px;
}
.pt-dist-row { display: flex; align-items: center; gap: 14px; margin: 16px 0; }
.pt-dist-name { width: 76px; color: #c9d6ea; font-weight: 600; font-size: 0.9rem; }
.pt-dist-track { flex: 1; height: 12px; background: #1a2640; border-radius: 999px; overflow: hidden; }
.pt-dist-fill { height: 100%; border-radius: 999px; }
.pt-dist-count { width: 30px; text-align: right; color: #ffffff; font-weight: 700; }

.pt-flow { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 6px 0 26px 0; }
.pt-step {
    padding: 8px 14px; border-radius: 10px; background: #0f1829;
    border: 1px solid #1f2d44; color: #c9d6ea; font-size: 0.85rem; font-weight: 600;
}
.pt-arrow { color: #3b82f6; font-weight: 800; }

.pt-risk {
    display: flex; align-items: center; gap: 30px; padding: 22px 28px; border-radius: 16px;
    background: linear-gradient(135deg, #121c30, #0f1829);
    border: 1px solid #1f2d44; margin: 8px 0 14px 0;
}
.pt-ring {
    width: 132px; height: 132px; border-radius: 50%; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
}
.pt-ring-inner {
    width: 102px; height: 102px; border-radius: 50%; background: #0f1829;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
}
.pt-ring-score { font-size: 2.3rem; font-weight: 800; color: #ffffff; line-height: 1; }
.pt-ring-max { font-size: 0.75rem; color: #8b9bb4; }
.pt-risk-label { font-size: 0.72rem; letter-spacing: 0.14em; color: #8b9bb4; font-weight: 700; margin-bottom: 8px; }
.pt-risk-summary { color: #c9d6ea; margin: 12px 0 0 0; max-width: 640px; }
.pt-badge {
    display: inline-block; padding: 4px 16px; border-radius: 999px;
    font-weight: 700; font-size: 1rem; color: #0e1621;
}

.pt-brand { display: flex; align-items: center; gap: 10px; margin: 4px 0 18px 0; }
.pt-brand-logo {
    width: 40px; height: 40px; border-radius: 11px; font-size: 21px;
    display: flex; align-items: center; justify-content: center;
    background: linear-gradient(135deg, #3b82f6, #06b6d4);
}
.pt-brand-name { font-weight: 800; font-size: 1.15rem; color: #ffffff; line-height: 1.1; }
.pt-brand-tag { font-size: 0.68rem; color: #8b9bb4; letter-spacing: 0.1em; }

.pt-footer {
    margin-top: 44px; padding-top: 14px; border-top: 1px solid #1f2d44;
    color: #6b7c96; font-size: 0.8rem; text-align: center;
}
</style>
"""


def _one_line(markup):
    """Remove indentation and line breaks.

    Markdown treats indented lines as a code block, which would show the raw HTML
    instead of drawing it. One unbroken line avoids that.
    """
    return "".join(line.strip() for line in markup.strip().splitlines())


def apply_style():
    """Inject our CSS. The text is fixed, never taken from an email."""
    css = "\n".join(line.strip() for line in CSS.strip().splitlines() if line.strip())
    st.markdown(css, unsafe_allow_html=True)


def risk_badge(severity):
    """A coloured pill such as 'High'. Only values from RISK_COLORS are ever shown."""
    if severity not in RISK_COLORS:
        severity = "Minimal"
    return f'<span class="pt-badge" style="background:{RISK_COLORS[severity]}">{severity}</span>'


def hero():
    """The banner at the top of the Overview page (fixed text only)."""
    features = ["Offline-first", "Evidence preserved", "No links opened", "Explainable risk score"]
    chips = "".join(f'<span class="pt-chip">{name}</span>' for name in features)
    st.markdown(_one_line(f"""
        <div class="pt-hero">
          <div class="pt-hero-logo">🛡️</div>
          <div>
            <div class="pt-hero-title">PhishTrace</div>
            <div class="pt-hero-sub">Email Phishing Investigation &amp; Digital Forensics System</div>
            <div class="pt-chips">{chips}</div>
          </div>
        </div>"""), unsafe_allow_html=True)


def sidebar_brand():
    st.markdown(_one_line("""
        <div class="pt-brand">
          <div class="pt-brand-logo">🛡️</div>
          <div>
            <div class="pt-brand-name">PhishTrace</div>
            <div class="pt-brand-tag">FORENSIC EMAIL ANALYSIS</div>
          </div>
        </div>"""), unsafe_allow_html=True)


def stat_card(label, value, icon, accent="blue"):
    """A statistic card. 'value' must be a number, 'label' and 'icon' fixed text."""
    color = ACCENTS.get(accent, ACCENTS["blue"])
    return _one_line(f"""
        <div class="pt-card" style="border-top: 3px solid {color}">
          <div class="pt-card-icon">{icon}</div>
          <div class="pt-card-value">{int(value)}</div>
          <div class="pt-card-label">{label}</div>
        </div>""")


def risk_distribution(counts):
    """Coloured bars showing how many cases fall in each risk level."""
    total = sum(counts.values()) or 1
    rows = ""
    for level in ("High", "Medium", "Low", "Minimal"):
        number = int(counts.get(level, 0))
        width = round(100 * number / total)
        rows += (
            f'<div class="pt-dist-row"><span class="pt-dist-name">{level}</span>'
            f'<div class="pt-dist-track"><div class="pt-dist-fill" '
            f'style="width:{width}%; background:{RISK_COLORS[level]}"></div></div>'
            f'<span class="pt-dist-count">{number}</span></div>'
        )
    return f'<div class="pt-panel">{rows}</div>'


def workflow_strip():
    steps = ["1 · Upload .eml", "2 · Parse", "3 · Analyze headers, links, files",
             "4 · Score risk", "5 · Preserve evidence", "6 · PDF report"]
    return '<div class="pt-flow">' + '<span class="pt-arrow">→</span>'.join(
        f'<span class="pt-step">{step}</span>' for step in steps) + "</div>"


def risk_card(score, severity, summary):
    """A circular gauge with the score, plus the risk level and its meaning."""
    if severity not in RISK_COLORS:
        severity = "Minimal"
    color = RISK_COLORS[severity]
    score = max(0, min(100, int(score)))
    return _one_line(f"""
        <div class="pt-risk">
          <div class="pt-ring" style="background: conic-gradient({color} {score}%, #1f2d44 {score}% 100%);">
            <div class="pt-ring-inner">
              <span class="pt-ring-score">{score}</span>
              <span class="pt-ring-max">/ 100</span>
            </div>
          </div>
          <div>
            <div class="pt-risk-label">RISK LEVEL</div>
            {risk_badge(severity)}
            <p class="pt-risk-summary">{html.escape(summary)}</p>
          </div>
        </div>""")


def footer():
    st.markdown(
        '<div class="pt-footer">PhishTrace &middot; Offline-first forensic email analysis '
        '&middot; Risk scores are investigative indicators, not proof of phishing</div>',
        unsafe_allow_html=True,
    )