"""
app.py - CyberShield Streamlit Web Application.

Purpose:
    Provides a modern, SOC-inspired dark cybersecurity dashboard for scanning
    URLs, viewing risk breakdowns, inspecting persistent scan history, and
    learning about phishing indicators.

Architecture:
    This file handles ONLY presentation and user interaction.
    - URL validation & sanitization live in `validator.py`.
    - Phishing detection & risk scoring live in `detector.py`.
    - SQLite persistence & CSV export live in `database.py`.

Security Notes:
    - Submitted URLs are NEVER automatically visited or fetched.
    - Submitted URLs are ALWAYS HTML-escaped before rendering in custom HTML
      and displayed as plain text (never clickable links) to prevent XSS and
      accidental navigation to malicious sites.
"""

from __future__ import annotations

from collections import Counter
import html
from pathlib import Path
from typing import Dict, List

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from database import (
    clear_scan_history,
    export_history_csv,
    get_dashboard_stats,
    get_history_dataframe,
    get_scan_history,
    init_db,
    save_scan,
)
from detector import DISCLAIMER_TEXT, ScanResult, analyze_url

# ---------------------------------------------------------------------------
# Constants & Safe Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
ASSETS_DIR = BASE_DIR / "assets"
STYLE_PATH = ASSETS_DIR / "style.css"
LOGO_PATH = ASSETS_DIR / "logo.svg"

# Color palette matching assets/style.css
COLOR_BLUE = "#38BDF8"
COLOR_INDIGO = "#3B82F6"
COLOR_PURPLE = "#8B5CF6"
COLOR_LOW = "#10B981"
COLOR_SUSPICIOUS = "#F59E0B"
COLOR_HIGH = "#EF4444"

RISK_COLORS = {
    "Low Risk": COLOR_LOW,
    "Suspicious": COLOR_SUSPICIOUS,
    "High Risk": COLOR_HIGH,
}

# Safe synthetic demo URLs (using example domains or harmless test patterns)
DEMO_URLS = [
    "https://www.wikipedia.org/wiki/Cybersecurity",
    "https://github.com/python/cpython",
    "https://bit.ly/3xDemoLink",
    "http://192.168.1.50/admin-panel",
    "http://secure-login-verify-account-update.example.com/signin",
    "https://paypal.com@evil-login-check.xyz/verify",
]

# Quick-test sample buttons shown on the URL Scanner page
QUICK_SAMPLES: List[Dict[str, str]] = [
    {"label": "Safe Site", "url": "https://www.wikipedia.org"},
    {"label": "Shortened URL", "url": "https://bit.ly/3xDemoLink"},
    {"label": "IP-Based URL", "url": "http://192.168.1.50/login"},
    {"label": "'@' Trick", "url": "https://paypal.com@evil-login.xyz/verify"},
    {"label": "Keyword Phish", "url": "http://secure-login-verify-account-update.example.com"},
]

NAV_PAGES = [
    "Dashboard",
    "URL Scanner",
    "Scan History",
    "About Project",
    "Security Information",
]

# ---------------------------------------------------------------------------
# App Configuration & Styling Helpers
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="CyberShield | Intelligent Phishing URL Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def load_custom_css() -> None:
    """Inject the custom dark cybersecurity CSS from assets/style.css."""
    if STYLE_PATH.exists():
        css = STYLE_PATH.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def render_hero(badge: str, title: str, subtitle: str) -> None:
    """Render a consistent SOC-style hero header banner."""
    st.markdown(
        f"""
        <div class="cs-hero cs-animate">
            <div class="cs-hero-badge">{html.escape(badge)}</div>
            <h1>{html.escape(title)}</h1>
            <p>{html.escape(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, subtitle: str, accent_color: str) -> None:
    """Render a single styled KPI metric card."""
    st.markdown(
        f"""
        <div class="cs-kpi-card cs-animate">
            <div class="cs-kpi-top-line" style="background:{accent_color};"></div>
            <div class="cs-kpi-label">{html.escape(label)}</div>
            <div class="cs-kpi-value" style="color:{accent_color};">{html.escape(value)}</div>
            <div class="cs-kpi-sub">{html.escape(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_disclaimer() -> None:
    """Display the transparent heuristic assessment disclaimer banner."""
    st.markdown(
        f"""
        <div class="cs-disclaimer">
            <strong>ℹ️ Heuristic Assessment Notice:</strong> {html.escape(DISCLAIMER_TEXT)}
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Plotly Chart Builders
# ---------------------------------------------------------------------------

def build_risk_gauge(score: int, classification: str) -> go.Figure:
    """Create a sleek 0-100 risk score gauge chart."""
    bar_color = RISK_COLORS.get(classification, COLOR_BLUE)
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 32, "color": "#F8FAFC", "family": "Inter"}},
            gauge={
                "axis": {
                    "range": [0, 100],
                    "tickwidth": 1,
                    "tickcolor": "#475569",
                    "tickfont": {"color": "#94A3B8", "size": 11},
                },
                "bar": {"color": bar_color, "thickness": 0.28},
                "bgcolor": "#0A1020",
                "borderwidth": 1,
                "bordercolor": "rgba(148,163,184,0.2)",
                "steps": [
                    {"range": [0, 24], "color": "rgba(16, 185, 129, 0.22)"},
                    {"range": [25, 49], "color": "rgba(245, 158, 11, 0.22)"},
                    {"range": [50, 100], "color": "rgba(239, 68, 68, 0.22)"},
                ],
                "threshold": {
                    "line": {"color": bar_color, "width": 3},
                    "thickness": 0.85,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        height=240,
        margin=dict(l=18, r=18, t=24, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#F1F5F9"},
    )
    return fig


def build_distribution_donut(stats: Dict[str, object]) -> go.Figure:
    """Create a dark-themed donut chart of risk classifications."""
    labels = ["Low Risk", "Suspicious", "High Risk"]
    values = [int(stats["low_risk"]), int(stats["suspicious"]), int(stats["high_risk"])]
    colors = [COLOR_LOW, COLOR_SUSPICIOUS, COLOR_HIGH]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.62,
                marker=dict(colors=colors, line=dict(color="#060913", width=3)),
                textinfo="label+percent",
                textfont=dict(color="#F8FAFC", size=12),
                hovertemplate="<b>%{label}</b><br>Scans: %{value}<br>Share: %{percent}<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        height=310,
        margin=dict(l=10, r=10, t=20, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.12,
            xanchor="center",
            x=0.5,
            font=dict(color="#CBD5E1", size=12),
        ),
        annotations=[
            dict(
                text=f"<b>{stats['total']}</b><br><span style='font-size:11px;color:#94A3B8'>Scans</span>",
                x=0.5,
                y=0.5,
                font=dict(size=20, color="#F8FAFC"),
                showarrow=False,
            )
        ],
    )
    return fig


def build_recent_scores_chart(records: List[Dict[str, object]]) -> go.Figure:
    """Bar chart showing risk scores for the most recent scans (oldest to newest left-to-right)."""
    recent = list(reversed(records[:12]))
    x_labels = [f"#{r['id']}" for r in recent]
    scores = [int(r["risk_score"]) for r in recent]
    colors = [RISK_COLORS.get(str(r["classification"]), COLOR_BLUE) for r in recent]
    hover_domains = [str(r["domain"]) for r in recent]

    fig = go.Figure(
        data=[
            go.Bar(
                x=x_labels,
                y=scores,
                marker=dict(color=colors, line=dict(color="rgba(255,255,255,0.1)", width=1)),
                text=[str(s) for s in scores],
                textposition="outside",
                textfont=dict(color="#E2E8F0", size=11),
                customdata=hover_domains,
                hovertemplate="<b>Scan %{x}</b><br>Domain: %{customdata}<br>Risk Score: %{y}/100<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        height=310,
        margin=dict(l=20, r=15, t=28, b=30),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        yaxis=dict(
            range=[0, 112],
            title="Risk Score",
            gridcolor="rgba(148,163,184,0.12)",
            tickfont=dict(color="#94A3B8"),
            title_font=dict(color="#94A3B8", size=12),
        ),
        xaxis=dict(
            title="Recent Scan ID",
            tickfont=dict(color="#94A3B8"),
            title_font=dict(color="#94A3B8", size=12),
        ),
    )
    return fig


def build_top_rules_chart(records: List[Dict[str, object]]) -> go.Figure:
    """Horizontal bar chart showing the most frequently triggered phishing indicators."""
    counter: Counter = Counter()
    for record in records:
        rules = record.get("triggered_rules", [])
        if isinstance(rules, list):
            counter.update(rules)

    if not counter:
        return go.Figure()

    top_items = counter.most_common(8)
    labels = [item[0] for item in reversed(top_items)]
    counts = [item[1] for item in reversed(top_items)]

    fig = go.Figure(
        data=[
            go.Bar(
                x=counts,
                y=labels,
                orientation="h",
                marker=dict(
                    color=counts,
                    colorscale=[[0, COLOR_INDIGO], [0.5, COLOR_PURPLE], [1, COLOR_BLUE]],
                ),
                text=[str(c) for c in counts],
                textposition="outside",
                textfont=dict(color="#E2E8F0", size=11),
                hovertemplate="<b>%{y}</b><br>Triggered: %{x} time(s)<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        height=280,
        margin=dict(l=10, r=28, t=14, b=24),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(
            title="Times Triggered",
            dtick=1,
            gridcolor="rgba(148,163,184,0.12)",
            tickfont=dict(color="#94A3B8"),
            title_font=dict(color="#94A3B8", size=12),
        ),
        yaxis=dict(tickfont=dict(color="#E2E8F0", size=12)),
    )
    return fig


# ---------------------------------------------------------------------------
# Sidebar Navigation
# ---------------------------------------------------------------------------

def render_sidebar() -> str:
    """Render the sidebar branding, navigation menu, and safety status widget."""
    with st.sidebar:
        col_logo, col_title = st.columns([1, 2.7], vertical_alignment="center")
        with col_logo:
            if LOGO_PATH.exists():
                st.image(str(LOGO_PATH), width=52)
        with col_title:
            st.markdown(
                """
                <div style="line-height:1.15;">
                    <div style="font-size:1.25rem;font-weight:800;color:#F8FAFC;">CyberShield</div>
                    <div style="font-size:0.74rem;color:#38BDF8;font-weight:600;letter-spacing:0.05em;">URL THREAT ANALYZER</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("<div style='height:0.9rem;'></div>", unsafe_allow_html=True)

        if "nav_page" not in st.session_state:
            st.session_state["nav_page"] = "Dashboard"

        selected = st.radio(
            "Navigation",
            NAV_PAGES,
            index=NAV_PAGES.index(st.session_state["nav_page"]),
            key="sidebar_nav_radio",
        )
        st.session_state["nav_page"] = selected

        st.markdown("---")
        stats = get_dashboard_stats()
        st.markdown(
            f"""
            <div class="cs-card" style="padding:0.85rem 1rem;margin-bottom:0.7rem;">
                <div style="font-size:0.7rem;text-transform:uppercase;letter-spacing:0.07em;color:#64748B;margin-bottom:0.35rem;">Engine Status</div>
                <div style="display:flex;align-items:center;gap:0.45rem;font-size:0.84rem;font-weight:600;color:#34D399;">
                    <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#10B981;box-shadow:0 0 8px #10B981;"></span>
                    Offline Heuristic Active
                </div>
                <div style="font-size:0.76rem;color:#94A3B8;margin-top:0.45rem;">
                    9 rules loaded • {stats['total']} total scans
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown(
            """
            <div style="font-size:0.74rem;color:#64748B;line-height:1.45;">
                🔒 <strong>Safe Mode:</strong> CyberShield never visits, fetches, or executes submitted URLs.
            </div>
            """,
            unsafe_allow_html=True,
        )

    return selected


# ---------------------------------------------------------------------------
# Page 1: Dashboard
# ---------------------------------------------------------------------------

def render_dashboard_page() -> None:
    """Render the main SOC overview dashboard with KPIs, charts, and recent scans."""
    render_hero(
        badge="Security Operations Dashboard",
        title="CyberShield – Intelligent Phishing URL Detection",
        subtitle=(
            "Analyze suspicious links safely using static URL inspection, pattern matching, "
            "and transparent heuristic risk scoring (0–100) — without ever opening the website."
        ),
    )

    stats = get_dashboard_stats()
    records = get_scan_history(limit=100)

    # Top KPI row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card(
            "Total URLs Scanned",
            str(stats["total"]),
            f"Avg risk score: {stats['avg_score']} / 100",
            COLOR_BLUE,
        )
    with c2:
        pct = f"{(stats['low_risk'] / stats['total'] * 100):.0f}% of scans" if stats["total"] else "Score 0–24"
        render_kpi_card("Low Risk", str(stats["low_risk"]), pct, COLOR_LOW)
    with c3:
        pct = f"{(stats['suspicious'] / stats['total'] * 100):.0f}% of scans" if stats["total"] else "Score 25–49"
        render_kpi_card("Suspicious", str(stats["suspicious"]), pct, COLOR_SUSPICIOUS)
    with c4:
        pct = f"{(stats['high_risk'] / stats['total'] * 100):.0f}% of scans" if stats["total"] else "Score 50–100"
        render_kpi_card("High Risk", str(stats["high_risk"]), pct, COLOR_HIGH)

    st.markdown("<div style='height:1.1rem;'></div>", unsafe_allow_html=True)

    if stats["total"] == 0:
        st.markdown(
            """
            <div class="cs-card" style="text-align:center;padding:2rem 1.5rem;">
                <div style="font-size:2.2rem;margin-bottom:0.4rem;">🛡️</div>
                <div style="font-size:1.15rem;font-weight:700;color:#F8FAFC;margin-bottom:0.35rem;">
                    No URL Scans Recorded Yet
                </div>
                <p style="color:#94A3B8;max-width:560px;margin:0 auto 1rem auto;font-size:0.92rem;">
                    Start by scanning your first link in the <strong>URL Scanner</strong>, or load a
                    set of safe synthetic demo URLs below to explore the dashboard charts right away.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        col_a, col_b, col_c = st.columns([1.2, 1.3, 1.2])
        with col_b:
            b1, b2 = st.columns(2)
            with b1:
                if st.button("Load Safe Demo Samples", type="primary", width="stretch"):
                    for sample_url in DEMO_URLS:
                        scan = analyze_url(sample_url)
                        save_scan(scan)
                    st.success("Loaded 6 safe demo scans into your local history!")
                    st.rerun()
            with b2:
                if st.button("Open URL Scanner", width="stretch"):
                    st.session_state["nav_page"] = "URL Scanner"
                    st.rerun()
        render_disclaimer()
        return

    # Charts Row
    chart_left, chart_right = st.columns([1, 1.35])
    with chart_left:
        st.markdown('<div class="cs-card"><div class="cs-card-title">Risk Distribution</div>', unsafe_allow_html=True)
        st.plotly_chart(build_distribution_donut(stats), width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    with chart_right:
        st.markdown('<div class="cs-card"><div class="cs-card-title">Recent Scan Risk Scores</div>', unsafe_allow_html=True)
        st.plotly_chart(build_recent_scores_chart(records), width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    # Top Triggered Indicators Chart
    rules_fig = build_top_rules_chart(records)
    if rules_fig.data:
        st.markdown(
            '<div class="cs-card"><div class="cs-card-title">Most Frequently Triggered Phishing Indicators</div>',
            unsafe_allow_html=True,
        )
        st.plotly_chart(rules_fig, width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    # Recent Scan History Table
    st.markdown('<div class="cs-card"><div class="cs-card-title">Recent Scan Activity</div>', unsafe_allow_html=True)
    recent_df = get_history_dataframe(limit=8)
    display_df = recent_df[["timestamp", "domain", "url", "risk_score", "classification", "triggered_rules_text"]].copy()
    display_df.columns = ["Timestamp", "Domain", "URL", "Risk Score", "Classification", "Triggered Rules"]

    st.dataframe(
        display_df,
        width="stretch",
        hide_index=True,
        column_config={
            "Risk Score": st.column_config.ProgressColumn(
                "Risk Score",
                min_value=0,
                max_value=100,
                format="%d / 100",
            ),
            "URL": st.column_config.TextColumn("URL", width="large"),
        },
    )
    st.markdown("</div>", unsafe_allow_html=True)

    render_disclaimer()


# ---------------------------------------------------------------------------
# Page 2: URL Scanner
# ---------------------------------------------------------------------------

def render_scan_result(result: ScanResult) -> None:
    """Render the detailed phishing analysis report for a scanned URL."""
    cls_key = (
        "low" if result.classification == "Low Risk"
        else "suspicious" if result.classification == "Suspicious"
        else "high"
    )
    badge_text = html.escape(result.classification)
    safe_url = html.escape(result.sanitized_url)
    safe_domain = html.escape(result.domain)

    # Top Summary Banner + Risk Gauge
    col_info, col_gauge = st.columns([1.65, 1], vertical_alignment="center")
    with col_info:
        st.markdown(
            f"""
            <div class="cs-result-banner cs-result-{cls_key} cs-animate">
                <div style="width:100%;">
                    <span class="cs-pill cs-pill-{cls_key}">{badge_text}</span>
                    <div style="font-size:1.35rem;font-weight:800;color:#F8FAFC;margin-top:0.55rem;">
                        Risk Score: {result.risk_score} / 100
                    </div>
                    <div style="font-size:0.84rem;color:#94A3B8;margin:0.25rem 0 0.65rem 0;">
                        Destination host: <strong style="color:#E2E8F0;">{safe_domain}</strong>
                        &nbsp;•&nbsp; Triggered rules: <strong style="color:#E2E8F0;">{len(result.triggered_rules)} / {len(result.rules)}</strong>
                        &nbsp;•&nbsp; {html.escape(result.timestamp)}
                    </div>
                    <div class="cs-mono">{safe_url}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        for warning in result.warnings:
            st.warning(warning, icon="⚠️")

    with col_gauge:
        st.plotly_chart(build_risk_gauge(result.risk_score, result.classification), width="stretch")

    render_disclaimer()

    # URL Anatomy Card
    comp = result.components
    anatomy_items = [
        ("Scheme", str(comp.get("scheme", "—")).upper()),
        ("Hostname", str(comp.get("hostname", "—"))),
        ("Subdomain", str(comp.get("subdomain") or "None")),
        ("Registered Domain", str(comp.get("registered_domain", "—"))),
        ("TLD", str(comp.get("tld") or "N/A (IP / Local)")),
        ("Port", str(comp.get("port") or ("443 (default)" if comp.get("scheme") == "https" else "80 (default)"))),
        ("URL Length", f"{comp.get('length', 0)} chars"),
        ("Query Params", str(comp.get("query_param_count", 0))),
    ]
    tiles_html = "".join(
        f"""
        <div class="cs-anatomy-item">
            <div class="cs-anatomy-label">{html.escape(label)}</div>
            <div class="cs-anatomy-val">{html.escape(val)}</div>
        </div>
        """
        for label, val in anatomy_items
    )
    st.markdown(
        f"""
        <div class="cs-card cs-animate">
            <div class="cs-card-title">🔬 URL Structure Anatomy</div>
            <div class="cs-anatomy-grid">{tiles_html}</div>
            <div style="margin-top:0.75rem;">
                <div class="cs-anatomy-label">Path</div>
                <div class="cs-mono">{html.escape(str(comp.get("path", "/")))}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Triggered Detection Rules
    st.markdown(f"### 🚩 Detection Breakdown ({len(result.triggered_rules)} triggered)")
    if not result.triggered_rules:
        st.success(
            "No phishing heuristic indicators were triggered for this URL. "
            "Remember: always stay cautious with unexpected emails or messages."
        )
    else:
        for rule in sorted(result.triggered_rules, key=lambda r: r.score, reverse=True):
            sev_class = (
                "cs-rule-high" if rule.severity == "High"
                else "cs-rule-medium" if rule.severity == "Medium"
                else "cs-rule-low"
            )
            badge_bg = (
                "rgba(239,68,68,0.18);color:#FCA5A5;" if rule.severity == "High"
                else "rgba(245,158,11,0.18);color:#FCD34D;" if rule.severity == "Medium"
                else "rgba(56,189,248,0.18);color:#7DD3FC;"
            )
            evidence_html = (
                f'<div class="cs-rule-meta">Evidence: {html.escape(rule.evidence)}</div>'
                if rule.evidence else ""
            )
            rec_html = (
                f'<div style="font-size:0.82rem;color:#CBD5E1;margin-top:0.35rem;">'
                f'<strong>Tip:</strong> {html.escape(rule.recommendation)}</div>'
                if rule.recommendation else ""
            )
            st.markdown(
                f"""
                <div class="cs-rule-card {sev_class} cs-animate">
                    <div class="cs-rule-header">
                        <span class="cs-rule-name">{html.escape(rule.name)}
                            <span style="font-size:0.74rem;color:#64748B;font-weight:500;"> • {html.escape(rule.category)}</span>
                        </span>
                        <span class="cs-rule-score" style="background:{badge_bg}">+{rule.score} pts ({html.escape(rule.severity)})</span>
                    </div>
                    <div class="cs-rule-desc">{html.escape(rule.explanation)}</div>
                    {evidence_html}
                    {rec_html}
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Passed Checks (Collapsible)
    if result.passed_rules:
        with st.expander(f"✅ Passed Checks ({len(result.passed_rules)} rules found no issues)"):
            for rule in result.passed_rules:
                st.markdown(
                    f"""
                    <div class="cs-rule-card cs-rule-pass">
                        <div class="cs-rule-header">
                            <span class="cs-rule-name">✓ {html.escape(rule.name)}</span>
                            <span class="cs-rule-score" style="background:rgba(16,185,129,0.15);color:#34D399;">+0 pts</span>
                        </div>
                        <div class="cs-rule-desc">{html.escape(rule.explanation)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


def render_scanner_page() -> None:
    """Render the interactive URL Scanner page."""
    render_hero(
        badge="Static Heuristic Scanner",
        title="URL Threat Scanner",
        subtitle=(
            "Paste any website link below to inspect its structure, detect phishing patterns, "
            "and see an itemized risk score. Submitted URLs are never visited or executed."
        ),
    )

    if "scanner_url_input" not in st.session_state:
        st.session_state["scanner_url_input"] = ""

    # Quick safe test sample buttons
    st.markdown("**Try a safe test example:**")
    sample_cols = st.columns(len(QUICK_SAMPLES))
    for col, sample in zip(sample_cols, QUICK_SAMPLES):
        with col:
            if st.button(sample["label"], key=f"sample_{sample['label']}", width="stretch"):
                st.session_state["scanner_url_input"] = sample["url"]
                st.session_state["trigger_sample_scan"] = True
                st.rerun()

    # Main URL input form
    with st.form("url_scan_form", clear_on_submit=False):
        input_col, btn_col = st.columns([4, 1], vertical_alignment="bottom")
        with input_col:
            url_input = st.text_input(
                "Website URL to Analyze",
                value=st.session_state["scanner_url_input"],
                placeholder="https://example.com/login",
                help="Only http:// and https:// URLs are analyzed. CyberShield never opens the link.",
            )
        with btn_col:
            submitted = st.form_submit_button("🔍 Analyze URL", type="primary", width="stretch")

    auto_scan = st.session_state.pop("trigger_sample_scan", False)
    if submitted or auto_scan:
        st.session_state["scanner_url_input"] = url_input
        try:
            result = analyze_url(url_input)
            save_scan(result)
            st.session_state["last_scan_result"] = result
            st.toast(f"Scan saved: {result.classification} ({result.risk_score}/100)", icon="🛡️")
        except ValueError as err:
            st.session_state["last_scan_result"] = None
            st.error(f"**Invalid URL Input:** {err}")
        except Exception as exc:
            st.session_state["last_scan_result"] = None
            st.error(f"**Unexpected Error:** Could not complete analysis safely ({exc}).")

    # Persist last result on screen across reruns
    last_result = st.session_state.get("last_scan_result")
    if isinstance(last_result, ScanResult):
        render_scan_result(last_result)


# ---------------------------------------------------------------------------
# Page 3: Scan History
# ---------------------------------------------------------------------------

def render_history_page() -> None:
    """Render searchable scan history with CSV export and safe history clearing."""
    render_hero(
        badge="Local SQLite Audit Log",
        title="Scan History & Reports",
        subtitle=(
            "Review previous URL scans, filter by risk classification, export results as CSV, "
            "or clear your local database anytime."
        ),
    )

    stats = get_dashboard_stats()
    if stats["total"] == 0:
        st.info("Your scan history is currently empty. Analyze a URL in the **URL Scanner** to record your first entry.")
        return

    # Filter controls
    f1, f2, f3 = st.columns([2.2, 1.2, 1])
    with f1:
        search_query = st.text_input(
            "Search URL, domain, or rule",
            placeholder="e.g., paypal, bit.ly, IP-Based...",
        )
    with f2:
        class_filter = st.selectbox(
            "Risk Classification",
            ["All", "Low Risk", "Suspicious", "High Risk"],
        )
    with f3:
        csv_bytes = export_history_csv()
        st.markdown("<div style='height:1.72rem;'></div>", unsafe_allow_html=True)
        st.download_button(
            label="📥 Download CSV",
            data=csv_bytes,
            file_name="cybershield_scan_report.csv",
            mime="text/csv",
            type="primary",
            width="stretch",
        )

    df = get_history_dataframe(
        classification_filter=class_filter,
        search_query=search_query,
    )

    st.caption(f"Showing **{len(df)}** of **{stats['total']}** saved scan(s).")

    if df.empty:
        st.warning("No scans match your current search or filter.")
    else:
        display_df = df[
            ["id", "timestamp", "url", "domain", "risk_score", "classification", "triggered_count", "triggered_rules_text"]
        ].copy()
        display_df.columns = [
            "ID", "Timestamp", "URL", "Domain", "Risk Score", "Classification", "Rules Flagged", "Triggered Rules"
        ]
        st.dataframe(
            display_df,
            width="stretch",
            hide_index=True,
            column_config={
                "Risk Score": st.column_config.ProgressColumn(
                    "Risk Score",
                    min_value=0,
                    max_value=100,
                    format="%d / 100",
                ),
                "URL": st.column_config.TextColumn("URL", width="large"),
                "Triggered Rules": st.column_config.TextColumn("Triggered Rules", width="large"),
            },
        )

        # Quick Inspector for an individual saved scan
        with st.expander("🔎 Inspect a Saved Scan Record"):
            selected_id = st.selectbox(
                "Select Scan ID",
                options=df["id"].tolist(),
                format_func=lambda sid: f"Scan #{sid}",
            )
            row = df[df["id"] == selected_id].iloc[0]
            st.markdown(
                f"""
                <div class="cs-card">
                    <div class="cs-mono" style="margin-bottom:0.65rem;">{html.escape(str(row['url']))}</div>
                    <p style="margin:0.2rem 0;color:#CBD5E1;font-size:0.88rem;">
                        <strong>Timestamp:</strong> {html.escape(str(row['timestamp']))} &nbsp;|&nbsp;
                        <strong>Score:</strong> {row['risk_score']} / 100 &nbsp;|&nbsp;
                        <strong>Classification:</strong> {html.escape(str(row['classification']))}
                    </p>
                    <p style="margin:0.2rem 0;color:#94A3B8;font-size:0.86rem;">
                        <strong>Triggered Rules:</strong> {html.escape(str(row['triggered_rules_text']))}
                    </p>
                    <p style="margin:0.2rem 0;color:#64748B;font-size:0.8rem;">
                        Sensitive query parameters redacted: {'Yes' if row['url_redacted'] else 'No'}
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Danger zone: two-step clear scan history confirmation
    st.markdown("---")
    st.markdown("### 🗑️ Manage Stored Data")
    with st.expander("Clear All Scan History"):
        st.warning("This permanently deletes all saved scan records from your local SQLite database.")
        confirm_clear = st.checkbox("Yes, I want to permanently clear all scan history.")
        if st.button("Clear Scan History", disabled=not confirm_clear, type="secondary"):
            deleted = clear_scan_history()
            st.session_state["last_scan_result"] = None
            st.success(f"Cleared {deleted} scan record(s) from history.")
            st.rerun()


# ---------------------------------------------------------------------------
# Page 4: About Project
# ---------------------------------------------------------------------------

def render_about_page() -> None:
    """Render project overview, modular architecture, scoring model, and roadmap."""
    render_hero(
        badge="Project Documentation",
        title="About CyberShield",
        subtitle=(
            "A beginner-friendly, modular Python cybersecurity project built to demonstrate "
            "how phishing URL detection works under the hood using clean software architecture."
        ),
    )

    st.markdown(
        """
        <div class="cs-card">
            <div class="cs-card-title">🏗️ Modular System Architecture</div>
            <p style="color:#94A3B8;font-size:0.9rem;margin-bottom:0.8rem;">
                Detection logic is kept strictly separate from the Streamlit frontend so every
                component is easy to read, test, and upgrade independently.
            </p>
            <div class="cs-arch-row">
                <div class="cs-arch-box">
                    <strong>app.py</strong>
                    <span>Streamlit SOC UI & Charts</span>
                </div>
                <div class="cs-arch-arrow">➔</div>
                <div class="cs-arch-box">
                    <strong>validator.py</strong>
                    <span>Safe Parse & Redaction</span>
                </div>
                <div class="cs-arch-arrow">➔</div>
                <div class="cs-arch-box">
                    <strong>detector.py</strong>
                    <span>9 Heuristic Rules (0–100)</span>
                </div>
                <div class="cs-arch-arrow">➔</div>
                <div class="cs-arch-box">
                    <strong>database.py</strong>
                    <span>SQLite & CSV Export</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown(
            """
            <div class="cs-card">
                <div class="cs-card-title">📊 Risk Classification Scale</div>
                <p style="font-size:0.9rem;color:#CBD5E1;line-height:1.8;">
                    <span class="cs-pill cs-pill-low">0–24 • Low Risk</span><br>
                    Few or no suspicious structural patterns detected.<br><br>
                    <span class="cs-pill cs-pill-suspicious">25–49 • Suspicious</span><br>
                    Notable warning signs (e.g., shortener, raw IP, or combined heuristics). Verify before opening.<br><br>
                    <span class="cs-pill cs-pill-high">50–100 • High Risk</span><br>
                    Multiple strong phishing indicators detected. Do not enter credentials or personal data.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_right:
        st.markdown(
            """
            <div class="cs-card">
                <div class="cs-card-title">🧰 Technology Stack</div>
                <ul style="color:#CBD5E1;font-size:0.9rem;line-height:1.75;padding-left:1.2rem;margin:0;">
                    <li><strong>Python 3</strong> – Core programming language</li>
                    <li><strong>Streamlit</strong> – Interactive web dashboard & navigation</li>
                    <li><strong>urllib.parse</strong> – Safe, offline URL structure parsing</li>
                    <li><strong>re (Regex)</strong> – Pattern, obfuscation & typosquatting detection</li>
                    <li><strong>Pandas & Plotly</strong> – Data handling, CSV reports & dark SOC charts</li>
                    <li><strong>SQLite3</strong> – Persistent local scan history database</li>
                    <li><strong>unittest</strong> – Automated test suite for edge cases</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        """
        <div class="cs-card">
            <div class="cs-card-title">🚀 Future Roadmap (Plug-in Ready Architecture)</div>
            <p style="color:#94A3B8;font-size:0.88rem;margin-bottom:0.5rem;">
                <code>detector.py</code> includes a <code>ThreatIntelProvider</code> interface so future versions can plug in:
            </p>
            <ul style="color:#CBD5E1;font-size:0.9rem;line-height:1.7;padding-left:1.2rem;margin:0;">
                <li><strong>VirusTotal API</strong> – Live multi-engine malware and phishing reputation checks.</li>
                <li><strong>Machine Learning Classifier</strong> – Scikit-learn / XGBoost model trained on labeled phishing datasets.</li>
                <li><strong>Domain Age & WHOIS Analysis</strong> – Flagging freshly registered lookalike domains.</li>
                <li><strong>Threat Intelligence Feeds</strong> – Integration with OpenPhish or PhishTank feeds.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Page 5: Security Information
# ---------------------------------------------------------------------------

def render_security_info_page() -> None:
    """Render beginner-friendly phishing awareness and CyberShield safety guarantees."""
    render_hero(
        badge="Cybersecurity Education",
        title="Security Information & Phishing Guide",
        subtitle=(
            "Learn how attackers disguise malicious links, what each CyberShield rule looks for, "
            "and how to protect your accounts every day."
        ),
    )

    st.markdown(
        """
        <div class="cs-card">
            <div class="cs-card-title">🧩 Anatomy of a Deceptive URL</div>
            <div class="cs-mono" style="font-size:0.92rem;text-align:center;padding:0.9rem;">
                <span style="color:#F87171;">http://</span><span style="color:#FBBF24;">paypal.login.verify</span>.<span style="color:#A78BFA;font-weight:700;">evil-example.xyz</span><span style="color:#38BDF8;">/update-account?id=123</span>
            </div>
            <div class="cs-anatomy-grid" style="margin-top:0.85rem;">
                <div class="cs-anatomy-item">
                    <div class="cs-anatomy-label" style="color:#F87171;">1. Scheme (http://)</div>
                    <div style="font-size:0.8rem;color:#CBD5E1;">Unencrypted connection — traffic can be eavesdropped.</div>
                </div>
                <div class="cs-anatomy-item">
                    <div class="cs-anatomy-label" style="color:#FBBF24;">2. Fake Subdomains</div>
                    <div style="font-size:0.8rem;color:#CBD5E1;">Placed first to trick your eye into trusting a famous brand name.</div>
                </div>
                <div class="cs-anatomy-item">
                    <div class="cs-anatomy-label" style="color:#A78BFA;">3. Real Domain</div>
                    <div style="font-size:0.8rem;color:#CBD5E1;"><strong>Always read right before the first slash!</strong> This is who actually owns the site.</div>
                </div>
                <div class="cs-anatomy-item">
                    <div class="cs-anatomy-label" style="color:#38BDF8;">4. Path & Lure</div>
                    <div style="font-size:0.8rem;color:#CBD5E1;">Urgency words like "update-account" push victims to act fast.</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### 🛡️ The 9 Heuristic Indicators Explained")
    rules_guide = [
        ("1. Missing HTTPS (+15 pts)", "Unencrypted HTTP allows attackers on the same Wi-Fi network to read or tamper with data. Note: HTTPS alone does NOT guarantee safety — attackers also get free SSL certificates."),
        ("2. IP-Based URL (+30 / +35 pts)", "Raw IP addresses (like http://192.168.1.50/login) or obfuscated decimal/hex IPs replace recognizable domain names to evade quick visual checks."),
        ("3. Suspicious '@' Symbol (+35 pts)", "In a URL authority, browsers ignore everything before '@' and visit only the domain after it. Example: https://bank.com@evil.xyz actually opens evil.xyz."),
        ("4. URL Shortening Service (+25 pts)", "Services like bit.ly or tinyurl.com mask the true destination URL, preventing you from inspecting the domain before clicking."),
        ("5. Excessive Subdomains (+15 / +22 pts)", "Stacking 3+ subdomains pushes the true registered domain off narrow mobile screens."),
        ("6. Unusually Long URL (+10 / +18 pts)", "URLs exceeding 75 or 120 characters can bury redirects or suspicious parameters far from view."),
        ("7. Excessive Hyphens (+12 / +18 pts)", "Phrases like 'secure-login-verify-account.com' often use hyphens because the real brand domain is already taken."),
        ("8. Suspicious Keywords & Brand Impersonation (up to +30 pts)", "Flags urgency/credential terms (login, verify, password, otp, urgent) and detects major brand names used on unofficial domains."),
        ("9. Suspicious Domain Patterns (up to +35 pts)", "Detects punycode IDN homographs (xn--), digit typosquatting (paypa1, g00gle), high-abuse TLDs (.xyz, .zip, .tk), non-standard ports, and '//' path redirects."),
    ]
    for title, desc in rules_guide:
        with st.expander(title):
            st.write(desc)

    c_left, c_right = st.columns(2)
    with c_left:
        st.markdown(
            """
            <div class="cs-card">
                <div class="cs-card-title">✅ How CyberShield Protects You</div>
                <ul style="color:#CBD5E1;font-size:0.88rem;line-height:1.7;padding-left:1.2rem;margin:0;">
                    <li><strong>Zero Auto-Visiting:</strong> Never opens, pings, or fetches submitted URLs.</li>
                    <li><strong>No Code Execution:</strong> Treats every URL strictly as inert text.</li>
                    <li><strong>XSS Protection:</strong> Escapes URLs and displays them non-clickable.</li>
                    <li><strong>SQL Injection Safe:</strong> Uses parameterized SQLite queries everywhere.</li>
                    <li><strong>Privacy First:</strong> Automatically redacts sensitive query params (like <code>password=</code> or <code>token=</code>) before saving.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c_right:
        st.markdown(
            """
            <div class="cs-card">
                <div class="cs-card-title">🚨 What To Do If You Get a Suspicious Link</div>
                <ul style="color:#CBD5E1;font-size:0.88rem;line-height:1.7;padding-left:1.2rem;margin:0;">
                    <li>Do <strong>not</strong> click the link or reply to the sender.</li>
                    <li>Open a new browser tab and type the official website address yourself.</li>
                    <li>Check the sender's email address carefully (not just the display name).</li>
                    <li>Report phishing messages to your IT team or email provider.</li>
                    <li>If you already entered a password, change it immediately and enable MFA (2FA).</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    render_disclaimer()


# ---------------------------------------------------------------------------
# Application Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    """Initialize database, apply theme, and route to the active page."""
    init_db()
    load_custom_css()
    page = render_sidebar()

    if page == "Dashboard":
        render_dashboard_page()
    elif page == "URL Scanner":
        render_scanner_page()
    elif page == "Scan History":
        render_history_page()
    elif page == "About Project":
        render_about_page()
    elif page == "Security Information":
        render_security_info_page()


if __name__ == "__main__":
    main()
