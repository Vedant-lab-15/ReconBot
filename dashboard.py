"""
ReconBot Streamlit Web Dashboard.
Run with: streamlit run dashboard.py
"""

import asyncio
import json
import sys
from pathlib import Path

# Ensure reconbot package is importable
sys.path.insert(0, str(Path(__file__).parent))

import streamlit as st
import pandas as pd

st.set_page_config(
    page_title="ReconBot Dashboard",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Styles ---
st.markdown("""
<style>
  .stApp { background-color: #0d1117; color: #c9d1d9; }
  .metric-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }
  .risk-critical { color: #ef4444; font-weight: bold; }
  .risk-high     { color: #f97316; font-weight: bold; }
  .risk-medium   { color: #eab308; font-weight: bold; }
  .risk-low      { color: #3b82f6; font-weight: bold; }
</style>
""", unsafe_allow_html=True)


def run_scan_sync(domain: str, skip_github: bool, skip_llm: bool, pdf: bool):
    """Run async scan from sync Streamlit context."""
    from reconbot.main import scan
    return asyncio.run(scan(domain, pdf=pdf, skip_github=skip_github, skip_llm=skip_llm))


def load_scan_history():
    """Load scan history from SQLite."""
    from reconbot.core.database import Database
    async def _get():
        db = Database()
        await db.init()
        return await db.list_scans(limit=50)
    return asyncio.run(_get())


def risk_color(label: str) -> str:
    colors = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#3b82f6", "info": "#6b7280"}
    return colors.get(label, "#6b7280")


# --- Sidebar ---
with st.sidebar:
    st.image("https://img.shields.io/badge/ReconBot-v1.0-blue?style=for-the-badge", use_column_width=True)
    st.title("🔍 ReconBot")
    st.caption("Passive Reconnaissance Framework")
    st.divider()

    page = st.radio("Navigation", ["New Scan", "Scan History", "About"], label_visibility="collapsed")

# --- New Scan Page ---
if page == "New Scan":
    st.title("New Reconnaissance Scan")

    col1, col2 = st.columns([3, 1])
    with col1:
        domain = st.text_input("Target Domain", placeholder="example.com", help="Enter a bare domain, no https://")
    with col2:
        st.write("")
        st.write("")

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        skip_github = st.checkbox("Skip GitHub Dorking", value=False)
    with col_b:
        skip_llm = st.checkbox("Skip LLM Summary", value=False)
    with col_c:
        pdf_export = st.checkbox("Export PDF", value=False)

    if st.button("🚀 Start Scan", type="primary", use_container_width=True):
        if not domain or domain.startswith("http") or "/" in domain:
            st.error("Please enter a valid bare domain (e.g. example.com)")
        else:
            with st.spinner(f"Scanning {domain}... This may take 1-3 minutes."):
                try:
                    result = run_scan_sync(domain, skip_github, skip_llm, pdf_export)
                    st.session_state["last_result"] = result
                    st.success(f"Scan complete! Risk Score: {result.risk_score}/100 ({result.risk_label.upper()})")
                except Exception as e:
                    st.error(f"Scan failed: {e}")

    # Display results
    if "last_result" in st.session_state:
        result = st.session_state["last_result"]

        st.divider()
        st.subheader(f"Results for {result.domain}")

        # Metrics row
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Risk Score", f"{result.risk_score}/100")
        m2.metric("Subdomains", result.subdomains.total if result.subdomains else 0)
        m3.metric("Findings", len(result.all_findings))
        m4.metric("Breaches", len(result.breaches.breaches) if result.breaches else 0)
        m5.metric("GitHub Leaks", len(result.github_dorks.leaks) if result.github_dorks else 0)

        # Executive summary
        if result.executive_summary:
            with st.expander("Executive Summary", expanded=True):
                st.write(result.executive_summary)

        # Findings table
        if result.all_findings:
            st.subheader("Findings")
            findings_data = [
                {
                    "Risk": f.risk.value.upper(),
                    "Title": f.title,
                    "Source": f.source,
                    "Recommendation": f.recommendation[:80] + "..." if len(f.recommendation) > 80 else f.recommendation,
                }
                for f in result.all_findings
            ]
            df = pd.DataFrame(findings_data)
            st.dataframe(df, use_container_width=True, hide_index=True)

        # Subdomains
        if result.subdomains and result.subdomains.subdomains:
            with st.expander(f"Subdomains ({result.subdomains.total})"):
                sub_data = [
                    {"Subdomain": s.name, "IPs": ", ".join(s.ips), "CNAME": s.cname or "", "Ports": str(s.open_ports)}
                    for s in result.subdomains.subdomains
                ]
                st.dataframe(pd.DataFrame(sub_data), use_container_width=True, hide_index=True)

        # Report links
        output_dir = Path("scans") / result.domain
        html_files = list(output_dir.glob("*.html")) if output_dir.exists() else []
        if html_files:
            latest = sorted(html_files)[-1]
            with open(latest, "rb") as f:
                st.download_button(
                    "📄 Download HTML Report",
                    data=f.read(),
                    file_name=latest.name,
                    mime="text/html",
                )

# --- Scan History Page ---
elif page == "Scan History":
    st.title("Scan History")

    try:
        scans = load_scan_history()
        if not scans:
            st.info("No scans yet. Run your first scan!")
        else:
            df = pd.DataFrame(scans)
            df["started_at"] = pd.to_datetime(df["started_at"]).dt.strftime("%Y-%m-%d %H:%M")
            st.dataframe(
                df[["scan_id", "domain", "started_at", "risk_score", "risk_label"]],
                use_container_width=True,
                hide_index=True,
            )
    except Exception as e:
        st.error(f"Could not load history: {e}")

# --- About Page ---
elif page == "About":
    st.title("About ReconBot")
    st.markdown("""
    **ReconBot** is a modular, automated passive reconnaissance framework.

    ### Modules
    | Module | Description |
    |--------|-------------|
    | WHOIS | Domain registration, expiry, registrar |
    | DNS | A/MX/NS/TXT/SPF/DMARC + zone transfer check |
    | Subdomains | crt.sh, HackerTarget, SecurityTrails, VirusTotal, DNS brute |
    | OSINT | Hunter.io emails, Shodan, VirusTotal reputation |
    | Breaches | HaveIBeenPwned domain search |
    | GitHub Dorking | Exposed secrets in public repos |
    | LLM Summary | Groq-powered executive summary |

    ### API Keys
    Set in `.env` file — see `.env.example` for all options.

    ### CLI Usage
    ```bash
    reconbot scan example.com
    reconbot scan example.com --pdf --skip-github
    reconbot multi domains.txt
    reconbot history
    ```
    """)
