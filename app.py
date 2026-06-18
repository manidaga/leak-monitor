"""
LeakMonitor - Domain Leak & Exposure Monitoring Platform
Run with: streamlit run app.py
"""

import streamlit as st
import pandas as pd

from scanners import (
    scan_github,
    scan_urlscan,
    scan_darksearch,
    get_ahmia_search_url,
    scan_hackernews,
    check_email_breach,
)

st.set_page_config(page_title="LeakMonitor", page_icon="🛡️", layout="wide")

# ---------------- Custom styling (dark hacker/SOC theme) ----------------
st.markdown(
    """
    <style>
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap');

        html, body { font-family: 'JetBrains Mono', monospace; }

        .stApp {
            background-color: #060a10;
            background-image:
                linear-gradient(rgba(0, 255, 157, 0.04) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0, 255, 157, 0.04) 1px, transparent 1px);
            background-size: 42px 42px;
        }

        [data-testid="stSidebar"] {
            background-color: #080d14;
            border-right: 1px solid rgba(0, 255, 157, 0.2);
        }

        h1, h2, h3, h4 {
            font-family: 'JetBrains Mono', monospace;
            color: #eafff6 !important;
            letter-spacing: 0.4px;
        }
        h1 { text-shadow: 0 0 16px rgba(0, 255, 157, 0.35); }

        [data-testid="stMetric"] {
            background-color: #0b1118;
            border: 1px solid rgba(0, 255, 157, 0.3);
            border-radius: 8px;
            padding: 16px 20px;
            box-shadow: 0 0 16px rgba(0, 255, 157, 0.08);
        }
        [data-testid="stMetricValue"] { color: #00ff9d !important; text-shadow: 0 0 8px rgba(0,255,157,0.4); }
        [data-testid="stMetricLabel"] { color: #7afcc6 !important; }

        .status-pill {
            display: inline-block;
            padding: 4px 14px;
            border-radius: 14px;
            font-size: 12px;
            font-weight: 700;
            background-color: rgba(0, 255, 157, 0.08);
            color: #00ff9d;
            border: 1px solid #00ff9d;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0%, 100% { box-shadow: 0 0 8px rgba(0,255,157,0.25); }
            50% { box-shadow: 0 0 18px rgba(0,255,157,0.6); }
        }

        .stButton button {
            background-color: #0b1118;
            color: #00ff9d;
            border: 1px solid #00ff9d;
            font-weight: 600;
            border-radius: 6px;
        }
        .stButton button:hover {
            background-color: #00ff9d;
            color: #060a10;
        }

        hr { border-color: rgba(0, 255, 157, 0.15); }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------- Session state ----------------
for key in ["internet_count", "internet_raw_count", "darkweb_count", "hn_count"]:
    if key not in st.session_state:
        st.session_state[key] = 0

# ---------------- Sidebar ----------------
st.sidebar.header("Settings")
domain = st.sidebar.text_input("Target Domain", placeholder="yourdomain.com")

with st.sidebar.expander("GitHub API"):
    github_token = st.text_input("Personal Access Token", type="password", key="gh_token")

with st.sidebar.expander("urlscan.io API"):
    st.caption("Free signup at urlscan.io -> Account -> API Key")
    urlscan_key = st.text_input("API Key", type="password", key="us_key")

st.sidebar.markdown("---")
st.sidebar.caption("Credentials are used only for this session and are never stored.")

# ---------------- Header ----------------
st.markdown('<span class="status-pill">● MONITORING ACTIVE</span>', unsafe_allow_html=True)
st.title("🛡️ LeakMonitor")
st.caption("Domain Leak & Exposure Monitoring Platform")

m1, m2, m3, m4 = st.columns(4)
m1.metric(
    "Internet Crawler Hits",
    st.session_state.internet_count,
    help=f"Raw GitHub hits before filtering: {st.session_state.internet_raw_count}",
)
m2.metric("Dark Web Hits", st.session_state.darkweb_count)
m3.metric("Forum Mentions", st.session_state.hn_count)
m4.metric("Target Domain", domain if domain else "Not set")

st.divider()

tab1, tab2, tab3, tab4 = st.tabs(
    ["🌐 Internet Crawler", "🕸️ Dark Web Search", "💬 Public Forums", "📧 Email Breach Check"]
)


def _render_table(results):
    df = pd.DataFrame(results)
    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Link": st.column_config.LinkColumn("Link", display_text="Open ↗"),
        },
    )


# ===================== TAB 1: Internet Crawler (GitHub + urlscan.io) =====================
with tab1:
    st.subheader("Internet-Wide Exposure Scan")
    st.caption(
        "Scans public GitHub repositories for credential-style key:value pairs, and "
        "urlscan.io's index of scanned web pages (phishing pages, brand impersonation, "
        "exposed pages) for any mention of the target domain."
    )

    if st.button("Run Scan", key="internet_scan"):
        if not domain or not github_token:
            st.warning("Set a target domain and GitHub token in the sidebar first.")
        else:
            with st.spinner("Scanning GitHub..."):
                gh_results, gh_errors, raw_count = scan_github(domain, github_token)

            us_results, us_error = [], None
            if urlscan_key:
                with st.spinner("Scanning urlscan.io..."):
                    us_results, us_error = scan_urlscan(domain, urlscan_key)

            st.session_state.internet_count = len(gh_results) + len(us_results)
            st.session_state.internet_raw_count = raw_count

            for e in gh_errors:
                st.error(e)
            if us_error:
                st.error(us_error)
            if not urlscan_key:
                st.info("Add a urlscan.io API key in the sidebar to also scan scanned web pages, not just GitHub.")

            st.caption(f"GitHub raw hits scanned: {raw_count}  ·  Flagged as genuine: {len(gh_results)}")

            combined = gh_results + us_results
            if combined:
                st.success(f"{len(combined)} potential exposure(s) found across {len(set(r['Source'] for r in combined))} source(s)")
                _render_table(combined)
            elif not gh_errors and not us_error:
                st.info("No matches found.")

# ===================== TAB 2: Dark Web Search (DarkSearch.io) =====================
with tab2:
    st.subheader("Dark Web Index Search")
    st.caption(
        "Live results from DarkSearch.io, an API built specifically for automated "
        "dark-web monitoring. Result links are .onion addresses - open them only "
        "through Tor Browser."
    )

    if st.button("Run Scan", key="darkweb_scan"):
        if not domain:
            st.warning("Set a target domain in the sidebar first.")
        else:
            with st.spinner("Searching DarkSearch.io..."):
                results, error = scan_darksearch(domain)

            st.session_state.darkweb_count = len(results) if results else 0

            if error:
                st.error(error)
            elif results:
                st.success(f"{len(results)} result(s) found")
                _render_table(results)
            else:
                st.info("No matches found.")

    if domain:
        with st.expander("Cross-check on Ahmia (manual, opens in new tab)"):
            st.link_button("Open Ahmia Search", get_ahmia_search_url(domain))

# ===================== TAB 3: Public Forums (Hacker News) =====================
with tab3:
    st.subheader("Public Forum Mentions")
    st.caption("Searches Hacker News stories and comments for mentions of the target domain.")

    if st.button("Run Scan", key="hn_scan"):
        if not domain:
            st.warning("Set a target domain in the sidebar first.")
        else:
            with st.spinner("Searching Hacker News..."):
                results, error = scan_hackernews(domain)

            st.session_state.hn_count = len(results) if results else 0

            if error:
                st.error(error)
            elif results:
                st.success(f"{len(results)} mention(s) found")
                _render_table(results)
            else:
                st.info("No mentions found.")

# ===================== TAB 4: Email Breach Check (XposedOrNot) =====================
with tab4:
    st.subheader("Email Breach Check")
    st.caption(
        "Checks a single email address against XposedOrNot's free breach database - "
        "the same kind of lookup HaveIBeenPwned offers."
    )

    email = st.text_input("Email address", placeholder="someone@example.com", key="breach_email")

    if st.button("Check Email", key="email_check"):
        if not email or "@" not in email:
            st.warning("Enter a valid email address.")
        else:
            with st.spinner("Checking XposedOrNot..."):
                breaches, error = check_email_breach(email)

            if error:
                st.error(error)
            elif breaches:
                st.error(f"⚠ Found in {len(breaches)} breach(es)")
                for b in breaches:
                    st.write(f"- {b}")
            else:
                st.success("✅ Not found in any known breaches.")
