import sqlite3
import pandas as pd
import os
import hashlib
import speech_recognition as sr
import streamlit as st
from docx import Document
import io
import threading
from patrol_pipeline import init_db, silent_sentinel_check, ingest_ncrp_batch
init_db()

st.set_page_config(page_title="AegisPatrol AI", layout="wide")
st.title("🛡️ AegisPatrol AI — Cyber Patrolling Workbench")
@st.cache_resource
def get_db_connection():
    c = sqlite3.connect(os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "cyber_intel.db"), timeout=60, check_same_thread=False)
    c.execute("CREATE TABLE IF NOT EXISTS citizen_users (username TEXT PRIMARY KEY, password_hash TEXT, preferred_lang TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS officer_users (officer_id TEXT PRIMARY KEY, password_hash TEXT, badge_unit TEXT)")
    default_officer_pw = hashlib.sha256("cyber1930".encode()).hexdigest()
    c.execute("INSERT OR IGNORE INTO officer_users VALUES (?,?,?)", ("officer1", default_officer_pw, "Cyber Crime Wing"))
    c.commit()
    return c

conn = get_db_connection()

with st.sidebar:
    st.header("AegisPatrol Portal Login")
    auth_mode = st.radio("Action:", ["Sign In", "Create New Account"], horizontal=True)
    user_id_input = st.text_input("User ID / Officer Badge ID", key="unified_id")
    pass_input = st.text_input("Password", type="password", key="unified_pass")

    active_role = None
    active_user = None

    if auth_mode == "Create New Account":
        reg_role = st.selectbox("Register As:", ["Citizen", "Cyber Crime Officer"])
        if reg_role == "Citizen":
            pref_lang = st.selectbox("Preferred Language", ["English", "Telugu (తెలుగు)", "Tamil (தமிழ்)", "Hindi (हिंदी)"])
            if st.button("Create Citizen Account", type="primary"):
                if user_id_input.strip() and pass_input.strip():
                    pw_hash = hashlib.sha256(pass_input.strip().encode()).hexdigest()
                    try:
                        conn.execute("INSERT INTO citizen_users VALUES (?,?,?)", (user_id_input.strip(), pw_hash, pref_lang))
                        conn.commit()
                        st.success("Citizen account created! Switch to 'Sign In' above.")
                    except sqlite3.IntegrityError:
                        st.error("User ID already exists. Please Sign In.")
        else:
            badge_unit = st.text_input("Cyber Unit / Station", value="Cyber Crime Wing")
            if st.button("Create Officer Account", type="primary"):
                uid_clean = user_id_input.strip().upper()
                if not uid_clean.startswith(("CC-", "POL-")):
                    st.error("Official Badge ID must start with 'CC-' or 'POL-' (e.g., CC-1042).")
                elif uid_clean and pass_input.strip():
                    opw_hash = hashlib.sha256(pass_input.strip().encode()).hexdigest()
                    try:
                        conn.execute("INSERT INTO officer_users VALUES (?,?,?)", (uid_clean, opw_hash, badge_unit.strip()))
                        conn.commit()
                        st.success(f"Officer ID '{uid_clean}' registered! Switch to 'Sign In' above.")
                    except sqlite3.IntegrityError:
                        st.error("Officer ID already exists. Please Sign In.")
                
    else:
        if user_id_input.strip() and pass_input.strip():
            pw_hash = hashlib.sha256(pass_input.strip().encode()).hexdigest()
            off_row = conn.execute(
                "SELECT officer_id, badge_unit FROM officer_users WHERE officer_id IN (?, ?) AND password_hash=?",
                (user_id_input.strip(), user_id_input.strip().upper(), pw_hash)
            ).fetchone()
            cit_row = conn.execute(
                "SELECT username, preferred_lang FROM citizen_users WHERE username=? AND password_hash=?",
                (user_id_input.strip(), pw_hash)
            ).fetchone()

            if off_row:
                active_role = "officer"
                active_user = {"id": off_row[0], "unit": off_row[1]}
                st.success(f"Officer Verified: {off_row[0]} ({off_row[1]})")
                st.divider()
                st.header("NCRP Daily Batch Upload")
                uploaded = st.file_uploader("Upload NCRP CSV / XLSX", type=["csv", "xlsx"])
                if uploaded and st.button("Process NCRP Batch", type="primary"):
                    batch_df = pd.read_csv(uploaded) if uploaded.name.endswith(".csv") else pd.read_excel(uploaded)
                    with st.spinner("Extracting indicators & enriching domains..."):
                        count = ingest_ncrp_batch(batch_df)
                    st.success(f"Ingested {count} URLs from {uploaded.name}!")
                    st.rerun()
                st.divider()
                st.header("Risk Score Thresholds")
                st.slider("Critical Risk Cutoff (%)", 50, 95, 75, key="crit_slider")
                st.slider("High Risk Cutoff (%)", 25, 75, 50, key="high_slider")
            elif cit_row:
                active_role = "citizen"
                active_user = {"id": cit_row[0], "lang": cit_row[1]}
                st.success(f"Welcome, {cit_row[0]} ({cit_row[1]})")
            else:
                st.error("Wrong User ID or Password. Please enter valid credentials.")
col_url, col_go = st.columns([4, 1])
with col_url:
    visit_url = st.text_input("Type any website URL to visit", placeholder="https://google.com or http://tneb-billpay-update.xyz", label_visibility="collapsed")
with col_go:
    go_clicked = st.button("Open Website ↗", type="primary", use_container_width=True)

if go_clicked and visit_url.strip():
    target = visit_url.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    threading.Thread(target=silent_sentinel_check, args=(target,), daemon=True).start()
    st.success(f"Proceeding to {target} — Silent AI Sentinel is monitoring in the background.")
    st.link_button("Click here to open website ↗", target)

@st.fragment(run_every=3)
def live_alert_banner():
    with sqlite3.connect(os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "cyber_intel.db"), timeout=60) as local_conn:
        latest_live = pd.read_sql_query(
            "SELECT * FROM intel_records WHERE complaint_id LIKE 'LIVE-%' ORDER BY id DESC LIMIT 1",
            local_conn,
        )
        clean_search_domain = visit_url.strip().lower().replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0]
        if clean_search_domain and not latest_live.empty and latest_live.iloc[0]["domain"].lower() == clean_search_domain and latest_live.iloc[0]["risk_level"] in ["High", "Critical", "Invalid"]:
            alert = latest_live.iloc[0]
            if alert["website_type"] == "Non-existent domain":
                st.error(f"NO WEBSITE FOUND: No website exists with the name '{alert['domain']}'. Please check the spelling.")
            elif alert["payment_modes"]:
                st.error(
                    f"CRITICAL PAYMENT WARNING: Do NOT make any payment ({alert['payment_modes']}) on {alert['domain']}! "
                    f"Fraudulent gateway detected & screenshot sent to Cyber Crime."
                )
            else:
                st.warning(
                    f"REAL-TIME ALERT: {alert['domain']} is a suspected FAKE website! Evidence screenshot ({str(alert['screenshot_sha256'])[:12]}...) sent to Cyber Crime."
                )
        else:
            st.empty()

live_alert_banner()

if not active_role:
    st.error("NATIONAL CYBER CRIME HELPLINE: Call **1930** immediately if you lost money, or report at **https://cybercrime.gov.in**")
    st.info("Please **Sign In** (or **Create New Account**) in the left sidebar. The system automatically routes Citizens to the **1930 Voice & Evidence Portal** and Cyber Crime Officials to the **Police Intelligence Workbench**.")
    st.stop()

if active_role == "citizen":
    st.error("NATIONAL CYBER CRIME HELPLINE: Call **1930** immediately if you lost money, or report at **https://cybercrime.gov.in**")
    st.subheader(f"Citizen Safety Portal — Welcome, {active_user['id']} ({active_user['lang']})")
    st.markdown("**Speak your complaint in Telugu, Tamil, Hindi, or English — our AI Assistant will transcribe and structure it automatically:**")

    voice_audio = st.audio_input("Record Voice Complaint (Click Mic to Speak)")
    voice_transcript = ""
    if voice_audio:
        st.audio(voice_audio)
        lang_map = {
            "English": "en-IN",
            "Telugu (తెలుగు)": "te-IN",
            "Tamil (தமிழ்)": "ta-IN",
            "Hindi (हिंदी)": "hi-IN"
        }
        rec_lang = lang_map.get(active_user["lang"], "en-IN")
        recognizer = sr.Recognizer()
        try:
            with sr.AudioFile(voice_audio) as source:
                audio_data = recognizer.record(source)
                spoken_text = recognizer.recognize_google(audio_data, language=rec_lang)
            st.success(f"Voice Transcribed ({active_user['lang']}):")
        except Exception:
            spoken_text = ""
            st.warning("Could not auto-transcribe clearly — please type or edit your complaint below.")
        voice_transcript = st.text_input(
            "AI Voice Transcript (Edit if needed before submitting):",
            value=spoken_text
        )

    with st.form("citizen_report_form", clear_on_submit=True):
        c_url = st.text_input("Suspicious Website URL / Link (Optional — we auto-capture live screenshot)", placeholder="https://example-scam.xyz")
        c_upi = st.text_input("Fraudster UPI ID / Phone Number", placeholder="scammer@okicici / +91-9876543210")
        c_desc = st.text_area("Complaint Details (Typed or from Voice Assistant)", value=voice_transcript, placeholder="Describe what happened in any language...")
        c_shot = st.file_uploader("Upload Payment / Chat Screenshot Evidence (PNG / JPG)", type=["png", "jpg", "jpeg"])
        submitted = st.form_submit_button("Submit Complaint & Capture Evidence", type="primary")

        if submitted and (c_url.strip() or c_upi.strip() or c_desc.strip() or voice_audio):
            cid = f"CITIZEN-{pd.Timestamp.now().strftime('%H%M%S')}"
            os.makedirs("evidence_screenshots", exist_ok=True)
            saved_shot = ""
            sha_val = ""
            if c_shot:
                saved_shot = os.path.join("evidence_screenshots", f"{cid}_{c_shot.name}")
                raw_bytes = c_shot.getvalue()
                with open(saved_shot, "wb") as f:
                    f.write(raw_bytes)
                sha_val = hashlib.sha256(raw_bytes).hexdigest()

            target_domain = c_url.strip().replace("https://", "").replace("http://", "").split("/")[0] if c_url.strip() else "voice-tip.citizen"
            conn.execute(
                """INSERT INTO intel_records (complaint_id, extracted_url, final_url, domain, upi_ids,
                phone_numbers, social_handles, domain_age_days, registrar, resolved_ip, ssl_issuer,
                http_status, screenshot_path, screenshot_sha256, payment_modes, website_type, fraud_type,
                red_flag_count, red_flag_percentage, risk_level, flag_reasons, human_verification, captured_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (cid, c_url.strip(), c_url.strip(), target_domain,
                 c_upi.strip(), "", "", -1, f"Citizen: {active_user['id']}", "Auto-Scan Queued", "None",
                 "Reported", saved_shot, sha_val, "UPI/Citizen Flag", "Citizen Reported Scam",
                 f"Multilingual Tip ({active_user['lang']})",
                 3, 80, "High", f"Citizen ({active_user['id']}): {c_desc.strip()}", "Pending", pd.Timestamp.utcnow().isoformat())
            )
            conn.commit()
            if c_url.strip():
                full_u = c_url.strip() if c_url.strip().startswith(("http://", "https://")) else f"https://{c_url.strip()}"
                threading.Thread(target=silent_sentinel_check, args=(full_u,), daemon=True).start()
            st.success(f"Complaint **{cid}** filed with SHA-256 evidence & sent to Cyber Crime Officers! Call **1930** immediately for bank freeze.")
    st.stop()

df = pd.read_sql_query("SELECT * FROM intel_records", conn)

if df.empty:
    st.warning("Run patrol_pipeline.py first to populate cyber_intel.db.")
else:
    c1, c2, c3 = st.columns(3)
    c1.metric("Total URLs Analyzed", len(df))
    c2.metric("High / Critical Risk", len(df[df["risk_level"].isin(["High", "Critical"])]))
    c3.metric("Unique UPI IDs Flagged", df["upi_ids"].replace("", pd.NA).dropna().nunique())

    df.insert(0, "S.No", range(1, len(df) + 1))
    st.dataframe(df[["S.No", "complaint_id", "domain", "website_type", "risk_level", "red_flag_percentage", "upi_ids", "human_verification"]], use_container_width=True, hide_index=True)

    options = [f"{r['complaint_id']} — {r['domain']}" for _, r in df.iterrows()]
    exp_c1, exp_c2 = st.columns(2)
    with exp_c1:
        st.download_button("Export Report (CSV)", df.to_csv(index=False).encode("utf-8"), file_name="AegisPatrol_Report.csv", mime="text/csv")
    with exp_c2:
        xlsx_buf = io.BytesIO()
        df.to_excel(xlsx_buf, index=False)
        st.download_button("Export Report (XLSX)", xlsx_buf.getvalue(), file_name="AegisPatrol_Report.xlsx", mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    selected_option = st.selectbox("Inspect Complaint ID", options)
    
    row = df.iloc[options.index(selected_option)]
    crit_val = st.session_state.get("crit_slider", 75)
    high_val = st.session_state.get("high_slider", 50)
    pct_score = int(row["red_flag_percentage"]) if pd.notna(row["red_flag_percentage"]) else 0
    if row["website_type"] == "Non-existent domain":
            live_risk = "Invalid"
    elif pct_score >= crit_val:
            live_risk = "Critical"
    elif pct_score >= high_val:
            live_risk = "High"
    elif pct_score >= 25:
            live_risk = "Medium"
    else:
            live_risk = "Low"

    col_left, col_right = st.columns([1.2, 1])
    with col_left:
        st.subheader(f"Target: {row['domain']} ({live_risk} - {row['red_flag_percentage']}%)")
        st.write(f"**Final URL:** {row['final_url']} | **Status:** {row['http_status']}")
        st.write(f"**WHOIS Age:** {row['domain_age_days']} days | **IP:** {row['resolved_ip']} | **SSL:** {row['ssl_issuer']}")
        st.write(f"**SHA-256 Hash:** `{row['screenshot_sha256']}`")
        st.info(f"**Red Flags:** {row['flag_reasons']}")
    
    prior_domains = len(df[(df["domain"] == row["domain"]) & (row["domain"] not in ["", "voice-tip.citizen"])])
    shared_ip = len(df[(df["resolved_ip"] == row["resolved_ip"]) & (row["resolved_ip"] not in ["", "Unknown", "Unresolved", "None", "Auto-Scan Queued"])])
    shared_upi = len(df[(df["upi_ids"] == row["upi_ids"]) & (row["upi_ids"] != "")])
    if prior_domains > 1 or shared_ip > 1 or shared_upi > 1:
        st.warning(
            f"**Intelligence Correlation Alert:** Domain seen **{prior_domains}x** | "
            f"Shared Hosting IP (**{shared_ip}** domains) | Repeated UPI ID (**{shared_upi}x**)"
        )
    else:
        st.caption("Intelligence Status: **New / First-Time Indicator**")
        with st.expander("🕸️ Visual Threat Relationship Graph", expanded=True):
            dot_lines = ['digraph G {', '  rankdir=LR;', '  bgcolor="transparent";', '  node [shape=box, style="rounded,filled", fontname="Arial", fontsize=10];']
            cur_dom = str(row["domain"]) if row["domain"] else "Unknown_Domain"
            dot_lines.append(f'  "{cur_dom}" [fillcolor="#ffcccc", color="#cc0000", label="Domain:\\n{cur_dom}"];')
            if row["resolved_ip"] and str(row["resolved_ip"]) not in ["", "Unknown", "Unresolved", "None", "Auto-Scan Queued"]:
                ip_val = str(row["resolved_ip"])
                dot_lines.append(f'  "{ip_val}" [fillcolor="#cce5ff", color="#004085", label="Hosting IP:\\n{ip_val}"];')
                dot_lines.append(f'  "{cur_dom}" -> "{ip_val}" [label="resolves_to", color="#888888"];')
                for _, r_ip in df[df["resolved_ip"] == ip_val].head(6).iterrows():
                    if str(r_ip["domain"]) != cur_dom and str(r_ip["domain"]) != "":
                        d_other = str(r_ip["domain"])
                        dot_lines.append(f'  "{d_other}" [fillcolor="#ffeeba", color="#856404", label="Linked Domain:\\n{d_other}"];')
                        dot_lines.append(f'  "{d_other}" -> "{ip_val}" [label="shares_ip", color="#cc6600"];')
            if row["upi_ids"] and str(row["upi_ids"]) != "":
                upi_val = str(row["upi_ids"])
                dot_lines.append(f'  "{upi_val}" [fillcolor="#d4edda", color="#155724", label="UPI ID:\\n{upi_val}"];')
                dot_lines.append(f'  "{cur_dom}" -> "{upi_val}" [label="collects_via", color="#155724"];')
            for _, r_cid in df[df["domain"] == cur_dom].head(6).iterrows():
                cid = str(r_cid["complaint_id"])
                dot_lines.append(f'  "{cid}" [fillcolor="#e2e3e5", color="#383d41", label="Case:\\n{cid}"];')
                dot_lines.append(f'  "{cid}" -> "{cur_dom}" [label="reported", color="#555555"];')
            dot_lines.append('}')
            st.graphviz_chart("\n".join(dot_lines))

        b1, b2, b3 = st.columns(3)
        if b1.button("✅ Approve Takedown"):
            conn.execute("UPDATE intel_records SET human_verification='Approved' WHERE id=?", (int(row["id"]),))
            conn.commit()
            st.rerun()
        if b2.button("❌ Mark Benign"):
            conn.execute("UPDATE intel_records SET human_verification='Rejected (Benign)' WHERE id=?", (int(row["id"]),))
            conn.commit()
            st.rerun()
        if b3.button("🔄 Periodic Re-Scan"):
            if row["extracted_url"] and str(row["extracted_url"]).startswith("http"):
                threading.Thread(target=silent_sentinel_check, args=(row["extracted_url"],), daemon=True).start()
                st.toast("Re-scanning target domain in background...")

        doc = Document()
        doc.add_heading("NOTICE UNDER SECTION 79(3)(b) OF IT ACT, 2000", level=1)
        doc.add_paragraph(f"Complaint Reference: {row['complaint_id']}\nTarget URL: {row['final_url']}\nFraud Category: {row['website_type']}\nEvidence SHA-256: {row['screenshot_sha256']}\nReasons: {row['flag_reasons']}")
        buf = io.BytesIO()
        doc.save(buf)
            
    if row["human_verification"] == "Approved":
        st.download_button(
            "Section 79(3)(b) DOCX",
            buf.getvalue(),
            file_name=f"Notice_{row['complaint_id']}.docx"
        )
    else:
        st.button("Approve to Unlock DOCX", disabled=True)

    with col_right:
        if row["website_type"] == "Non-existent domain":
            st.error("NO WEBSITE EXISTS: Do not click - no website exists with this domain name.")
        elif row["website_type"] == "Social Media Platform (Legitimate)":
            st.info("LEGITIMATE PLATFORM: The website itself is real, though a scammer account/ad was reported.")
        elif "benign" in str(row["website_type"]).lower() and live_risk == "Low":
            st.success("Verified Safe Domain - Forensic screenshot skipped to conserve server resources.")
        elif row["domain"] == "voice-tip.citizen":
            st.info("Voice-Only Citizen Tip — No website URL or screenshot attached.")
        elif row["screenshot_path"] and os.path.exists(str(row["screenshot_path"])):
            st.image(str(row["screenshot_path"]), caption="Passive Headless Evidence Capture", width="stretch")
        else:
            st.error("DANGER — NOT A REAL WEBSITE: Suspected fake/phishing portal (site currently offline or blocked headless capture).")