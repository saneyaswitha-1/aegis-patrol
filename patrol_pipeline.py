import os
import re
import json
import ssl
import socket
import hashlib
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse
import pandas as pd
import whois
import dns.resolver
import ollama
import requests

N8N_WEBHOOK_URL = "http://localhost:5678/webhook/aegis-alert"

def trigger_n8n_alert(payload: dict):
    try:
        requests.post(N8N_WEBHOOK_URL, json=payload, timeout=3)
    except Exception:
        pass
from playwright.sync_api import sync_playwright

DB_PATH = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),  "cyber_intel.db")
EVIDENCE_DIR = "evidence_screenshots"
OLLAMA_MODEL = "llama3.2:3b"

os.makedirs(EVIDENCE_DIR, exist_ok=True)

def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=60, check_same_thread=False)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS intel_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id TEXT,
            extracted_url TEXT,
            final_url TEXT,
            domain TEXT,
            upi_ids TEXT,
            phone_numbers TEXT,
            social_handles TEXT,
            domain_age_days INTEGER,
            registrar TEXT,
            resolved_ip TEXT,
            ssl_issuer TEXT,
            http_status TEXT,
            screenshot_path TEXT,
            screenshot_sha256 TEXT,
            payment_modes TEXT,
            website_type TEXT,
            fraud_type TEXT,
            red_flag_count INTEGER,
            red_flag_percentage REAL,
            risk_level TEXT,
            flag_reasons TEXT,
            human_verification TEXT DEFAULT 'Pending',
            captured_at TEXT
        )
    """)
    conn.commit()
    return conn
def extract_indicators_regex(text: str) -> dict:
    urls = re.findall(r"https?://[^\s,]+", text)
    upis = re.findall(r"[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}(?![.\-])", text)
    emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)
    upis = [u for u in upis if u not in emails]
    phones = re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}", text)
    handles = re.findall(r"(?:@|t\.me/|wa\.me/|instagram\.com/|facebook\.com/)[a-zA-Z0-9._\-]+", text)
    return {
        "urls": list(set(urls)),
        "upis": list(set(upis)),
        "emails": list(set(emails)),
        "phones": list(set(phones)),
        "handles": list(set(handles)),
    }

def classify_with_local_llm(narrative: str, url: str) -> dict:
    domain = urlparse(url).netloc.lower()
    if domain.endswith((".gov.in", ".nic.in")):
        return {"website_type": "Benign/legitimate website", "fraud_type": "None (Official Portal)", "suspicious_claims": "Verified official government domain."}
    SOCIAL_PLATFORMS = ("instagram.com", "facebook.com", "t.me", "telegram.me", "wa.me", "whatsapp.com", "youtube.com", "x.com", "twitter.com")
    if any(domain == s or domain.endswith("." + s) for s in SOCIAL_PLATFORMS):
        return {
            "website_type": "Social Media Platform (Legitimate)",
            "fraud_type": "Malicious account / ad redirect",
            "suspicious_claims": "Legitimate social platform used as a redirect channel",
        }
    prompt = f"""
    You are a Cyber Crime Intelligence Analyst. Analyze this NCRP complaint and URL.
    Complaint: "{narrative}"
    URL: "{url}"
    
    Return ONLY valid JSON with these exact keys:
    - "website_type": one of ["Phishing website", "Fake government website", "Fake banking/financial website", "Fake investment/trading website", "Fake loan website", "Fake job/recruitment website", "Fake e-commerce/shopping website", "Benign/legitimate website", "Other cyber-fraud website"]
    - "fraud_type": short fraud category string
    - "suspicious_claims": brief 1-sentence reason why this looks fraudulent or benign
    """
    try:
        response = ollama.chat(
            model=OLLAMA_MODEL,
            messages=[{"role": "user", "content": prompt}],
            format="json"
        )
        return json.loads(response["message"]["content"])
    except Exception as e:
        return {
            "website_type": "Suspicious website - category undetermined",
            "fraud_type": "Unclassified",
            "suspicious_claims": f"LLM fallback: {str(e)}"
        }

def collect_domain_intel(domain: str) -> dict:
    intel = {"age_days": -1, "registrar": "Unknown", "ip": "Unknown", "ssl_issuer": "None"}
    try:
        w = whois.whois(domain)
        intel["registrar"] = str(w.registrar or "Unknown")
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            intel["age_days"] = (datetime.now() - creation.replace(tzinfo=None)).days
    except Exception:
        pass

    try:
        answers = dns.resolver.resolve(domain, "A")
        intel["ip"] = answers[0].to_text()
    except Exception:
        pass

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(4.0)
            s.connect((domain, 443))
            cert = s.getpeercert()
            issuer = dict(x[0] for x in cert["issuer"])
            intel["ssl_issuer"] = issuer.get("organizationName", "Unknown")
    except Exception:
        pass

    return intel
def capture_passive_evidence(url: str, complaint_id: str) -> dict:
    result = {
        "final_url": url,
        "http_status": "Failed / Unreachable",
        "screenshot_path": "",
        "sha256": "",
        "payment_modes": []
    }
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    img_path = os.path.join(EVIDENCE_DIR, f"{complaint_id}_{timestamp}.png")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            response = page.goto(url, timeout=10000, wait_until="domcontentloaded")
            result["final_url"] = page.url
            result["http_status"] = str(response.status) if response else "No Response"

            page.screenshot(path=img_path, full_page=True)
            result["screenshot_path"] = img_path

            with open(img_path, "rb") as f:
                result["sha256"] = hashlib.sha256(f.read()).hexdigest()

            body_text = page.inner_text("body").lower()
            for keyword, label in [
                ("upi", "UPI"), ("qr", "QR Code"), ("razorpay", "Payment Gateway"),
                ("usdt", "Cryptocurrency"), ("neft", "Bank Transfer"), ("card", "Debit/Credit Card")
            ]:
                if keyword in body_text:
                    result["payment_modes"].append(label)

            browser.close()
    except Exception as e:
        result["http_status"] = f"Error: {type(e).__name__}"

    return result

def compute_risk_score(domain_intel: dict, evidence: dict, indicators: dict, llm_res: dict, conn) -> tuple:
    score = 0
    max_score = 100
    reasons = []

    if llm_res["website_type"] == "Benign/legitimate website":
        return 0, 0.0, "Low", ["Classified as legitimate/benign portal"]

    if 0 <= domain_intel["age_days"] < 60:
        score += 25
        reasons.append(f"Newly registered domain ({domain_intel['age_days']} days old)")
    elif domain_intel["age_days"] == -1:
        score += 15
        reasons.append("WHOIS registration details hidden or unavailable")

    if indicators["upis"]:
        score += 25
        reasons.append(f"Direct UPI identifiers extracted: {', '.join(indicators['upis'])}")
        cur = conn.cursor()
        for upi in indicators["upis"]:
            cur.execute("SELECT COUNT(*) FROM intel_records WHERE upi_ids LIKE ?", (f"%{upi}%",))
            if cur.fetchone()[0] > 0:
                score += 20
                reasons.append(f"Cross-case correlation: UPI {upi} reported in earlier complaints")

    if evidence["payment_modes"]:
        score += 15
        reasons.append(f"Payment modes detected on page: {', '.join(evidence['payment_modes'])}")

    if "gov.in" not in evidence["final_url"] and any(k in evidence["final_url"] for k in ["mudra", "epfo", "tneb", "sbi"]):
        score += 25
        reasons.append("Institutional/Government impersonation keyword in non-official domain")

    score = min(score, max_score)
    risk_level = "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"
    return len(reasons), float(score), risk_level, reasons

def run_pipeline(csv_path: str):
    conn = init_db()
    df = pd.read_csv(csv_path)

    for _, row in df.iterrows():
        cid = row["Complaint_ID"]
        narrative = f"{row['Suspect_Details']} | {row['Crime_Additional_Information']}"
        indicators = extract_indicators_regex(narrative)

        for url in indicators["urls"]:
            domain = urlparse(url).netloc.replace("www.", "")
            print(f"[*] Processing {cid} -> {domain}")

            domain_intel = collect_domain_intel(domain)
            evidence = capture_passive_evidence(url, cid)
            llm_res = classify_with_local_llm(narrative, url)
            flag_count, risk_pct, risk_level, reasons = compute_risk_score(
                domain_intel, evidence, indicators, llm_res, conn
            )
            conn.execute("""
                INSERT INTO intel_records (
                    complaint_id, extracted_url, final_url, domain, upi_ids, phone_numbers,
                    social_handles, domain_age_days, registrar, resolved_ip, ssl_issuer,
                    http_status, screenshot_path, screenshot_sha256, payment_modes,
                    website_type, fraud_type, red_flag_count, red_flag_percentage,
                    risk_level, flag_reasons, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cid, url, evidence["final_url"], domain,
                ", ".join(indicators["upis"]), ", ".join(indicators["phones"]),
                ", ".join(indicators["handles"]), domain_intel["age_days"],
                domain_intel["registrar"], domain_intel["ip"], domain_intel["ssl_issuer"],
                evidence["http_status"], evidence["screenshot_path"], evidence["sha256"],
                ", ".join(evidence["payment_modes"]), llm_res["website_type"],
                llm_res["fraud_type"], flag_count, risk_pct, risk_level,
                " | ".join(reasons), datetime.now(timezone.utc).isoformat()
            ))
            conn.commit()

    print("[+] Batch completed. Data stored in cyber_intel.db")

def silent_sentinel_check(url: str):
    conn = init_db()
    domain = urlparse(url).netloc.replace("www.", "")
    live_cid = f"LIVE-{datetime.now().strftime('%H%M%S')}"
    try:
        socket.gethostbyname(domain.split(":")[0])
    except socket.gaierror:
        conn.execute(
            """
            INSERT INTO intel_records (
                complaint_id, extracted_url, final_url, domain, upi_ids, phone_numbers,
                social_handles, domain_age_days, registrar, resolved_ip, ssl_issuer,
                http_status, screenshot_path, screenshot_sha256, payment_modes,
                website_type, fraud_type, red_flag_count, red_flag_percentage,
                risk_level, flag_reasons, captured_at
            ) VALUES (?, ?, ?, ?, '', '', '', -1, 'None', 'Unresolved', 'None',
                      'DNS_NXDOMAIN', '', '', '', 'Non-existent domain', 'None',
                      0, 0.0, 'Invalid', 'No website exists with this domain name', ?)
            """,
            (live_cid, url, url, domain, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
        conn.close()
        return

    domain_intel = collect_domain_intel(domain)
    llm_res = classify_with_local_llm(f"User visited {url}", url)

    if not domain.startswith("localhost") and (llm_res["website_type"] == "Benign/legitimate website" or domain_intel["age_days"] > 365):
        conn.close()
        return

    evidence = capture_passive_evidence(url, live_cid)
    empty_ind = {"urls": [url], "upis": [], "phones": [], "handles": []}
    flag_count, risk_pct, risk_level, reasons = compute_risk_score(
        domain_intel, evidence, empty_ind, llm_res, conn
    )
    conn.execute(
        """
        INSERT INTO intel_records (
            complaint_id, extracted_url, final_url, domain, upi_ids, phone_numbers,
            social_handles, domain_age_days, registrar, resolved_ip, ssl_issuer,
            http_status, screenshot_path, screenshot_sha256, payment_modes,
            website_type, fraud_type, red_flag_count, red_flag_percentage,
            risk_level, flag_reasons, captured_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            live_cid, url, evidence["final_url"], domain, "", "", "",
            domain_intel["age_days"], domain_intel["registrar"], domain_intel["ip"],
            domain_intel["ssl_issuer"], evidence["http_status"], evidence["screenshot_path"],
            evidence["sha256"], ", ".join(evidence["payment_modes"]),
            llm_res["website_type"], llm_res["fraud_type"], flag_count, risk_pct,
            risk_level, " | ".join(reasons), datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    conn.close()

    alert_type = "PAYMENT_WARNING" if evidence["payment_modes"] else "FAKE_SITE_ALERT"
    trigger_n8n_alert({
        "alert_type": alert_type,
        "complaint_id": live_cid,
        "domain": domain,
        "final_url": evidence["final_url"],
        "payment_modes": evidence["payment_modes"],
        "sha256": evidence["sha256"],
        "screenshot_path": evidence["screenshot_path"],
    })

def ingest_ncrp_batch(df_batch):
    conn = init_db()
    processed = 0
    for idx, r in df_batch.iterrows():
        cid = str(r.get("complaint_id") or r.get("Complaint ID") or f"NCRP-BATCH-{idx+1}")
        text = f"{r.get('Crime Additional Information', '')} {r.get('suspect_details', '')} {r.get('description', '')}"
        ind = extract_indicators_regex(text)
        for url in ind["urls"]:
            domain = urlparse(url).netloc.replace("www.", "")
            intel = collect_domain_intel(domain)
            llm_res = classify_with_local_llm(text, url)
            ev = capture_passive_evidence(url, cid)
            fc, rp, rl, reasons = compute_risk_score(intel, ev, ind, llm_res, conn)
            conn.execute(
                """INSERT INTO intel_records (complaint_id, extracted_url, final_url, domain, upi_ids,
                phone_numbers, social_handles, domain_age_days, registrar, resolved_ip, ssl_issuer,
                http_status, screenshot_path, screenshot_sha256, payment_modes, website_type, fraud_type,
                red_flag_count, red_flag_percentage, risk_level, flag_reasons, captured_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (cid, url, ev["final_url"], domain, ", ".join(ind["upis"]), ", ".join(ind["phones"]),
                 ", ".join(ind["handles"]), intel["age_days"], intel["registrar"], intel["ip"],
                 intel["ssl_issuer"], ev["http_status"], ev["screenshot_path"], ev["sha256"],
                 ", ".join(ev["payment_modes"]), llm_res["website_type"], llm_res["fraud_type"],
                 fc, rp, rl, " | ".join(reasons), datetime.now(timezone.utc).isoformat())
            )
            processed += 1
    conn.commit()
    conn.close()
    return processed

