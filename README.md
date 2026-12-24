# 🛡️ AegisPatrol AI — Autonomous Agentic AI for Cyber Patrolling & Digital Intelligence
**Built for Tamil Nadu Police Hackathon 2026**

AegisPatrol AI is an end-to-end, privacy-first Agentic AI Cyber Patrolling and Digital Intelligence platform designed for Cyber Crime Wing and NCRP (1930) operations.

## 🚀 Key Implemented Capabilities
- **Dual-Portal Role-Based Architecture (`dashboard.py`):** Separates the public **Citizen Safety Portal** from the badge-authenticated **Cyber Crime Officer Workbench**.
- **Multilingual Voice & Pre-Payment Shield:** Supports Tamil (`ta-IN`), Telugu (`te-IN`), Hindi (`hi-IN`), and English (`en-IN`) speech-to-complaint filing, live URL verification, and real-time browser payment interception (`webhook_server.py`).
- **Autonomous Passive Forensics (`patrol_pipeline.py`):** Extracts DNS A-records, WHOIS registrar/domain age, SSL/TLS certificates, redirect chains, UPI IDs, and phone numbers without alerting threat actors.
- **Tamper-Evident Chain of Custody:** Captures live phishing portal screenshots via headless Playwright and seals all citizen/system evidence with **SHA-256 cryptographic hashes**.
- **100% On-Premise Local AI (Ollama):** Classifies scam taxonomies and generates explainable red-flag rationales locally with zero cloud data leakage.
- **Campaign Correlation & Visual Threat Graph:** Maps connections across Case IDs, repeat scam domains, shared hosting IPs, and UPI IDs using an interactive Graphviz network diagram.
- **Human-in-the-Loop Section 79(3)(b) Legal Guardrail:** Requires mandatory officer verification before unlocking and generating court-ready **IT Act Section 79(3)(b)** takedown notices in DOCX format.

## ⚡ Quick Start
```bash
pip install -r requirements.txt
playwright install chromium
python start_all.py
```
- **Portal URL:** `http://localhost:8501`
- **Officer Demo Credentials:** `officer1` / `cyber1930`
-