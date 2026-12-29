# 🛡️ CyberShield – Intelligent Phishing URL Detection System

**CyberShield** is a beginner-friendly, SOC-inspired cybersecurity web application built with **Python** and **Streamlit**. It analyzes website URLs **offline and statically** to identify phishing indicators, explain why a link may be risky, calculate a transparent heuristic risk score (**0–100**), and store scan history in **SQLite**.

> **⚠️ Important Security Disclaimer:** CyberShield performs a **heuristic assessment** based on URL structure and pattern-matching rules. It is **not** a guarantee that a website is completely safe or definitively malicious. CyberShield **never** visits, fetches, or executes submitted URLs.

---

## ✨ Features

- **SOC Dashboard**: KPI cards (Total, Low Risk, Suspicious, High Risk), interactive risk-distribution donut chart, recent risk-score bar chart, top triggered indicators chart, and recent scan history table.
- **URL Scanner**: Safe offline validation, URL anatomy breakdown (scheme, hostname, subdomain, registered domain, TLD, port, path, length, query params), 0–100 risk gauge, itemized rule findings, and plain-English recommendations.
- **9 Heuristic Phishing Rules**:
  1. Missing HTTPS (`+15`)
  2. IP-Based / Obfuscated IP URL (`+30` / `+35`)
  3. Suspicious `@` Symbol (`+12` / `+35`)
  4. URL Shortening Service (`+25`)
  5. Excessive Subdomains (`+15` / `+22`)
  6. Unusually Long URL (`+10` / `+18`)
  7. Excessive Hyphens (`+12` / `+18`)
  8. Suspicious Keywords & Brand Impersonation (up to `+30`)
  9. Suspicious Domain Patterns: punycode `xn--`, lookalike spellings (`paypa1`), abused TLDs, non-standard ports, `//` path redirects (up to `+35`)
- **Risk Classification**:
  - **0–24**: Low Risk (Green)
  - **25–49**: Suspicious (Orange)
  - **50–100**: High Risk (Red)
- **Scan History & Reporting**: Persistent local SQLite log with search, risk-level filter, individual scan inspector, CSV report export, and two-step clear-history confirmation.
- **Security & Privacy Built In**:
  - Never opens or resolves submitted URLs.
  - Rejects dangerous schemes (`javascript:`, `data:`, `file:`, `ftp:`).
  - HTML-escapes all displayed URLs and never renders them as clickable links.
  - Uses parameterized SQLite queries (`?`) to prevent SQL injection.
  - Automatically redacts sensitive query parameters (`password`, `token`, `api_key`, etc.) before saving.

---

## 📁 Project Architecture

```text
CyberShield/
├── app.py                  # Streamlit UI, navigation, charts, and layout
├── validator.py            # Offline URL validation, parsing, and param redaction
├── detector.py             # 9 heuristic detection rules, scoring & plugin interface
├── database.py             # SQLite persistence, filtering, stats, and CSV export
├── test_cybershield.py     # Automated unittest suite
├── requirements.txt        # Python dependencies for local & cloud deployment
├── README.md               # Documentation & deployment guide
├── .gitignore              # Keeps venv, local SQLite DB, and secrets out of Git
├── .streamlit/
│   └── config.toml         # Dark cybersecurity theme configuration
└── assets/
    ├── logo.svg            # Custom CyberShield vector emblem
    └── style.css           # Responsive SOC-inspired custom styling
```

### How the Modules Work Together

```text
User URL -> app.py -> validator.py -> detector.py -> database.py -> Dashboard & CSV
```

Detection logic (`validator.py` + `detector.py`) is completely decoupled from the Streamlit UI (`app.py`), so you can reuse or test the engine independently.

---

## 🛠️ Local Installation & Setup

### Prerequisites
- Python **3.10+** (tested on Python **3.14**)
- `pip`
- Git (optional, for pushing to GitHub)

### Step 1: Clone or open the project folder

```bash
cd CyberShield
```

### Step 2: Create and activate a virtual environment (recommended)

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Run the automated unit tests

```bash
python -m unittest test_cybershield.py -v
```

### Step 5: Launch CyberShield

```bash
streamlit run app.py
```

If Windows says `streamlit` is not recognized, run it via Python instead:

```powershell
python -m streamlit run app.py
```

Your browser will open automatically at `http://localhost:8501`.

---

## ☁️ Deploying to GitHub & Streamlit Community Cloud

### 1. Push to GitHub

```bash
git init
git add .
git commit -m "Initial commit: CyberShield Phishing URL Detection System"
git branch -M main
git remote add origin https://github.com/<your-username>/CyberShield.git
git push -u origin main
```

> **Tip:** `.gitignore` automatically prevents `venv/`, `data/*.db`, and any future `.env` or API secrets from being uploaded to GitHub.

### 2. Deploy on Streamlit Community Cloud

1. Go to [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
2. Click **New app**.
3. Select your `CyberShield` repository and branch (`main`).
4. Set **Main file path** to `app.py` (or `CyberShield/app.py` if you pushed the parent folder).
5. Click **Deploy!** — Streamlit automatically installs `requirements.txt` and applies `.streamlit/config.toml`.

> **Note on cloud persistence:** Streamlit Community Cloud uses an ephemeral filesystem, so the SQLite database works cleanly during each active session but resets when the app restarts/redeploys. For multi-user cloud persistence in a future version, swap `database.py` to PostgreSQL or Supabase.

---

## 📸 Example Screenshots Checklist (for your GitHub README / Portfolio)

When documenting your finished project on GitHub or LinkedIn, capture these screenshots into `assets/screenshots/`:

- [ ] **Dashboard Overview** – KPI cards, Risk Distribution donut chart, and Recent Risk Scores bar chart populated with demo scans.
- [ ] **URL Scanner – Low Risk Result** – Scanning `https://www.wikipedia.org` showing green risk gauge (`0 / 100`) and URL Anatomy grid.
- [ ] **URL Scanner – High Risk Result** – Scanning `https://paypal.com@evil-login.xyz/verify` showing red gauge, triggered rules, and plain-English evidence.
- [ ] **Scan History & CSV Export** – Filtered table with progress-bar risk scores and inspector panel.
- [ ] **Security Information Page** – Visual Anatomy of a Deceptive URL education hub.
- [ ] **Mobile Responsive View** – Narrow browser viewport demonstrating clean stacking layout.

---

## 🚀 Future Improvements

`detector.py` already includes an abstract `ThreatIntelProvider` interface so you can later integrate:

- **VirusTotal API** (live multi-engine URL reputation checks; store API keys in `.streamlit/secrets.toml`)
- **Machine Learning Phishing Classifier** (e.g., scikit-learn / Random Forest / XGBoost trained on phishing URL datasets)
- **Domain Reputation & WHOIS Age Check** (detecting newly registered domains)
- **OpenPhish / PhishTank Threat Feeds**
- **Browser Extension Companion** (REST API wrapper around `detector.py`)

---

## 📚 Learning Note for Beginners

Every Python file in this repository is documented with clear comments and docstrings. A great way to learn from this project is to read the files in this order:
1. `validator.py` – Learn URL anatomy, `urllib.parse`, regex validation, and input sanitization.
2. `detector.py` – Learn heuristic security rules, risk scoring, dataclasses, and false-positive reduction.
3. `database.py` – Learn SQLite CRUD operations, SQL-injection-safe parameterized queries, and Pandas CSV export.
4. `test_cybershield.py` – Learn how automated unit tests prove your security engine handles edge cases.
5. `app.py` – Learn how to build a polished interactive dashboard in Streamlit.
