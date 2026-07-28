# 🛡️ WebSec Scanner

**Created by Rowan Eberhard**

A comprehensive, mobile-optimized website security vulnerability scanner that performs rigorous, real-time security analysis of web applications. Get detailed, email-ready reports with severity ratings, impact analysis, and step-by-step remediation guidance.

---

## ✨ Features

- **SSL/TLS Certificate Validation** — Checks expiry dates, protocol versions (TLS 1.0/1.1/1.2/1.3), and cipher strength
- **Security Headers Analysis** — Audits HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and more
- **CORS Misconfiguration Detection** — Identifies wildcard origins, credential sharing, and origin reflection
- **Cookie Security Audit** — Validates Secure, HttpOnly, and SameSite flags
- **SQL Injection Testing** — Tests URL parameters and form inputs with multiple injection payloads
- **XSS Vulnerability Detection** — Tests for reflected cross-site scripting in parameters and forms
- **Open Port Scanning** — Checks 23 common ports for unnecessary exposure
- **Information Disclosure Checks** — Detects exposed emails, internal IPs, file paths, and sensitive HTML comments
- **CSRF Protection Analysis** — Verifies anti-CSRF tokens on forms
- **Form Security Audit** — Checks password autocomplete, file upload restrictions, and HTTP form submissions
- **Rate Limiting Assessment** — Tests if the server implements request throttling
- **Directory & Path Enumeration** — Scans 25+ common sensitive paths
- **Server Software Fingerprinting** — Identifies outdated software versions
- **HTTPS Enforcement Check** — Verifies HTTP-to-HTTPS redirects

## 🚀 Quick Start

### Prerequisites
- Python 3.10+
- pip

### Installation

```bash
# Clone or navigate to the project directory
cd websec-scanner

# Create a virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Usage

```bash
# Start the scanner server
python main.py
```

Open your browser and navigate to **http://localhost:8080**

The interface is fully responsive and optimized for both mobile and desktop.

### Running on Mobile

1. Run the server on your machine with `python main.py`
2. Find your machine's local IP (e.g., 192.168.1.x)
3. On your phone, navigate to `http://192.168.1.x:8080`
4. Enter the website URL and start scanning

## 📊 Understanding Severity Levels

| Severity | Description | CVSS Range |
|----------|-------------|------------|
| **Extremely High** | Immediate threat requiring urgent action | 9.0–10.0 |
| **High** | Critical vulnerabilities that should be addressed ASAP | 7.0–8.9 |
| **Medium** | Significant security concerns with moderate risk | 4.0–6.9 |
| **Low** | Minor issues or best-practice recommendations | 0.1–3.9 |
| **Informational** | Observations with minimal security impact | 0.0 |

## 📧 Sending Reports

Once a scan completes:

1. Tap **"Copy Report"** to generate a formatted security report
2. The report opens in a modal — review and tap **"Copy to Clipboard"**
3. Paste the report into an email to the website administrator

The report includes:
- Executive summary with vulnerability counts
- Full details for every vulnerability including severity, impact, and remediation
- Evidence of each finding
- Professional formatting suitable for email

## ⚠️ Important Legal Notice

**This tool is for authorized security testing only.** Only scan websites that:
- You own
- You have explicit written permission to test
- Are part of a legitimate bug bounty program

Unauthorized scanning may violate computer fraud and abuse laws. The creator (Rowan Eberhard) and contributors are not responsible for misuse of this tool.

## 🛠️ Tech Stack

- **Backend:** Python / FastAPI / aiohttp
- **Frontend:** HTML5 / CSS3 / Vanilla JavaScript
- **Dependencies:** aiohttp, BeautifulSoup4, uvicorn

## 📝 License

This project is provided for educational and authorized security testing purposes.

---

*Built with ❤️ by Rowan Eberhard*
