# Phishing Email Analyzer

> A lightweight CLI tool for Tier 1 SOC analysts to safely dissect suspicious `.eml` files, extract Indicators of Compromise (IOCs), and get an instant threat verdict — powered by VirusTotal.

---

## Features

- **Header Analysis** — Bypasses spoofed `From` addresses by extracting the true routing origin via `Return-Path`.
- **IOC Extraction** — Uses regex to safely pull all embedded URLs and IP addresses from the email body.
- **Safe Attachment Fingerprinting** — Computes SHA-256 hashes for attachments entirely in-memory, eliminating malware execution risk.
- **Automated Threat Intel** — Queries the VirusTotal API v3 to cross-reference hashes against 70+ antivirus engines.

---

## Prerequisites

- Python 3.x
- A free [VirusTotal API key](https://www.virustotal.com/)

---

## Installation

**1. Clone the repository**

```bash
git clone https://github.com/aishqayyim10/Automated-SOC-Phishing-Analyzer.git
cd Automated-SOC-Phishing-Analyzer
```

**2. Install dependencies**

```bash
pip install requests
```

**3. Configure your API key**

Open `phish_analyzer.py` and replace the placeholder at the top of the file:

```python
# --- CONFIGURATION ---
VT_API_KEY = "your_actual_api_key_here"
# ---------------------
```

---

## Usage

Pass the path to a suspicious `.eml` file using the `-f` or `--file` flag:

```bash
python phish_analyzer.py --file path/to/suspicious_email.eml
```

---

## Example Output

```
-----------------------------------------------------------------
[*] Analyzing: suspicious_invoice.eml
-----------------------------------------------------------------
[+] Headers extracted successfully:

    Subject:     URGENT: Invoice #9932 Overdue
    From:        Billing Dept <billing@paypal-update.com>
    Return-Path: <scammer99@freemail.ru>
    To:          victim@company.com
    Date:        Sun, 14 Jun 2026 19:00:00 +0800

[!] Extracted URLs:
    - http://bit.ly/malicious-link
    - https://secure-login-paypal-update.com/auth

[!] Attachments Found:
    - File:   invoice_9932.pdf.exe
      SHA256: 24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c
      [*] Querying VirusTotal...
      [=>] Verdict: DANGEROUS (62/74 vendors flagged this)
-----------------------------------------------------------------
```
