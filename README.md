# Phishing Email Analyzer
 Python-based tool for analyzing email files (.eml) and detecting phishing indicators.


---

## Features

- Parses `.eml` files using Python standard library
- Extracts and analyzes:
  - Email headers (From, Reply-To, Subject, Received)
  - Email body (text/plain and text/html)
  - Embedded URLs
- Detects common phishing indicators:
  - Suspicious keywords 
  - URL shorteners and IP-based URLs
  - Suspicious TLDs
  - Header anomalies (From vs Reply-To mismatch)
- Generates:
  - Risk score (0–10)
  - Human-readable verdict
---
## Requirements
- Python 3.9+
- No external dependencies (uses Python standart library only)
---
## Installation

Clone the repository:

```bash
git clone https://github.com/yourusername/phishing-email-analyzer.git
cd phishing-email-analyzer
```
---
## Usage
Run the analyzer by providing an `.eml` file:

```bash
python phishing_analyzer.py sample.eml
```
---
## Example Output

```text
[+] Analyzing: phishing_sample.eml
============================================================

FROM      : support@paypal.com
TO        : victim@example.com
SUBJECT   : Your Account Has Been Suspended
DATE      : Tue, 12 Mar 2024 09:34:10 +0000
REPLY-TO  : attacker@gmail.com

Indicators:
 - Suspicious keyword: suspended
 - Suspicious keyword: verify
 - Suspicious URL: https://bit.ly/3xYzAbC
 - From and Reply-To mismatch

------------------------------------------------------------
Risk Score : 8 / 10
Verdict    : LIKELY PHISHING
============================================================
```