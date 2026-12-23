
# Automated Bug Finder

An educational, beginner-friendly web security scanner built with Python.

Inspired by the workflows of tools such as Nuclei and Wapiti, this project demonstrates passive web security analysis, crawling, security indicators, CVE research, and report generation.

## 1. Features

### Security scanning
- Same-host website crawler with a configurable page limit.
- HTTP security header analysis.
- Cookie security attribute checks.
- Server information disclosure detection.
- Passive XSS-related HTML pattern indicators.
- Database error disclosure indicators.
- Sensitive file exposure indicators for discovered URLs.
- SSL/TLS certificate validity and expiry checks.
- Basic web technology detection.
- JSON-based template checks.

### Vulnerability research
- Manual product and version CVE lookup.
- Public NVD API integration.
- Advisory CVE search results.

### Dashboard and reporting
- Tkinter graphical interface.
- Scan results dashboard.
- Severity summaries.
- Estimated risk scoring.
- Risk levels for individual findings.
- Technology detection results.
- JSON report generation.
- PDF report export.
- Severity chart.

## 2. Project structure

```text
automated_bug_finder/
│
├── main.py
├── gui.py
├── scanner.py
├── crawler.py
├── detectors.py
├── template_engine.py
├── cve_checker.py
├── reporting.py
├── dashboard.py
├── requirements.txt
│
├── templates/
│   └── checks.json
│
└── reports/
    └── scan_report.json
```

## 3. Requirements

- Python 3.10 or newer.
- Windows or Kali Linux.
- Internet connection for external scans and NVD lookups.
- Tkinter for the desktop interface.

## 4. Installation on Windows

Open the project folder in VS Code.

Open the terminal and execute:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python main.py
```

If virtual environment activation is blocked, use:

```powershell
.venv\Scripts\python.exe main.py
```

## 5. Installation on Kali Linux

Install the required system packages:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-tk
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the application:

```bash
python3 main.py
```

## 6. Safe local testing

Create a folder containing a simple HTML file.

Open a terminal in that folder and start a local server:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Open the scanner and enter:

```text
http://127.0.0.1:8000
```

This allows basic testing without scanning an external website.

## 7. Understanding risk scores

The scanner calculates estimated risk scores using finding severity and confidence.

These scores are internal estimates. They are not official CVSS scores and should not be treated as confirmed vulnerability ratings.

## 8. Reports

Scan reports are stored in:

```text
reports/
```

The application generates:

- `scan_report.json`
- PDF reports when exported through the GUI.

## 9. Limitations

This project is an educational prototype.

It does not:
- Prove that XSS or SQL injection is exploitable.
- Perform destructive testing.
- Bypass authentication.
- Guarantee detection of all vulnerabilities.
- Replace professional security tools.
- Guarantee that a CVE search result applies to the scanned website.

All findings require manual validation.

## 10. Authorization and responsible use

Only scan websites, applications, and systems that you own or have explicit permission to assess.

Use the scanner responsibly and follow applicable laws.

## 11. Technologies used

- Python
- Requests
- BeautifulSoup
- Tkinter
- ReportLab
- Matplotlib
- NVD CVE API

---

**Project: Automated Bug Finder**

Educational Python Cybersecurity Project.
