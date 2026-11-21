# PhishTrace

Email Phishing Investigation & Digital Forensics System: a local, offline-first Python application that examines suspicious emails, flags indicators, preserves evidence and produces an investigation report.

> College project for Introduction to Cybersecurity and Digital Forensics.

## Features
- Parses `.eml` files (headers, text and HTML bodies, attachments)
- Header analysis: sender vs Reply-To, reported SPF / DKIM / DMARC results, Received chain
- URL analysis: IP hosts, shorteners, punycode, look-alike domains, link text vs destination
- Attachment analysis: risky and double extensions, file signatures, SHA-256 hashes
- Explainable risk score (0-100) where every point has a stated reason
- Evidence preservation: original email stored unchanged and read-only, with SHA-256 and a chain-of-custody log
- SQLite case database and PDF investigation reports

## Safety principles
- Links are never opened and attachments are never executed
- Only synthetic sample emails are included
- A high risk score is an indicator, not proof of phishing
- SPF, DKIM and DMARC values are shown as *reported* results and are not verified offline

## Setup (Windows 11, Python 3.11+)
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python data\generate_samples.py
streamlit run app.py
```

## Run the tests
```
pytest -v
```

## Project structure
`app.py` dashboard, `modules/` analysis and evidence tools, `database/` SQLite manager, `data/sample_emails/` synthetic test emails, `tests/` automated tests.

## Limitations
- Offline analysis cannot judge a URL's current reputation
- Shortened links cannot be expanded offline
- The custody log is a local application record and is not tamper-proof