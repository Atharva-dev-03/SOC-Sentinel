# SOC Sentinel — Security Monitoring & Incident Detection Lab

A beginner-to-intermediate blue-team portfolio project that analyses sample authentication, web, and network logs; applies transparent detection rules; creates prioritised alerts; and exports an incident report.

> This is a defensive, offline lab. The included data is synthetic. It does not monitor real devices or attack real systems.

## Features
- Parse three CSV log sources (authentication, web, network)
- Detect brute-force attempts, successful login after repeated failures, SQL injection, directory traversal, port scanning, and suspicious PowerShell patterns
- Assign severity and explain why an alert fired
- Deduplicate alerts and export JSON/CSV reports
- Unit tests for core detections
- Optional Streamlit dashboard

## Requirements
- Python 3.10+
- Windows 10/11, Linux, or macOS
- Internet only for installing dependencies / optional dashboard

## Quick start (Windows PowerShell)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

## Quick start (Linux/macOS)
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

Output is written to `reports/alerts.json`, `reports/alerts.csv`, and `reports/incident_report.md`.

## Optional dashboard
```bash
streamlit run dashboard.py
```
The dashboard reads the generated `reports/alerts.json`. Run `python main.py` first.

## Run tests
```bash
python -m unittest discover -s tests -v
```

## Detection logic (starter thresholds)
| Rule | Logic | Default severity |
|---|---|---|
| Brute force | 5+ failed logins from one source IP within 10 minutes | High |
| Possible account compromise | Successful login from an IP after 5+ failures for the same username and IP within 10 minutes | Critical |
| SQL injection | SQL metacharacters / keywords in web request | High |
| Directory traversal | `../` or encoded traversal sequence in request | High |
| Port scan | 10+ distinct destination ports from one source IP within 60 seconds | Medium |
| Suspicious PowerShell | Encoded command / download cradle patterns in command field | High |

Thresholds are educational defaults, not universal production tuning. False positives are possible.

## Repository structure
```text
soc-sentinel/
├── data/
│   ├── auth_logs.csv
│   ├── web_logs.csv
│   └── network_logs.csv
├── reports/                 # generated output
├── tests/
│   └── test_detections.py
├── detections.py
├── log_parser.py
├── main.py
├── dashboard.py
├── requirements.txt
└── README.md
```

## Analyst workflow
1. Run the parser and detection engine.
2. Review Critical and High alerts first.
3. Validate the source event and surrounding timestamps.
4. Decide whether the event is malicious, benign, or needs more evidence.
5. Document scope, evidence, impact, and recommended containment.
6. Tune thresholds after reviewing false positives.

## Limitations and next steps
- Synthetic data only; no live endpoint or SIEM integration.
- Rules are pattern-based and can miss novel attacks or flag benign activity.
- IP addresses and usernames in the dataset are fictional documentation examples.
- For a stronger version, add Windows Event Log ingestion, Sysmon, Sigma rules, a real SIEM such as Splunk/Elastic, enrichment from a trusted threat-intelligence feed, and a Docker-based lab.

## Portfolio evidence to publish
- Screenshot of the dashboard
- `reports/incident_report.md`
- A short architecture diagram (see README workflow)
- Test output showing passing tests
- A short write-up explaining one true positive and one false positive

## Resume entry
**SOC Sentinel — Security Monitoring & Incident Detection Lab | Python**
- Developed a Python-based SOC monitoring tool to parse authentication, web, and network logs and generate prioritised security alerts.
- Implemented detection logic for brute-force attempts, suspicious successful logins, SQL injection, directory traversal, port scanning, and suspicious PowerShell activity.
- Generated JSON/CSV alert exports and incident investigation summaries; validated detection logic with unit tests.

Only list features you have personally run, understood, and can demonstrate in an interview.
