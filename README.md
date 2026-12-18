<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0F1311,55:1B3A26,100:22C9A0&height=200&section=header&text=Sentinel&fontSize=60&fontColor=C8F58A&fontAlignY=36&desc=AI-assisted%20threat%20detection%20for%20Linux%2C%20Windows%20and%20web%20logs&descSize=16&descAlignY=58" width="100%" alt="Sentinel"/>
</p>

<p align="center">
  <a href="https://github.com/RiyadhAlotaibi/sentinel/actions/workflows/tests.yml"><img src="https://github.com/RiyadhAlotaibi/sentinel/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-C8F58A?style=flat-square&labelColor=0F1311&logo=python&logoColor=C8F58A" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/FastAPI-API-C8F58A?style=flat-square&labelColor=0F1311&logo=fastapi&logoColor=C8F58A" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/scikit--learn-Isolation%20Forest-C8F58A?style=flat-square&labelColor=0F1311&logo=scikitlearn&logoColor=C8F58A" alt="scikit-learn"/>
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-C8F58A?style=flat-square&labelColor=0F1311" alt="MITRE ATT&CK"/>
  <img src="https://img.shields.io/badge/license-MIT-C8F58A?style=flat-square&labelColor=0F1311" alt="MIT license"/>
</p>

Sentinel reads the logs your servers already write, finds attacks in them, and explains what happened. It combines two layers of detection:

1. **Rules** for known attack patterns such as brute force, password spraying, SQL injection, credential dumping and log tampering. Every rule is mapped to a MITRE ATT&CK technique.
2. **Machine learning** that profiles every source IP and flags behavior that does not look like anything else in the log, even when no rule matches.

Results are available from the command line, a REST API and a live dashboard, with optional alerts to Telegram or Discord.

<p align="center">
  <img src="docs/dashboard.jpg" width="90%" alt="Sentinel dashboard"/>
</p>

## Features

- **Three log sources out of the box:** Linux `auth.log` and `secure`, Nginx and Apache access logs, and Windows Security events.
- **Automatic format detection:** point it at a file and it figures out what it is.
- **18 detections, 17 of them mapped to MITRE ATT&CK techniques**, from reconnaissance to impact.
- **Compromise correlation:** a brute force followed by a successful login from the same IP is raised as a critical incident, not two separate events.
- **Context-aware severity:** a SQL injection that returned HTTP 200, or a `.git` folder that was actually served, is ranked higher than a blocked attempt.
- **Explainable anomaly detection:** every ML alert says which behaviors made the source stand out.
- **Live dashboard** with timeline, severity breakdown, top threat sources and expandable evidence for each alert.
- **REST API** with optional API key, upload limits and alert de-duplication.
- **Push notifications** to Telegram and Discord for alerts above a chosen severity.

## Quick start

```bash
git clone https://github.com/RiyadhAlotaibi/sentinel.git
cd sentinel
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .

sentinel demo                    # writes sample logs with embedded attacks to ./samples
sentinel scan samples/auth.log samples/access.log samples/security.jsonl
```

Example output:

```text
Sentinel 0.1.0: 1143 events, 18 alerts

[CRITICAL] Successful login after brute force  203.0.113.45  T1078
           203.0.113.45 logged in as 'root' after 42 failed attempts. Treat this account as compromised.
[CRITICAL] Credential dumping tool  administrator  T1003
           administrator ran a suspicious command on FS01.corp.local: C:\Users\Public\m.exe "privilege::debug"
           "sekurlsa::logonpasswords" exit
[CRITICAL] Web application attack  192.0.2.77  T1190
           36 malicious requests from 192.0.2.77: Cross-site scripting, Path traversal, SQL injection.
           2 returned HTTP 2xx and need review.
[HIGH    ] Password spraying  198.51.100.23  T1110.003
           24 failed logins against 12 different accounts from 198.51.100.23.
[HIGH    ] Anomalous behavior (ML)  198.51.100.200
           198.51.100.200 behaves unlike other sources in this log: unusually high number of distinct URLs,
           unusually high request rate. Anomaly score -0.305.
```

`sentinel scan` exits with code `1` when it finds high or critical alerts, so it can fail a CI job or a cron check.

## Dashboard

```bash
sentinel ingest samples/*.log samples/*.jsonl --db sentinel.db
sentinel serve --db sentinel.db
```

Open <http://127.0.0.1:8000> to see the dashboard, or <http://127.0.0.1:8000/docs> for the interactive API reference. You can also upload new log files straight from the dashboard.

<p align="center">
  <img src="docs/alerts.jpg" width="90%" alt="Alert list with evidence"/>
</p>

## Detections

| Detection | Source | Severity | MITRE ATT&CK |
|:---|:---|:---:|:---:|
| Brute-force login attempt | SSH, Windows | High | T1110.001 |
| Password spraying | SSH, Windows | High | T1110.003 |
| Successful login after brute force | SSH, Windows | Critical | T1078 |
| Web application attack (SQLi, XSS, traversal, LFI, command injection) | Web | High / Critical | T1190 |
| Vulnerability scanner user agent | Web | Medium | T1595.002 |
| Directory and file enumeration | Web | Medium | T1595.003 |
| Probe for sensitive files (`.env`, `.git`, backups) | Web | Medium / High | T1083 |
| Credential dumping tool | Windows, Linux | Critical | T1003 |
| Shadow copy deletion | Windows | Critical | T1490 |
| Reverse shell | Windows, Linux | Critical | T1059.004 |
| Encoded or hidden PowerShell | Windows | High | T1059.001 |
| Remote file download (`certutil`, `curl \| sh`) | Windows, Linux | High | T1105 |
| Signed binary proxy execution | Windows | High | T1218 |
| Local account created | Windows, Linux | Medium | T1136.001 |
| Account added to an admin group | Windows | High | T1098 |
| Security log cleared | Windows | Critical | T1070.001 |
| Root shell opened with sudo | Linux | Low | T1548.003 |
| Anomalous behavior (machine learning) | All | Medium / High | |

## How the anomaly detection works

For every source IP, Sentinel builds a behavior profile from eight features: request volume, request rate, login failure rate, HTTP error rate, accounts tried, distinct URLs, distinct user agents and night-time activity. The profiles are log-scaled, standardized and scored with an [Isolation Forest](https://scikit-learn.org/stable/modules/outlier_detection.html#isolation-forest).

An IP is flagged only when its score passes a fixed margin, so the model does not force a quota of alerts on clean logs. The alert names the two features that deviate most, which turns "the model says so" into something an analyst can verify. IPs already caught by a rule are skipped so the same incident is not reported twice.

In the demo data the model catches a scraper that pulls 260 product pages in three minutes at 1 AM. No rule matches it: every request is valid and returns HTTP 200.

## Architecture

```text
                 +-------------------+
  log files ---> |  parsers (auto)   |  auth.log, access.log, Windows JSON
                 +---------+---------+
                           | normalized events
                 +---------v---------+
                 |  detection engine |  rules (MITRE mapped) + Isolation Forest
                 +---------+---------+
                           | alerts
          +----------------+----------------+
          v                v                v
     CLI output      SQLite storage    Telegram / Discord
                           |
                    FastAPI REST API
                           |
                    Live dashboard
```

```text
sentinel/
  parsers/       linux_auth.py, web_access.py, windows_events.py
  detection/     rules.py, anomaly.py
  api.py         REST API and dashboard server
  storage.py     SQLite persistence with alert de-duplication
  notify.py      Telegram and Discord notifications
  cli.py         scan, ingest, serve, demo
  demo.py        realistic sample logs with embedded attacks
  static/        dashboard (single page, no build step)
tests/           parsers, rules, anomaly model, API
```

## REST API

| Method | Endpoint | Description |
|:---|:---|:---|
| `POST` | `/api/ingest` | Upload a log file (multipart, field `file`; optional `fmt`, `use_ml`) |
| `GET` | `/api/alerts` | List alerts, filter with `?severity=critical` |
| `GET` | `/api/alerts/{id}` | Alert details with evidence |
| `GET` | `/api/events` | Recent events, filter with `?source=web&ip=...` |
| `GET` | `/api/stats` | Totals, severity breakdown, timeline and top sources |
| `GET` | `/api/health` | Health check |

```bash
curl -F "file=@/var/log/auth.log" -H "X-API-Key: $SENTINEL_API_KEY" http://127.0.0.1:8000/api/ingest
```

## Configuration

| Variable | Purpose |
|:---|:---|
| `SENTINEL_DB` | SQLite database path (default `sentinel.db`) |
| `SENTINEL_API_KEY` | Require this key in the `X-API-Key` header for uploads |
| `SENTINEL_TELEGRAM_TOKEN`, `SENTINEL_TELEGRAM_CHAT_ID` | Send alerts to a Telegram chat |
| `SENTINEL_DISCORD_WEBHOOK` | Send alerts to a Discord channel |
| `SENTINEL_NOTIFY_MIN_SEVERITY` | Lowest severity that triggers a notification (default `high`) |

## Collecting Windows events

Run in PowerShell as administrator to export recent Security events in the format Sentinel reads:

```powershell
Get-WinEvent -LogName Security -MaxEvents 5000 | ForEach-Object {
  $x = [xml]$_.ToXml(); $d = @{}
  $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{ TimeCreated = $_.TimeCreated.ToString('o'); Id = $_.Id; Computer = $_.MachineName; Data = $d } |
    ConvertTo-Json -Compress
} | Out-File security.jsonl -Encoding utf8
```

Process command lines (event 4688) are only logged when "Include command line in process creation events" is enabled in Group Policy.

## Running the tests

```bash
pip install -e ".[dev]"
pytest
```

## Roadmap

- Live log tailing and syslog input
- Sysmon and Linux auditd support
- GeoIP and threat intelligence enrichment for source IPs
- LLM-written incident summaries and response playbooks
- PostgreSQL storage and Docker image

## Responsible use

Sentinel is a defensive tool. Run it on logs from systems you own or are authorized to monitor. The sample data uses the documentation IP ranges from RFC 5737 and does not point at real hosts.

## Author

**Riyadh Alotaibi**, IT expert, AI specialist and database engineer based in Riyadh, Saudi Arabia.

[![GitHub](https://img.shields.io/badge/GitHub-RiyadhAlotaibi-C8F58A?style=flat-square&labelColor=0F1311&logo=github&logoColor=C8F58A)](https://github.com/RiyadhAlotaibi)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Riyadh%20Alotaibi-C8F58A?style=flat-square&labelColor=0F1311&logo=linkedin&logoColor=C8F58A)](https://www.linkedin.com/in/RiyadhAlotaibi/)

If you use Sentinel in your work or build on it, please keep the copyright notice and credit the original author.

## License

Copyright (c) 2026 Riyadh Alotaibi. Released under the [MIT License](LICENSE).
