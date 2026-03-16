# 🍯 HoneyTrap — Multi-Service Honeypot with Real-Time Dashboard

> **For authorized use only. Deploy only on systems you own or have explicit permission to monitor.**

A production-quality honeypot that simulates SSH, HTTP, FTP, and Telnet services to attract, log, and analyze attacker behavior in real time.

---

## Features

- **4 Honeypot Services** — SSH (2222), HTTP (8080), FTP (2121), Telnet (2323)
- **Real-Time Dashboard** — Live attack feed via Server-Sent Events, no page refresh needed
- **GeoIP Lookup** — Attacker country, city, and ISP via ip-api.com (no API key needed)
- **Threat Scoring** — Automatic CRITICAL/HIGH/MEDIUM/LOW classification per attacker
- **Credential Harvesting** — Captures all username/password attempts
- **Attack Timeline** — Hourly attack chart for the last 24 hours
- **Top IPs & Countries** — Visual breakdown of most active attackers
- **HTML Report** — Exportable incident report with full attack log
- **JSON Logging** — All events saved to `logs/attacks.json`

---

## Quick Start

```bash
# Install dependencies
pip install flask

# Run with default ports
python3 honeypot.py

# Dashboard at http://127.0.0.1:5000
```

## Options

```bash
python3 honeypot.py --help

  --ssh-port     SSH honeypot port     (default: 2222)
  --http-port    HTTP honeypot port    (default: 8080)
  --ftp-port     FTP honeypot port     (default: 2121)
  --telnet-port  Telnet honeypot port  (default: 2323)
  --dashboard    Dashboard port        (default: 5000)
  --log-file     Log file path         (default: logs/attacks.json)
  --no-dashboard Disable web dashboard
```

## Project Structure

```
honeytrap/
├── honeypot.py           # Main entry point
├── requirements.txt
├── logs/
│   └── attacks.json      # Auto-generated attack log
├── modules/
│   ├── logger.py         # Attack logger + GeoIP + threat scoring
│   ├── services.py       # SSH, HTTP, FTP, Telnet honeypot listeners
│   ├── dashboard.py      # Flask dashboard + SSE + API routes
│   └── report.py         # HTML report generator
└── templates/
    └── dashboard.html    # Real-time dashboard UI
```

## Services Detail

| Service | Port  | What it captures |
|---------|-------|-----------------|
| SSH     | 2222  | Banner grabs, credential brute force |
| HTTP    | 8080  | Scanner probes, path traversal, SQLi/XSS attempts, login credentials |
| FTP     | 2121  | Credential attempts, command sequences |
| Telnet  | 2323  | Credentials, shell commands (IoT botnet bait) |

## Dashboard Routes

| Route              | Description |
|--------------------|-------------|
| `/`                | Live dashboard |
| `/report`          | View HTML incident report |
| `/report/download` | Download HTML report |
| `/api/stats`       | JSON attack statistics |
| `/api/events`      | JSON recent events |
| `/api/summary`     | JSON full summary |
| `/stream`          | SSE live event stream |

---

**Author:** George Skhirtladze  
**GitHub:** [github.com/Toshi-hub834](https://github.com/Toshi-hub834)  
**Portfolio:** [toshi-hub834.github.io](https://toshi-hub834.github.io)
