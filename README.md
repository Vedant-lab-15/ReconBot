# 🔍 ReconBot

> Automated passive reconnaissance framework for security professionals and red teamers.

ReconBot aggregates OSINT, DNS records, subdomain enumeration, breach data, and GitHub secret leaks into a professional HTML/PDF/JSON report — all from a single command.

---

## Features

- **WHOIS** — registrar, expiry dates, org, emails
- **DNS** — A/MX/NS/TXT/SPF/DMARC records + zone transfer detection
- **Subdomains** — crt.sh, HackerTarget, SecurityTrails, VirusTotal, DNS brute force
- **OSINT** — Hunter.io emails/employees, Shodan open ports & CVEs, VirusTotal reputation
- **Breach Check** — HaveIBeenPwned domain search
- **GitHub Dorking** — exposed API keys, passwords, tokens, connection strings
- **Risk Scoring** — deterministic 0–100 score with CRITICAL/HIGH/MEDIUM/LOW/INFO label
- **LLM Summary** — Groq-powered executive summary (free tier, falls back to rule-based)
- **Reports** — dark-themed HTML + PDF + JSON, with Plotly charts and NetworkX graph
- **Web Dashboard** — Streamlit UI for scanning and history
- **Scan History** — SQLite-backed, queryable via CLI

---

## Quick Start

```bash
git clone https://github.com/yourname/reconbot
cd reconbot
chmod +x run.sh
./run.sh
```

The setup script will:
1. Create a Python virtual environment
2. Install all dependencies
3. Copy `.env.example` → `.env`
4. Run a test scan against `example.com`

---

## Manual Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
cp .env.example .env   # add your API keys
```

---

## API Keys

All keys are optional. ReconBot works without any — free sources (crt.sh, HackerTarget, DNS) are used automatically.

| Variable | Service | Free Tier | Unlocks |
|---|---|---|---|
| `SHODAN_API_KEY` | Shodan | Yes (limited) | Open ports, CVEs per IP |
| `VIRUSTOTAL_API_KEY` | VirusTotal | Yes | Domain reputation, extra subdomains |
| `SECURITYTRAILS_API_KEY` | SecurityTrails | Yes (50 req/mo) | Deeper subdomain enumeration |
| `HUNTER_IO_API_KEY` | Hunter.io | Yes (25 req/mo) | Email & employee discovery |
| `HIBP_API_KEY` | HaveIBeenPwned | Paid | Domain-level breach search |
| `GITHUB_TOKEN` | GitHub | Yes | GitHub dorking (better rate limits) |
| `GROQ_API_KEY` | Groq | Yes | LLM executive summary |

Set them in `.env`:

```bash
SHODAN_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
GROQ_API_KEY=your_key_here
```

---

## Usage

### CLI

```bash
# Activate venv first
source .venv/bin/activate

# Single domain scan
reconbot scan example.com

# With PDF export
reconbot scan example.com --pdf

# Skip slow/optional modules
reconbot scan example.com --skip-github --skip-llm

# Scan multiple domains from a file (one per line)
reconbot multi domains.txt

# View scan history
reconbot history
reconbot history --domain example.com
```

### Web Dashboard

```bash
source .venv/bin/activate
streamlit run dashboard.py
# Open http://localhost:8501
```

### Docker

```bash
# Build image
docker-compose build

# CLI scan
docker-compose run --rm reconbot scan example.com

# Web dashboard at http://localhost:8501
docker-compose --profile dashboard up
```

---

## Output

Reports are saved to `scans/<domain>/`:

```
scans/
└── example.com/
    ├── example.com_A1B2C3D4.json    ← full machine-readable data
    ├── example.com_A1B2C3D4.html    ← dark-themed HTML report
    └── example.com_A1B2C3D4.pdf     ← PDF (requires --pdf flag)
```

---

## Project Structure

```
reconbot/
├── reconbot/                   # Main package
│   ├── cli.py                  # Typer CLI (scan, multi, history)
│   ├── main.py                 # Async scan orchestrator
│   ├── config/
│   │   └── settings.py         # Pydantic settings + .env loader
│   ├── core/
│   │   ├── models.py           # All Pydantic data models
│   │   ├── database.py         # SQLite scan history (aiosqlite)
│   │   ├── risk_scorer.py      # 0–100 risk scoring engine
│   │   └── correlator.py       # Cross-module data correlation
│   ├── modules/
│   │   ├── whois_module.py
│   │   ├── dns_module.py
│   │   ├── subdomain_module.py
│   │   ├── osint_module.py
│   │   ├── breach_module.py
│   │   ├── github_dork_module.py
│   │   └── llm_summary.py
│   ├── report/
│   │   ├── generator.py        # HTML / PDF / JSON report writer
│   │   └── visualizer.py       # Plotly charts + NetworkX graph
│   └── utils/
│       ├── http_client.py      # Async aiohttp + rate limiting + retries
│       └── logger.py           # Rich-based logging
├── templates/
│   └── report.html.j2          # Jinja2 HTML report template
├── static/
│   └── report.css              # Report stylesheet
├── tests/                      # pytest test suite (111 tests)
├── dashboard.py                # Streamlit web UI
├── run.sh                      # One-command setup & launch
├── Dockerfile
├── docker-compose.yml
├── setup.py
├── requirements.txt
└── .env.example
```

---

## Running Tests

```bash
source .venv/bin/activate
pytest tests/ -v
```

111 tests, zero network calls (all external I/O is mocked).

---

## ReconBot vs Manual Recon

| Task | Manual | ReconBot |
|---|---|---|
| Subdomain enumeration | Run subfinder + amass + crt.sh separately, merge manually | Single command, auto-merged & deduplicated |
| DNS analysis | `dig` + manual SPF/DMARC checks | Automated with findings + fix recommendations |
| OSINT | theHarvester + manual Shodan/VT queries | Concurrent async, auto-correlated |
| Breach check | HIBP website manually | API-integrated |
| GitHub dorking | 9+ manual search queries | Automated, secret-classified |
| Reporting | Manual copy-paste to Word/Notion | Professional HTML/PDF auto-generated |
| Risk scoring | Subjective | Consistent 0–100 engine |
| Time | 2–4 hours | 2–5 minutes |

---

## License

MIT
