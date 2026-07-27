# Ransomware Detection and Alert System

Automated ransomware detection using publicly available Cyber Threat Intelligence (CTI). Collects Indicators of Compromise (IOCs) from multiple free threat feeds, detects them in network logs, and generates prioritized alerts with ransomware-family-specific response playbooks — all at zero cost.

> Final Year Project — Cyber Security, [Your University]

## Why

Commercial ransomware detection tools cost ₦5–15 million/year, putting them out of reach for most SMEs. This project automates the operationalization of free public threat intelligence (URLhaus, Feodo Tracker, ThreatFox, OpenPhish, PhishTank + a curated offline database) to provide accessible, pre-encryption ransomware detection.

## Features

- **Multi-source IOC collection** — Abuse.ch (URLhaus, Feodo, ThreatFox), OpenPhish, PhishTank, plus a built-in offline database of 20+ ransomware family indicators
- **Offline-first design** — full detection capability without internet using cached/built-in IOCs
- **Connectivity awareness** — detects and displays online/offline status
- **Automated log analysis** — extracts IPs, domains, URLs, and hashes from firewall/proxy/DNS logs via regex
- **Manual indicator scanning** — check specific IPs/domains on demand
- **Severity-prioritized alerts** — CRITICAL/HIGH/MEDIUM/LOW with family-specific incident response playbooks (LockBit, BlackCat/ALPHV, Conti, REvil, Ryuk, and more)
- **Multi-format reporting** — HTML dashboard, CSV export, executive text summary

## Quick Start

```bash
git clone https://github.com/<your-username>/ransomware-detection-system.git
cd ransomware-detection-system
pip install -r requirements.txt
python main.py
```

On first run, select **Update IOC Cache** to pull fresh intelligence (requires internet), then run a scan. The system works fully offline afterward using cached data.

## Usage

```
1. Update IOC cache (online)
2. Scan indicators (manual entry)
3. Scan log file (automatic IOC extraction)
4. Demo mode (sample data)
```

See [`docs/SCAN_MODES_EXPLAINED.md`](docs/SCAN_MODES_EXPLAINED.md) for details.

## Project Structure

```
├── core/                  # Detection engine, IOC collection, alerts, reporting
├── cache/iocs/             # Cached threat intelligence (gitignored, generated)
├── test_data/              # Sample log files for testing
├── docs/                   # Documentation
├── main.py
└── config.json
```

## Documentation

- [Setup Guide](docs/COMPLETE_SETUP_GUIDE.md)
- [Code Documentation](docs/CODE_DOCUMENTATION.md)
- [Scan Modes Explained](docs/SCAN_MODES_EXPLAINED.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

## Tech Stack

Python 3.8+ · `requests` · zero paid dependencies · JSON/CSV storage

## Data Sources

| Source | Type |
|---|---|
| URLhaus (abuse.ch) | Malicious URLs |
| Feodo Tracker (abuse.ch) | Botnet C2 IPs |
| ThreatFox (abuse.ch) | Malware IOCs |
| OpenPhish | Phishing URLs |
| PhishTank | Phishing URLs |
| Built-in curated DB | 20+ ransomware family IOCs |

## License

MIT — see [LICENSE](LICENSE)

## Disclaimer

Built for educational and defensive security purposes only. Not affiliated with any threat intelligence vendor.
