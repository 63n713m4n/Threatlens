# ThreatLens

ThreatLens is a lightweight threat-hunting and IOC-matching CLI written in Python. It scans structured JSONL web or authentication logs and highlights suspicious activity such as brute-force attempts, SQL injection probes, path traversal, reconnaissance, scanning tool signatures, and matches against an IOC watchlist.

This project is designed to be portfolio-friendly for a cybersecurity student:

- It demonstrates detection engineering and log analysis.
- It is easy to run locally with no external dependencies.
- It has a clear roadmap for future research features like Sigma rules, ATT&CK mapping, and anomaly scoring.

## Features

- IOC matching for IPs, paths, and suspicious user agents
- Detection logic for:
  - brute force login attempts
  - SQL injection payloads
  - path traversal
  - sensitive path probing
  - scanner user agents
  - repeated 404 reconnaissance patterns
- JSON or terminal report output
- Sample dataset included
- Tests included

## Project Structure

```text
.
├── data/
│   ├── iocs.json
│   └── sample_logs.jsonl
├── src/threatlens/
│   ├── cli.py
│   ├── engine.py
│   ├── models.py
│   ├── parser.py
│   └── report.py
├── tests/
│   └── test_engine.py
├── pyproject.toml
└── README.md
```

## Quick Start

```bash
PYTHONPATH=src python3 -m threatlens data/sample_logs.jsonl
```

Optional virtual environment workflow:

```bash
python3 -m venv .venv
source .venv/bin/activate
./.venv/bin/python -m pip install -e . --no-build-isolation
threatlens data/sample_logs.jsonl
```

JSON output:

```bash
threatlens data/sample_logs.jsonl --format json
```

Save a report to disk:

```bash
threatlens data/sample_logs.jsonl --output report.txt
```

Run tests:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Example Output

```text
ThreatLens Analysis Report
Findings: 12 | High: 4 | Medium: 5 | Low: 3
------------------------------------------------------------------------
[HIGH] 2026-03-11T08:10:00Z 203.0.113.50 ioc_ip_match path=/wp-admin reason=Source IP matches the IOC watchlist.
...
```



## Extension Ideas

- Add Sigma-like YAML rules
- Map findings to MITRE ATT&CK techniques
- Support Apache, Nginx, and auth.log parsers
- Export HTML reports
- Add unit tests for parser edge cases
- Package it as a Docker image

## License

MIT
