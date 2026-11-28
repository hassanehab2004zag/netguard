# NetGuard

[![CI](https://github.com/hassanehab2004zag/netguard/actions/workflows/ci.yml/badge.svg)](https://github.com/hassanehab2004zag/netguard/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Open-source network configuration backup, compliance auditing, and drift
detection for Cisco IOS/NX-OS, MikroTik, Juniper, and Fortinet devices.

## Features

- Pull running configs over SSH (Netmiko; NAPALM as an optional driver)
- Store configs in a local Git repo: one commit per change, with diff + timestamp
- Compliance rules in plain YAML (30+ CIS-based rules included) - no code needed to add one
- Severity-weighted score per device and overall
- Clean, responsive HTML report with remediation for every failed rule
- Drift alerts on Telegram, Slack, and email
- Auto-remediation with dry-run, approval, and automatic rollback
- Optional AI explanations (Claude) - sanitized, no configs or IPs ever leave
- Web dashboard (FastAPI + SQLite) with score history and drift timeline

## Architecture

```
            +------------------ CLI (Typer) ------------------+
            |  backup | audit | diff | watch | fix | serve    |
            +-----------------+----------------+--------------+
                              |
                +-------------v-------------+
                |        collectors         |  SSH (Netmiko), parallel
                |  ios nx-os mikrotik junos |  per-vendor drivers
                |  fortinet                 |
                +-------------+-------------+
                              | running configs
                +-------------v-------------+        +----------------+
                |   sanitize (mask secrets) |------->|    git_store   |
                +-------------+-------------+        | commit/change  |
                              |                      +----------------+
                +-------------v-------------+
                |     compliance engine     |  YAML rules, weighted score
                +-------------+-------------+
                              |
        +---------------------+----------------------+
        |                     |                      |
+-------v------+      +-------v-------+      +-------v--------+
| HTML report  |      |    alerts     |      |  AI explainer  |
| (Jinja2)     |      | tg/slack/mail |      | (Claude, opt.) |
+--------------+      +---------------+      +----------------+
        |
+-------v-----------------------------------+
| Web dashboard: FastAPI + SQLite + Alpine  |
+-------------------------------------------+
```

## Quickstart

```bash
git clone https://github.com/hassanehab2004zag/netguard && cd netguard
python -m venv .venv && source .venv/bin/activate
pip install -e .

cp inventory/devices.yaml.example inventory/devices.yaml   # edit devices
cp .env.example .env                                       # set credentials

netguard backup                  # pull configs, commit changes
netguard audit --format html -o report.html
netguard diff core-rtr-01 --since 2026-11-01
netguard watch --interval 30m    # backup loop + drift alerts
netguard fix core-rtr-01                  # dry-run remediation
netguard fix core-rtr-01 --apply --force  # actually fix (risky asks first)
netguard explain --lang ar                # AI explanations (optional)
netguard serve --port 8000                # web dashboard
```

Docker:

```bash
docker compose up -d   # runs "netguard watch" with a persistent data volume
```

No lab? See [docs/containerlab](docs/containerlab/README.md) for a free
virtual MikroTik topology you can demo against.

## Configuration

No secret ever goes into code, inventory, or git. Devices name the env
vars that hold their credentials:

| Env var | Purpose |
| --- | --- |
| `NETGUARD_USERNAME` / `NETGUARD_PASSWORD` | device credentials (per-device via `*_env` fields) |
| `NETGUARD_ENABLE` | Cisco enable secret (optional) |
| `NETGUARD_TELEGRAM_BOT_TOKEN` / `NETGUARD_TELEGRAM_CHAT_ID` | Telegram alerts |
| `NETGUARD_SLACK_WEBHOOK_URL` | Slack alerts |
| `NETGUARD_SMTP_HOST` / `NETGUARD_SMTP_USER` / ... | email alerts |
| `ANTHROPIC_API_KEY` | AI explainer (optional; skipped without it) |
| `NETGUARD_WEB_USERNAME` / `NETGUARD_WEB_PASSWORD` | dashboard basic auth |

## Compliance rules

Rules live in `rules/*.yaml`, one file per vendor. Each rule: id, title,
severity (low/medium/high/critical), vendor, match type
(`regex_present` / `regex_absent` / `contains_block`), and remediation.
Adding a rule never requires code changes - see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Screenshots

| HTML report | Dashboard | Device detail |
| --- | --- | --- |
| ![report](docs/screenshots/report.png) | ![overview](docs/screenshots/dashboard_overview.png) | ![device](docs/screenshots/dashboard_device.png) |

## Privacy note (AI explainer)

`netguard explain` sends ONLY failed-rule metadata (id, title, severity,
remediation) to the Claude API. Device names are anonymized to device-1,
device-2, ... before the call. Raw configs, IP addresses, hostnames, and
secrets never leave your machine. Without `ANTHROPIC_API_KEY` the feature is
simply skipped. Responses are cached by content hash to avoid repeat cost.

## Auto-remediation

`netguard fix` is a dry-run by default. With `--apply` it takes a
Git-committed backup first, pushes the rule's fix commands, re-checks
reachability and compliance, and rolls back automatically on failure. Only
rules marked `risk: safe` apply directly; risky ones need `--force` plus a
confirmation prompt (or `--telegram-approval` for Approve/Deny buttons in
Telegram). Every action lands in `data/audit_log.jsonl` with who/when/what.

## Roadmap

- [x] Phase 1: collectors + Git store
- [x] Phase 2: rules engine + YAML rules
- [x] Phase 3: HTML report + alerts
- [x] Phase 4: tests, Docker, CI
- [x] Phase 5: auto-remediation with rollback
- [x] Phase 6: AI explainer + web dashboard
- [ ] NAPALM driver, more vendors (Arista, Palo Alto)
- [ ] Prometheus metrics export

## License

MIT
