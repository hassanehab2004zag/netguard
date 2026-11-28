# NetGuard

Open-source network configuration backup, compliance auditing, and drift detection.

> Work in progress - Phase 1 (collectors + Git store) complete. See docs/roadmap.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
cp inventory/devices.yaml.example inventory/devices.yaml
cp .env.example .env   # fill in your credentials
netguard backup        # pull configs from all devices, commit changes
netguard diff core-rtr-01 --since 2026-11-01
```

Credentials are read only from environment variables / `.env` - never from code or inventory.
