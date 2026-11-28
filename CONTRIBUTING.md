# Contributing to NetGuard

Thanks for helping make network compliance easier. This project is MIT licensed.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pytest                       # must stay green
ruff check src tests         # lint
mypy src/netguard            # types
```

All three checks run in CI on Python 3.11-3.13. Coverage must stay at 80%+.

## Adding a compliance rule (no code needed)

Drop a YAML entry in `rules/<vendor>.yaml`:

```yaml
- id: ios-no-ip-source-route
  title: IP source routing is disabled
  severity: low
  vendor: cisco_ios
  match_type: regex_absent      # regex_present | regex_absent | contains_block
  pattern: '^ip source-route'
  remediation: Disable with "no ip source-route".
```

Rules are validated at load time; duplicate ids fail fast.

## Adding a device vendor

1. Create `src/netguard/collectors/<vendor>.py` (see `cisco_ios.py`).
2. Add the Netmiko device type and show command to `DRIVER_MAP` in
   `collectors/_netmiko.py`.
3. Register it in `collectors/__init__.py` and `models.Vendor`.
4. Add `rules/<vendor>.yaml` and tests.

## Pull requests

- One concern per PR, with tests.
- Never commit credentials, real configs, or device IPs.
- Run the checks above before pushing.
