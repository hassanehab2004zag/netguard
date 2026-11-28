"""Mask credentials inside configs before anything is stored or committed."""

from __future__ import annotations

import re
from collections.abc import Callable

MASK = "******"

# Well-known default SNMP communities are NOT secrets; they stay visible so the
# compliance engine can flag them. Everything else gets masked.
_DEFAULT_COMMUNITIES = {"public", "private"}


def _mask_snmp(match: re.Match[str]) -> str:
    value = match.group(2)
    if value.lower() in _DEFAULT_COMMUNITIES:
        return match.group(0)
    return f"{match.group(1)}{MASK}"


# (pattern, replacement) applied in order. Group 1 keeps the line shape.
_Replacement = str | Callable[[re.Match[str]], str]
_PATTERNS: list[tuple[re.Pattern[str], _Replacement]] = [
    # Cisco: "enable secret 5 ...", vty "password ..."
    (
        re.compile(
            r"(?im)^(\s*(?:enable\s+)?(?:password|passwd|secret)(?:\s+\d+)?\s+)\S+"
        ),
        rf"\g<1>{MASK}",
    ),
    # Cisco: "username admin privilege 15 password 7 ..." / "username admin secret ..."
    (
        re.compile(
            r"(?im)^(\s*username\s+\S+(?:\s+\S+){0,4}?\s+"
            r"(?:password|secret)(?:\s+\d+)?\s+)\S+"
        ),
        rf"\g<1>{MASK}",
    ),
    # SNMP communities (Cisco style masks via _mask_snmp; key=value always masks)
    (re.compile(r"(?im)^(\s*snmp-server\s+community\s+)(\S+)"), _mask_snmp),
    (re.compile(r"(?i)(community\s*=\s*)\S+"), rf"\g<1>{MASK}"),
    # pre-shared keys, crypto keys, private keys (line-leading keyword)
    (
        re.compile(r"(?im)^(\s*(?:pre-shared-key|psk|private-key|key\s+\d+)\s+)\S.*$"),
        rf"\g<1>{MASK}",
    ),
    # Fortinet: "set password ENC ...", "set psksecret ...", "set private-key ..."
    (
        re.compile(
            r"(?im)^(\s*set\s+(?:password|passwd|psksecret|private-key|key)(?:\s+ENC)?\s+).*$"
        ),
        rf"\g<1>{MASK}",
    ),
    # MikroTik export and generic key=value secrets
    (re.compile(r"(?i)\b((?:password|secret|passphrase)=)\S+"), rf"\g<1>{MASK}"),
]


def mask_secrets(config: str) -> str:
    """Return the config with credential material replaced by a fixed mask.

    Idempotent: masking an already-masked config changes nothing.
    """
    out = config
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out
