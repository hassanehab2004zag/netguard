"""Mask credentials inside configs before anything is stored or committed."""

from __future__ import annotations

import re

MASK = "******"

# (pattern, replacement) applied in order. Group 1 keeps the line shape.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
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
    # SNMP communities (Cisco style and key=value style)
    (re.compile(r"(?im)^(\s*snmp-server\s+community\s+)\S+"), rf"\g<1>{MASK}"),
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
