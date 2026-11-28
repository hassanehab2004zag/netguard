"""The sanitizer must strip every kind of secret, and stay idempotent."""

from netguard.sanitize import MASK, mask_secrets


def test_cisco_secrets_are_masked(sample_config: str) -> None:
    masked = mask_secrets(sample_config)
    for secret in ("$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "0822455D0A16", "cisco123"):
        assert secret not in masked


def test_snmp_communities_are_masked(sample_config: str) -> None:
    masked = mask_secrets(sample_config)
    assert "S3cr3tRW" not in masked
    assert f"snmp-server community {MASK}" in masked


def test_default_communities_stay_visible_for_audit(sample_config: str) -> None:
    # "public"/"private" are defaults, not secrets; the audit must see them.
    masked = mask_secrets(sample_config)
    assert "snmp-server community public RO" in masked


def test_structure_is_preserved(sample_config: str) -> None:
    masked = mask_secrets(sample_config)
    assert "hostname core-rtr-01" in masked
    assert "interface GigabitEthernet0/1" in masked
    assert "ntp server 198.51.100.10" in masked


def test_fortinet_and_mikrotik_shapes() -> None:
    fortinet = "config system admin\n    set password ENC SH2abc123xyz\nend\n"
    mikrotik = '/interface wireless security-profiles add password=Sup3rSecret name=default\n'
    assert "SH2abc123xyz" not in mask_secrets(fortinet)
    assert "Sup3rSecret" not in mask_secrets(mikrotik)


def test_idempotent(sample_config: str) -> None:
    once = mask_secrets(sample_config)
    assert mask_secrets(once) == once
