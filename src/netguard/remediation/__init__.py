"""Auto-remediation: fix blocks, executor with rollback, approvals, audit log."""

from .audit_log import log_change, read_log
from .executor import FixOutcome, FixStatus, apply_fix

__all__ = ["FixOutcome", "FixStatus", "apply_fix", "log_change", "read_log"]
