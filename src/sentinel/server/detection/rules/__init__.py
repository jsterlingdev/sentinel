"""Rule registry. Adding a rule = write the class, add it to ``RULES``, document it."""

from __future__ import annotations

from sentinel.server.detection.base import Rule
from sentinel.server.detection.rules.auth import AccountChangeRule, AuditLogClearedRule, BruteForceRule
from sentinel.server.detection.rules.host import (
    EndpointOfflineRule,
    FileIntegrityRule,
    ResourceAnomalyRule,
    SecurityServiceDisabledRule,
)
from sentinel.server.detection.rules.network import SuspiciousConnectionRule, UnexpectedListenerRule
from sentinel.server.detection.rules.process import MasqueradingRule, SuspiciousProcessRule

_ALL_RULES: list[type[Rule]] = [
    BruteForceRule,
    AccountChangeRule,
    AuditLogClearedRule,
    SuspiciousProcessRule,
    MasqueradingRule,
    UnexpectedListenerRule,
    SuspiciousConnectionRule,
    FileIntegrityRule,
    SecurityServiceDisabledRule,
    ResourceAnomalyRule,
    EndpointOfflineRule,
]
RULES: dict[str, type[Rule]] = {cls.id: cls for cls in _ALL_RULES}

__all__ = ["RULES"]
