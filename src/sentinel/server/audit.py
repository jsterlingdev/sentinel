"""Audit logging helper. Every privileged or security-relevant action calls ``record``."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from sentinel.server.models import AuditLog, User

log = logging.getLogger("sentinel.audit")

_SENSITIVE_KEYS = {"password", "token", "secret", "api_key", "agent_key", "authorization"}


def _scrub(details: dict[str, Any]) -> dict[str, Any]:
    return {k: ("[redacted]" if any(s in k.lower() for s in _SENSITIVE_KEYS) else v) for k, v in details.items()}


def record(
    session: Session,
    *,
    action: str,
    actor: User | str | None,
    target_type: str = "",
    target_id: str | int = "",
    outcome: str = "success",
    ip_address: str = "",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    if isinstance(actor, User):
        actor_id, actor_name = actor.id, actor.username
    else:
        actor_id, actor_name = None, actor or "system"
    entry = AuditLog(
        actor_id=actor_id,
        actor=actor_name,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        outcome=outcome,
        ip_address=ip_address,
        details=_scrub(details or {}),
    )
    session.add(entry)
    log.info(
        "audit",
        extra={"action": action, "actor": actor_name, "target": f"{target_type}:{target_id}", "outcome": outcome},
    )
    return entry
