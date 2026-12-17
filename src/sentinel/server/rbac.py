"""Role-based access control.

Permissions are fine-grained and roles are just named sets of permissions, so an endpoint
declares *what* it needs (``require(Permission.INCIDENT_WRITE)``) rather than *who* may call
it. Adding a role later means editing one mapping, not every route.
"""

from __future__ import annotations

import enum

from sentinel.server.models import Role


class Permission(enum.StrEnum):
    READ = "read"  # view dashboards, alerts, incidents, inventory
    ALERT_TRIAGE = "alert:triage"
    INCIDENT_WRITE = "incident:write"
    RULE_MANAGE = "rule:manage"
    SUPPRESSION_MANAGE = "suppression:manage"
    AUTOMATION_RUN = "automation:run"
    AUTOMATION_APPROVE = "automation:approve"
    AUTOMATION_MANAGE = "automation:manage"
    ASSISTANT_USE = "assistant:use"
    ENDPOINT_MANAGE = "endpoint:manage"  # enrollment tokens, revoke agents
    USER_MANAGE = "user:manage"
    SETTINGS_MANAGE = "settings:manage"
    AUDIT_READ = "audit:read"
    DEMO_MANAGE = "demo:manage"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.READ}),
    Role.ANALYST: frozenset(
        {
            Permission.READ,
            Permission.ALERT_TRIAGE,
            Permission.INCIDENT_WRITE,
            Permission.SUPPRESSION_MANAGE,
            Permission.AUTOMATION_RUN,
            Permission.ASSISTANT_USE,
        }
    ),
    Role.ADMIN: frozenset(Permission),
}


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[role]
