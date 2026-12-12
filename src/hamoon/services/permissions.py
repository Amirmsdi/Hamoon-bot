"""Admin roles and permissions (RBAC). Enforced in the services; the database
re-checks the critical rules (migration 0010). UIs only hide what is denied.

``PERMISSIONS`` / role literals must match migrations 0010 + 0011
(``tests/unit/test_admin_core.py``).
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    SUPPORT = "support"
    VIEWER = "viewer"


class AdminStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"


class Permission(StrEnum):
    DASHBOARD_VIEW = "dashboard.view"
    REQUESTS_VIEW = "requests.view"
    REQUESTS_VIEW_SENSITIVE = "requests.view_sensitive"  # full keyno, evidence references, notes (audited)
    REVIEW_VIEW = "review.view"
    REVIEW_PROPOSE = "review.propose"
    REVIEW_DECIDE = "review.decide"  # approve / reject: web + MFA session only
    SUBSCRIPTIONS_VIEW = "subscriptions.view"
    AUDIT_VIEW = "audit.view"
    ADMINS_VIEW = "admins.view"
    ADMINS_MANAGE = "admins.manage"
    USERS_VIEW = "users.view"  # Telegram users list / detail / activity (0011)
    USERS_MANAGE = "users.manage"  # block / unblock users (0011)


P = Permission
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    # Only the owner adds admins or changes roles/status of admins (Telegram console decision).
    Role.ADMIN: frozenset(Permission) - {Permission.ADMINS_MANAGE},
    Role.SUPPORT: frozenset(
        {P.DASHBOARD_VIEW, P.REQUESTS_VIEW, P.REQUESTS_VIEW_SENSITIVE, P.REVIEW_VIEW, P.REVIEW_PROPOSE,
         P.SUBSCRIPTIONS_VIEW, P.USERS_VIEW}
    ),
    Role.VIEWER: frozenset({P.DASHBOARD_VIEW, P.REQUESTS_VIEW, P.SUBSCRIPTIONS_VIEW}),
}
LOWER_ROLES = frozenset({Role.SUPPORT, Role.VIEWER})


def has(role: Role | str, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[Role(role)]


def can_create(actor: Role | str, new_role: Role | str) -> bool:
    """Only the owner adds admins (any role); enforced again by trigger a11 (0011)."""
    Role(new_role)
    return Role(actor) is Role.OWNER


def can_manage(actor: Role | str, target_old: Role | str, target_new: Role | str | None = None) -> bool:
    """Change role/status/profile of *another* admin (self changes are always refused)."""
    Role(target_old)
    if target_new is not None:
        Role(target_new)
    return Role(actor) is Role.OWNER


def can_reactivate(actor: Role | str) -> bool:
    return Role(actor) is Role.OWNER
