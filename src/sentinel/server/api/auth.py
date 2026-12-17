"""Authentication and user management."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from sentinel.common.timeutil import utcnow
from sentinel.server import audit
from sentinel.server.api.common import get_or_404
from sentinel.server.api.deps import AppSettings, CurrentUser, DbSession, client_ip, enforce_rate_limit, require
from sentinel.server.api.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    TokenResponse,
    UserCreate,
    UserOut,
    UserUpdate,
)
from sentinel.server.models import Role, User
from sentinel.server.rbac import ROLE_PERMISSIONS, Permission
from sentinel.server.security import (
    PasswordPolicyError,
    create_access_token,
    hash_password,
    password_needs_rehash,
    validate_password_strength,
    verify_password,
)

router = APIRouter(tags=["auth"])
_GENERIC_LOGIN_ERROR = "invalid username or password"


@router.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, session: DbSession, settings: AppSettings) -> TokenResponse:
    ip = client_ip(request)
    enforce_rate_limit(request, f"login:{ip}", settings.login_rate_limit)
    user = session.scalars(select(User).where(User.username == body.username)).first()
    now = utcnow()

    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(body.password, None)  # equalise timing
        audit.record(session, action="auth.login", actor=body.username, outcome="locked", ip_address=ip)
        session.commit()
        # Same message as a bad password so lockout state does not leak account existence.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _GENERIC_LOGIN_ERROR)

    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        if user is not None and user.is_active:
            user.failed_login_count += 1
            if user.failed_login_count >= settings.lockout_threshold:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_login_count = 0
                audit.record(
                    session,
                    action="auth.lockout",
                    actor=user,
                    ip_address=ip,
                    details={"minutes": settings.lockout_minutes},
                )
        audit.record(session, action="auth.login", actor=body.username, outcome="failure", ip_address=ip)
        session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _GENERIC_LOGIN_ERROR)

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    audit.record(session, action="auth.login", actor=user, ip_address=ip)
    token = create_access_token(
        user_id=user.id,
        role=user.role,
        token_version=user.token_version,
        secret=settings.secret_key.get_secret_value(),
        minutes=settings.access_token_minutes,
    )
    return TokenResponse(
        access_token=token,
        expires_in=settings.access_token_minutes * 60,
        user=UserOut.model_validate(user),
        permissions=sorted(p.value for p in ROLE_PERMISSIONS[user.role]),
    )


@router.get("/auth/me", response_model=TokenResponse)
def me(user: CurrentUser, request: Request) -> TokenResponse:
    token = request.headers.get("authorization", "")[7:]
    return TokenResponse(
        access_token=token,
        expires_in=0,
        user=UserOut.model_validate(user),
        permissions=sorted(p.value for p in ROLE_PERMISSIONS[user.role]),
    )


@router.post("/auth/change-password", status_code=204)
def change_password(body: ChangePasswordRequest, user: CurrentUser, session: DbSession, request: Request) -> None:
    if not verify_password(body.current_password, user.password_hash):
        audit.record(
            session, action="auth.change_password", actor=user, outcome="failure", ip_address=client_ip(request)
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "current password is incorrect")
    try:
        validate_password_strength(body.new_password, user.username)
    except PasswordPolicyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1  # revoke all existing sessions
    audit.record(session, action="auth.change_password", actor=user, ip_address=client_ip(request))


AdminUser = Annotated[User, Depends(require(Permission.USER_MANAGE))]


@router.get("/users", response_model=list[UserOut])
def list_users(session: DbSession, _: CurrentUser) -> list[User]:
    # Every authenticated user may list users (needed to pick incident assignees);
    # only the fields in UserOut are exposed.
    return list(session.scalars(select(User).order_by(User.username)))


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, admin: AdminUser, session: DbSession, request: Request) -> User:
    if session.scalars(select(User).where(User.username == body.username)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "username already exists")
    try:
        validate_password_strength(body.password, body.username)
    except PasswordPolicyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    user = User(
        username=body.username,
        password_hash=hash_password(body.password),
        role=body.role,
        email=body.email,
        full_name=body.full_name,
    )
    session.add(user)
    session.flush()
    audit.record(
        session,
        action="user.create",
        actor=admin,
        target_type="user",
        target_id=user.id,
        ip_address=client_ip(request),
        details={"username": user.username, "role": user.role.value},
    )
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserUpdate, admin: AdminUser, session: DbSession, request: Request) -> User:
    user = get_or_404(session, User, user_id, "user")
    changes: dict[str, object] = {}
    if user.id == admin.id and (body.role not in (None, Role.ADMIN) or body.is_active is False):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "you cannot demote or deactivate yourself")
    if body.role is not None and body.role != user.role:
        changes["role"] = f"{user.role.value}->{body.role.value}"
        user.role = body.role
        user.token_version += 1
    if body.is_active is not None and body.is_active != user.is_active:
        changes["is_active"] = body.is_active
        user.is_active = body.is_active
        user.token_version += 1
    if body.full_name is not None:
        user.full_name = body.full_name
    if body.email is not None:
        user.email = body.email
    if body.password is not None:
        try:
            validate_password_strength(body.password, user.username)
        except PasswordPolicyError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        user.password_hash = hash_password(body.password)
        user.token_version += 1
        user.locked_until = None
        changes["password"] = "reset"  # noqa: S105 - audit marker, not a credential
    audit.record(
        session,
        action="user.update",
        actor=admin,
        target_type="user",
        target_id=user.id,
        ip_address=client_ip(request),
        details=changes,
    )
    return user
