"""FastAPI dependencies: database session, authentication, authorisation, rate limiting."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from sentinel.server.config import Settings
from sentinel.server.db import Database
from sentinel.server.models import Endpoint, User
from sentinel.server.ratelimit import SlidingWindowLimiter
from sentinel.server.rbac import Permission, has_permission
from sentinel.server.security import decode_access_token
from sentinel.server.services.ingest import authenticate_agent


def get_settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(request: Request) -> Iterator[Session]:
    database: Database = request.app.state.db
    session = database.session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


DbSession = Annotated[Session, Depends(get_db)]
AppSettings = Annotated[Settings, Depends(get_settings_dep)]


def client_ip(request: Request) -> str:
    # Behind a reverse proxy, run uvicorn with --proxy-headers --forwarded-allow-ips=<proxy>
    # so request.client reflects the real client; we never trust X-Forwarded-For blindly.
    return request.client.host if request.client else "unknown"


def limiter(request: Request) -> SlidingWindowLimiter:
    lim: SlidingWindowLimiter = request.app.state.limiter
    return lim


def enforce_rate_limit(request: Request, key: str, limit: int, window: float = 60.0) -> None:
    allowed, retry_after = limiter(request).hit(key, limit, window)
    if not allowed:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate limit exceeded",
            headers={"Retry-After": str(max(int(retry_after) + 1, 1))},
        )


_UNAUTHORIZED = HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated", headers={"WWW-Authenticate": "Bearer"})


def resolve_user(session: Session, token: str, secret: str) -> User | None:
    try:
        claims = decode_access_token(token, secret)
    except jwt.PyJWTError:
        return None
    user = session.get(User, claims.user_id)
    if user is None or not user.is_active or user.token_version != claims.token_version:
        return None
    return user


def get_current_user(
    request: Request,
    session: DbSession,
    settings: AppSettings,
    authorization: Annotated[str | None, Header()] = None,
) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise _UNAUTHORIZED
    user = resolve_user(session, authorization[7:].strip(), settings.secret_key.get_secret_value())
    if user is None:
        raise _UNAUTHORIZED
    enforce_rate_limit(request, f"user:{user.id}", settings.api_rate_limit)
    request.state.user = user
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require(permission: Permission) -> Callable[[User], User]:
    def checker(user: CurrentUser) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"missing permission: {permission.value}")
        return user

    return checker


def get_agent(
    request: Request,
    session: DbSession,
    settings: AppSettings,
    authorization: Annotated[str | None, Header()] = None,
    x_agent_id: Annotated[str | None, Header()] = None,
) -> Endpoint:
    if not authorization or not authorization.lower().startswith("bearer ") or not x_agent_id:
        raise _UNAUTHORIZED
    enforce_rate_limit(request, f"agent:{x_agent_id[:64]}", settings.ingest_rate_limit)
    endpoint = authenticate_agent(session, x_agent_id[:64], authorization[7:].strip())
    if endpoint is None:
        raise _UNAUTHORIZED
    return endpoint


CurrentAgent = Annotated[Endpoint, Depends(get_agent)]
