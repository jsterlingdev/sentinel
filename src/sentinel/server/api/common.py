"""Shared helpers for routers."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any

from fastapi import HTTPException, Query, status
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from sentinel.common.timeutil import utcnow
from sentinel.server.models import Endpoint

PageNum = Annotated[int, Query(ge=1, le=100_000)]
PageSize = Annotated[int, Query(ge=1, le=200)]
DemoFilter = Annotated[str, Query(pattern="^(all|real|demo)$")]


def paginate(session: Session, stmt: Select[Any], page: int, page_size: int) -> tuple[list[Any], int]:
    total = session.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    items = list(session.scalars(stmt.limit(page_size).offset((page - 1) * page_size)).unique())
    return items, total


def apply_demo_filter(stmt: Select[Any], column: Any, demo: str) -> Select[Any]:
    if demo == "real":
        return stmt.where(column.is_(False))
    if demo == "demo":
        return stmt.where(column.is_(True))
    return stmt


def like_term(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped[:200]}%"


def endpoint_status(ep: Endpoint, offline_after_seconds: int) -> str:
    if ep.revoked:
        return "revoked"
    if ep.last_seen_at is None:
        return "pending"
    if utcnow() - ep.last_seen_at > timedelta(seconds=offline_after_seconds) or ep.offline_alerted:
        return "offline"
    return "online"


def not_found(what: str) -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, f"{what} not found")


def get_or_404[T](session: Session, model: type[T], ident: Any, what: str) -> T:
    obj = session.get(model, ident)
    if obj is None:
        raise not_found(what)
    return obj
