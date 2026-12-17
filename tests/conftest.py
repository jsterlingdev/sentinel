from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from sentinel.common.schemas import HostInfo, Metrics, TelemetryBatch
from sentinel.server.app import create_app
from sentinel.server.config import Settings
from sentinel.server.db import Base, Database
from sentinel.server.models import Role, User
from sentinel.server.security import hash_password

PASSWORDS = {
    "admin": "Adm1n-Passw0rd!",
    "analyst": "Analyst-Passw0rd!",
    "viewer": "Viewer-Passw0rd!",
    "admin2": "Adm1n2-Passw0rd!",
}


# The suite runs on in-memory SQLite by default. CI also runs it against PostgreSQL by setting
# SENTINEL_TEST_DATABASE_URL (each test then starts from freshly created tables).
TEST_DATABASE_URL = os.environ.get("SENTINEL_TEST_DATABASE_URL", "sqlite://")


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,  # never pick up a developer's local .env  # type: ignore[call-arg]
        environment="test",
        database_url=TEST_DATABASE_URL,
        secret_key="test-secret-key-0123456789abcdef0123456789",  # type: ignore[arg-type]
        scheduler_enabled=False,
        json_logs=False,
        log_level="WARNING",
        cors_origins=["http://testserver"],
    )


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    database = Database(settings.database_url)
    if not settings.database_url.startswith("sqlite"):
        Base.metadata.drop_all(database.engine)
    database.create_all()
    with database.session() as s:
        for name, role in (
            ("admin", Role.ADMIN),
            ("analyst", Role.ANALYST),
            ("viewer", Role.VIEWER),
            ("admin2", Role.ADMIN),
        ):
            s.add(User(username=name, role=role, password_hash=hash_password(PASSWORDS[name])))
    yield database
    database.engine.dispose()


@pytest.fixture
def session(db: Database) -> Iterator[Session]:
    s = db.session_factory()
    try:
        yield s
    finally:
        s.rollback()
        s.close()


@pytest.fixture
def client(settings: Settings, db: Database) -> Iterator[TestClient]:
    app = create_app(settings, db)
    with TestClient(app) as c:
        yield c


def login(client: TestClient, username: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORDS[username]})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture
def admin_h(client: TestClient) -> dict[str, str]:
    return login(client, "admin")


@pytest.fixture
def analyst_h(client: TestClient) -> dict[str, str]:
    return login(client, "analyst")


@pytest.fixture
def viewer_h(client: TestClient) -> dict[str, str]:
    return login(client, "viewer")


def host(name: str = "test-host", os_family: str = "linux") -> HostInfo:
    return HostInfo(
        hostname=name,
        os_family=os_family,
        os_name=os_family.title(),
        os_version="1",
        boot_time=datetime(2026, 1, 1, tzinfo=UTC),
    )


def make_batch(at: datetime | None = None, **kwargs: Any) -> TelemetryBatch:
    at = at or datetime.now(UTC)
    data: dict[str, Any] = {
        "agent_version": "test",
        "collected_at": at,
        "host": kwargs.pop("host", host()),
        "metrics": Metrics(
            cpu_percent=10, memory_percent=40, memory_total_bytes=1, uptime_seconds=10, process_count=10
        ),
    }
    data.update(kwargs)
    return TelemetryBatch(**data)


def enroll_agent(client: TestClient, admin_headers: dict[str, str], hostname: str = "agent-host") -> dict[str, str]:
    tok = client.post("/api/v1/enrollment-tokens", json={"hours": 1}, headers=admin_headers).json()["token"]
    resp = client.post(
        "/api/v1/agents/enroll",
        json={"enrollment_token": tok, "agent_version": "test", "host": host(hostname).model_dump(mode="json")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {"Authorization": f"Bearer {body['agent_key']}", "X-Agent-Id": body["agent_id"]}


def past(minutes: int) -> datetime:
    return datetime.now(UTC) - timedelta(minutes=minutes)
