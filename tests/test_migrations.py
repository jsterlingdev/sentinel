from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from sentinel.server.migrations import alembic_config
from sentinel.server.models import Base
from tests.conftest import TEST_DATABASE_URL


def _check(url: str) -> None:
    engine = create_engine(url)
    # Start from an empty schema (other tests may have used create_all on the same database).
    Base.metadata.drop_all(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS alembic_version"))

    cfg = alembic_config(url)
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == [], f"models drifted from migrations: {diff}"
    assert "incidents" in inspect(engine).get_table_names()

    command.downgrade(cfg, "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    engine.dispose()


def test_migrations_match_models_and_downgrade_sqlite(tmp_path: Path) -> None:
    _check(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")


@pytest.mark.skipif(TEST_DATABASE_URL.startswith("sqlite"), reason="set SENTINEL_TEST_DATABASE_URL to a PostgreSQL URL")
def test_migrations_match_models_and_downgrade_postgres() -> None:
    _check(TEST_DATABASE_URL)
