"""Shared PostgreSQL test fixtures."""

import uuid
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from alembic import command
from app.core.config import get_settings


@pytest.fixture(scope="session")
def test_database_url() -> Generator[str, None, None]:
    """Create a disposable PostgreSQL database for tests, isolated from local seeds."""

    app_url = make_url(get_settings().database_url)
    admin_url = app_url.set(database="postgres")
    database_name = f"vulnwatch_test_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    migration_url = app_url.set(database=database_name).render_as_string(hide_password=False)
    backend_dir = Path(__file__).resolve().parents[1]
    try:
        with admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{database_name}"')
        config = Config(str(backend_dir / "alembic.ini"))
        config.set_main_option("script_location", str(backend_dir / "alembic"))
        config.attributes["database_url"] = migration_url
        command.upgrade(config, "head")
        yield migration_url
    finally:
        admin_engine.dispose()
        cleanup_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with cleanup_engine.connect() as connection:
                connection.exec_driver_sql(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
                    (database_name,),
                )
                connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{database_name}"')
        finally:
            cleanup_engine.dispose()


@pytest.fixture
def db_session(test_database_url: str) -> Generator[Session, None, None]:
    """Yield a rollback-only transaction on the disposable PostgreSQL test database."""

    engine = create_engine(test_database_url)
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        engine.dispose()
