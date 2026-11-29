"""Tests for the database-backed API health endpoint."""

from collections.abc import Generator

from fastapi.testclient import TestClient

from app.core.db import get_db
from app.main import app


class HealthySession:
    """Small fake session for the health route's connectivity probe."""

    def execute(self, _statement: object) -> None:
        return None


class UnhealthySession:
    """Small fake session that simulates a database connection failure."""

    def execute(self, _statement: object) -> None:
        raise ConnectionError("database unavailable")


def test_health_returns_ok_when_database_query_succeeds() -> None:
    def override_db() -> Generator[HealthySession, None, None]:
        yield HealthySession()

    app.dependency_overrides[get_db] = override_db
    try:
        response = TestClient(app).get("/api/v1/health")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_health_returns_documented_error_when_database_query_fails() -> None:
    def override_db() -> Generator[UnhealthySession, None, None]:
        yield UnhealthySession()

    app.dependency_overrides[get_db] = override_db
    try:
        response = TestClient(app).get("/api/v1/health")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 500
    assert response.json() == {
        "error": {"code": "database_unavailable", "message": "Database unavailable."}
    }
