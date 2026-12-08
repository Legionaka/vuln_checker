"""Public metadata and changelog endpoints."""

from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.main import app
from app.models import Cve, SourceHealth, VerificationEvent


def test_meta_sources_marks_never_attempted_without_changing_state(db_session: Session) -> None:
    db_session.add(
        SourceHealth(
            source="untried",
            family="advisory",
            display_name="Untried Source",
            state="offline",
            poll_interval_seconds=3600,
            last_failure_at=datetime(2026, 12, 6, 12, tzinfo=UTC),
            last_failure_reason="ConnectError",
        )
    )
    db_session.flush()
    app.dependency_overrides[get_db] = lambda: db_session
    try:
        response = TestClient(app).get("/api/v1/meta/sources")
    finally:
        app.dependency_overrides.clear()
    item = next(item for item in response.json()["items"] if item["source"] == "untried")
    assert item["state"] == "offline"
    assert item["state_label"] == "Not checked yet"
    assert item["last_attempt_at"] is None
    assert item["last_failure_at"] == "2026-12-06T12:00:00Z"
    assert item["last_failure_reason"] == "ConnectError"


def test_meta_rules_exposes_five_rules_and_configured_weights() -> None:
    response = TestClient(app).get("/api/v1/meta/rules")
    payload = response.json()
    assert [item["order"] for item in payload["items"]] == [1, 2, 3, 4, 5]
    assert payload["no_match"]["rule_id"] == "no_match"
    assert set(payload["confidence_weights"]) == {
        "source_authority", "corroboration", "kev", "epss", "freshness"
    }


def test_changelog_has_descending_id_cursor(db_session: Session) -> None:
    db_session.add(Cve(id="CVE-2025-88123"))
    db_session.flush()
    timestamp = datetime.now(UTC)
    db_session.add_all(
        [
            VerificationEvent(
                cve_id="CVE-2025-88123", old_status=None, new_status="unverified",
                rule_id="no_match", reason="initial", evidence=[], confidence=20,
                created_at=timestamp,
            )
            for _ in range(3)
        ]
    )
    db_session.add_all(
        [
            VerificationEvent(
                cve_id="CVE-2025-88123", old_status="corroborated", new_status="unverified",
                rule_id=rule_id, rule_version="2", reason="rule_change", evidence=[], confidence=20,
                created_at=timestamp,
            )
            for rule_id in ("r2_two_sources", "r3_vendor_advisory")
        ]
    )
    db_session.flush()
    app.dependency_overrides[get_db] = lambda: db_session
    try:
        client = TestClient(app)
        first = client.get("/api/v1/changelog?limit=2").json()
        second = client.get(
            f"/api/v1/changelog?limit=2&cursor={first['next_cursor']}"
        ).json()
        all_evidence = client.get("/api/v1/changelog?limit=10").json()
        rule_groups = client.get("/api/v1/changelog/rule-re-evaluations").json()
    finally:
        app.dependency_overrides.clear()
    assert len(first["items"]) == 2
    assert first["items"][0]["id"] > first["items"][1]["id"]
    assert len(second["items"]) == 1
    assert second["items"][0]["reason"] == "initial"
    assert second["items"][0]["rule_version"] == "1"
    assert all(item["reason"] != "rule_change" for item in all_evidence["items"])
    assert rule_groups["items"][0]["rule_version"] == "2"
    assert rule_groups["items"][0]["count"] == 2
    assert rule_groups["items"][0]["rule_ids"] == ["r2_two_sources", "r3_vendor_advisory"]
