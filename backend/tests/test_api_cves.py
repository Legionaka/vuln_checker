"""HTTP tests for the public CVE feed and detail contract."""

from collections.abc import Generator
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.redis import get_redis
from app.main import app
from app.models import Advisory, Cve, SourceHealth, SourceRecord, VerificationEvent


class FakeRedis:
    """Minimal Redis INCR/EXPIRE fake for request-level rate-limit tests."""

    def __init__(self) -> None:
        self.values: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    def expire(self, _key: str, _seconds: int) -> bool:
        return True


@pytest.fixture
def api_client(db_session: Session) -> Generator[TestClient, None, None]:
    def override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    fake_redis = FakeRedis()
    app.dependency_overrides[get_redis] = lambda: fake_redis
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def _add_cve(
    session: Session,
    cve_id: str,
    *,
    title: str,
    status: str = "unverified",
    kev: bool = False,
    epss: Decimal | None = None,
    score: Decimal | None = None,
) -> Cve:
    cve = Cve(
        id=cve_id,
        title=title,
        description=f"Description for {title}.",
        status=status,
        confidence=55,
        cvss_score=score,
        in_kev=kev,
        epss_score=epss,
        source_count=1,
        affected=[{"vendor": "Example Vendor", "product": "Example Product", "versions": ["1.0"]}],
        fixed_versions=[],
        reference_links=[{"url": "https://vendor.example.invalid/fix", "label": "Vendor Advisory"}],
        published_at=datetime(2026, 11, 20, tzinfo=UTC),
        modified_at=datetime(2026, 11, 28, tzinfo=UTC),
        updated_at=datetime(2026, 11, 29, 10, 0, tzinfo=UTC),
    )
    session.add(cve)
    session.flush()
    return cve


def test_cve_feed_filters_search_and_returns_documented_shape(
    api_client: TestClient, db_session: Session
) -> None:
    _add_cve(
        db_session,
        "CVE-2026-32101",
        title="Remote code execution in Example Product",
        status="corroborated",
        kev=True,
        epss=Decimal("0.71"),
        score=Decimal("9.8"),
    )
    _add_cve(db_session, "CVE-2026-32102", title="Input validation in another product")

    response = api_client.get(
        "/api/v1/cves",
        params={
            "q": "Example Product",
            "status": "corroborated",
            "severity": "critical",
            "kev": "true",
            "min_epss": "0.7",
            "product": "Example Product",
            "vendor": "Example Vendor",
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["next_cursor"] is None
    assert len(body["items"]) == 1
    assert body["items"][0] == {
        "id": "CVE-2026-32101",
        "title": "Remote code execution in Example Product",
        "summary": "Description for Remote code execution in Example Product.",
        "details_source": None,
        "status": "corroborated",
        "confidence": 55,
        "cvss": {"score": 9.8, "severity": "critical"},
        "epss": 0.71,
        "kev": True,
        "source_count": 1,
        "source_family_count": 0,
        "updated_at": "2026-11-29T10:00:00Z",
    }
    assert datetime.fromisoformat(body["items"][0]["updated_at"]).astimezone(UTC) == datetime(
        2026, 11, 29, 10, 0, tzinfo=UTC
    )
    assert response.headers["X-RateLimit-Limit"] == "120"
    assert response.headers["X-RateLimit-Remaining"] == "119"
    assert "X-RateLimit-Reset" in response.headers


def test_cve_feed_cursor_paginates_without_duplicates(
    api_client: TestClient, db_session: Session
) -> None:
    for suffix in ("32101", "32102", "32103"):
        _add_cve(
            db_session,
            f"CVE-2026-{suffix}",
            title=f"Example vulnerability {suffix}",
        )

    first = api_client.get("/api/v1/cves", params={"limit": 1})
    assert first.status_code == 200
    cursor = first.json()["next_cursor"]
    assert cursor is not None

    second = api_client.get("/api/v1/cves", params={"limit": 1, "cursor": cursor})
    assert second.status_code == 200
    assert second.json()["items"][0]["id"] != first.json()["items"][0]["id"]
    assert second.json()["next_cursor"] is not None


def test_pending_cves_are_hidden_by_default_and_advisory_text_can_be_included(
    api_client: TestClient, db_session: Session
) -> None:
    cve = _add_cve(db_session, "CVE-2026-32104", title="Temporary title")
    cve.title = None
    cve.description = None
    cve.cvss_score = None
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-fixture-1234",
        cve_id=cve.id,
        payload={"type": "reviewed"},
        content_hash="a" * 64,
        fetched_at=datetime(2026, 11, 29, tzinfo=UTC),
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id="GHSA-fixture-1234",
            cve_id=cve.id,
            aliases=[cve.id],
            summary="Reviewed advisory title. Full reviewed advisory description.",
            url="https://github.com/advisories/GHSA-fixture-1234",
            affected=[],
            fixed_versions=[],
            source_record_id=record.id,
        )
    )
    db_session.flush()

    hidden = api_client.get("/api/v1/cves")
    included = api_client.get("/api/v1/cves", params={"include_pending": "true"})
    item = next(row for row in included.json()["items"] if row["id"] == cve.id)

    default_item = next(row for row in hidden.json()["items"] if row["id"] == cve.id)
    assert default_item["title"] == "Reviewed advisory title."
    assert item["title"] == "Reviewed advisory title."
    assert item["summary"] == "Reviewed advisory title. Full reviewed advisory description."
    assert item["details_source"] == "GitHub Security Advisories"


def test_pending_cve_with_cvss_but_no_usable_text_is_hidden_by_default(
    api_client: TestClient, db_session: Session
) -> None:
    cve = _add_cve(db_session, "CVE-2026-32105", title="Temporary title")
    cve.title = None
    cve.description = None
    cve.cvss_score = 7.2
    db_session.flush()

    hidden = api_client.get("/api/v1/cves")
    included = api_client.get("/api/v1/cves", params={"include_pending": "true"})

    assert cve.id not in {row["id"] for row in hidden.json()["items"]}
    assert cve.id in {row["id"] for row in included.json()["items"]}


def test_detail_and_events_show_attribution_and_audit_trail(
    api_client: TestClient, db_session: Session
) -> None:
    cve = _add_cve(
        db_session,
        "CVE-2026-32111",
        title="Example product flaw",
        status="corroborated",
    )
    record = SourceRecord(
        source="nvd",
        family="cve-record",
        external_id=cve.id,
        cve_id=cve.id,
        payload={
            "cve": {"references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-32111"}]}
        },
        content_hash="a" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    ghsa_health = db_session.get(SourceHealth, "ghsa")
    assert ghsa_health is not None
    ghsa_health.attribution_text = "Source: GitHub Security Advisories"
    advisory_record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-test-1234",
        cve_id=cve.id,
        payload={"id": "GHSA-test-1234"},
        content_hash="b" * 64,
        is_current=True,
    )
    db_session.add(advisory_record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id="GHSA-test-1234",
            cve_id=cve.id,
            aliases=[cve.id],
            summary="A tested security advisory",
            url="https://github.com/advisories/GHSA-test-1234",
            affected=[{"ecosystem": "PyPI", "package": "example-lib"}],
            fixed_versions=[{"package": "example-lib", "version": "2.0"}],
            source_record_id=advisory_record.id,
        )
    )
    db_session.add(
        VerificationEvent(
            cve_id=cve.id,
            old_status=None,
            new_status="corroborated",
            rule_id="r2_two_sources",
            evidence=[
                {
                    "source_record_id": record.id,
                    "source": "nvd",
                    "family": "cve-record",
                    "content_hash": "a" * 64,
                }
            ],
            confidence=55,
            reason="evidence_added",
        )
    )
    db_session.flush()

    detail = api_client.get("/api/v1/cves/cve-2026-32111")
    assert detail.status_code == 200
    detail_body = detail.json()
    assert detail_body["summary"] == "Description for Example product flaw."
    assert detail_body["details_source"] is None
    nvd_source = next(
        source for source in detail_body["sources"] if source["family"] == "cve-record"
    )
    assert nvd_source["name"] == "NVD"
    assert nvd_source["source_record_id"] == record.id
    assert nvd_source["link"].endswith("CVE-2026-32111")
    assert detail_body["rule"]["rule_id"] == "r2_two_sources"
    assert detail_body["advisories"][0]["external_id"] == "GHSA-test-1234"
    assert detail_body["advisories"][0]["attribution"] == "Source: GitHub Security Advisories"
    assert detail_body["links"][0]["url"] == "https://vendor.example.invalid/fix"

    events = api_client.get("/api/v1/cves/CVE-2026-32111/events")
    assert events.status_code == 200
    assert events.json()["items"][0]["evidence"] == [f"source_record:{record.id}"]
    assert events.json()["items"][0]["reason"] == "evidence_added"
    assert events.json()["items"][0]["rule_version"] == "1"

    sources = api_client.get(f"/api/v1/cves/{cve.id}/sources")
    assert sources.status_code == 200
    assert sources.json()["items"][0]["raw"] is None
    raw_sources = api_client.get(f"/api/v1/cves/{cve.id}/sources?raw=true")
    raw_nvd = next(
        item for item in raw_sources.json()["items"] if item["family"] == "cve-record"
    )
    assert raw_nvd["raw"]["cve"]["references"][0]["url"].endswith(cve.id)


def test_search_route_returns_the_feed_shape(api_client: TestClient, db_session: Session) -> None:
    _add_cve(db_session, "CVE-2026-32131", title="Searchable example vulnerability")
    response = api_client.get("/api/v1/search", params={"q": "searchable example"})
    assert response.status_code == 200
    assert response.json()["items"][0]["id"] == "CVE-2026-32131"


def test_search_finds_affected_product_terms(api_client: TestClient, db_session: Session) -> None:
    cve = _add_cve(
        db_session,
        "CVE-2026-32132",
        title="Generic security issue",
    )
    cve.affected = [{"vendor": "Acme", "product": "Searchable Widget"}]

    response = api_client.get("/api/v1/cves", params={"q": "Searchable Widget"})

    assert response.status_code == 200
    assert [item["id"] for item in response.json()["items"]] == ["CVE-2026-32132"]


def test_invalid_parameters_and_missing_cve_use_documented_errors(api_client: TestClient) -> None:
    invalid = api_client.get("/api/v1/cves", params={"status": "invented"})
    assert invalid.status_code == 400
    assert invalid.json() == {
        "error": {"code": "invalid_parameter", "message": "Invalid parameter."}
    }

    missing = api_client.get("/api/v1/cves/CVE-2026-32199")
    assert missing.status_code == 404
    assert missing.json() == {"error": {"code": "not_found", "message": "No CVE with that ID."}}


def test_frontend_origin_can_read_public_api(api_client: TestClient) -> None:
    response = api_client.options(
        "/api/v1/cves",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:3000"


def test_every_api_response_is_labelled_when_demo_mode_is_enabled(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The API explicitly labels demo responses without changing normal response schemas."""
    import app.main as main_module
    from app.core.config import Settings

    monkeypatch.setattr(main_module, "settings", Settings(live_demo=True))
    response = api_client.get("/api/v1/cves")
    assert response.headers["X-Data-Mode"] == "Demo data"


def test_public_cve_api_enforces_120_requests_per_minute(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_cve(db_session, "CVE-2026-32121", title="Limited request")
    monkeypatch.setattr("app.api.rate_limit.RATE_LIMIT", 1)
    assert api_client.get("/api/v1/cves").status_code == 200
    response = api_client.get("/api/v1/cves")
    assert response.status_code == 429
    assert response.json() == {
        "error": {
            "code": "rate_limited",
            "message": "Too many requests. Try again after the rate limit resets.",
        }
    }
    assert response.headers["Retry-After"]
