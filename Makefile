.PHONY: up down migrate test lint seed ingest-live-smoke ingest-live-radar-smoke ingest-live-abusech-smoke enrich-kev nvd-backfill reverify-all verify-consistency live-demo-on live-demo-off

up:
	docker compose up --build -d

down:
	docker compose down

migrate:
	docker compose exec api alembic upgrade head

test:
	docker compose exec api pytest

lint:
	docker compose exec api ruff check app tests
	docker compose exec api mypy app

seed:
	docker compose exec api python -m app.seed $(if $(filter 1,$(ALLOW_FIXTURE_SEED)),--allow-fixtures)

ingest-live-smoke:
	docker compose exec api python -m app.ingestion.live_smoke

ingest-live-radar-smoke:
	docker compose exec api python -m app.ingestion.radar_smoke

ingest-live-abusech-smoke:
	docker compose exec api python -m app.ingestion.abusech_smoke

enrich-kev:
	docker compose exec api python -m app.tasks.enrich_kev

nvd-backfill:
	docker compose exec api celery -A app.tasks.celery_app:celery_app call vulnwatch.dispatch_nvd_backfill

reverify-all:
	docker compose exec api python -m app.tasks.reverify_all --batch-size 500

verify-consistency:
	docker compose exec api python -m app.tasks.verify_consistency

live-demo-on:
	docker compose run --rm --no-deps -T -v .:/workspace -w /workspace api python scripts/toggle_live_demo.py true
	docker compose up -d --force-recreate api worker beat frontend
	docker compose exec -T api python -m app.tasks.live_demo --write

live-demo-off:
	docker compose run --rm --no-deps -T -v .:/workspace -w /workspace api python scripts/toggle_live_demo.py false
	docker compose run --rm api python -m app.tasks.live_demo --clear
	docker compose up -d --force-recreate api worker beat frontend
