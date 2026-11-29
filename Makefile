.PHONY: install db dev worker migrate test lint format typecheck comments schema check

install:   ; uv sync
db:        ; docker compose up -d --wait db redis
dev:       ; uv run python manage.py runserver
worker:    ; uv run python manage.py db_worker --reload
migrate:   ; uv run python manage.py migrate
test:      ; uv run pytest --cov
lint:      ; uv run ruff check --ignore-noqa .
format:    ; uv run ruff format . && uv run ruff check --fix .
typecheck: ; uv run mypy .
comments:  ; uv run python scripts/check_no_comments.py
schema:    ; uv run python manage.py spectacular --validate --fail-on-warn --file openapi.yaml

check:
	uv run ruff format --check .
	uv run ruff check --ignore-noqa .
	uv run mypy .
	uv run python scripts/check_no_comments.py
	uv run python manage.py check
	uv run python manage.py makemigrations --check --dry-run
	uv run pytest
