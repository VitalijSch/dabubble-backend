.PHONY: install db dev server worker migrate demo-users test lint format format-check typecheck comments schema check

install:   ; uv sync
db:        ; docker compose up -d --wait db redis
dev:       ; $(MAKE) -j2 server worker
server:    ; uv run python manage.py runserver
worker:    ; uv run python manage.py db_worker --reload
migrate:   ; uv run python manage.py migrate
demo-users: ; uv run python manage.py create_demo_users
test:      ; uv run pytest --cov
lint:      ; uv run ruff check --ignore-noqa .
format:    ; uv run ruff format . && uv run ruff check --fix .
format-check: ; uv run ruff format --check .
typecheck: ; uv run mypy .
comments:  ; uv run python scripts/check_no_comments.py
schema:    ; uv run python manage.py spectacular --validate --fail-on-warn --file openapi.yaml

check: format-check lint typecheck comments
	uv run python manage.py check
	uv run python manage.py makemigrations --check --dry-run
	uv run pytest
