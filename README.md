# DABubble Backend

Django REST API and WebSocket server for the DABubble chat app (frontend: `../dabubble-frontend`).

**Stack:** Django 6.1 · Python 3.14 · PostgreSQL 19 · Redis 8 · Django REST Framework + drf-spectacular · Django Channels (Daphne) · Django Tasks (django-tasks-db) · Supabase Storage (S3 API) · managed with [uv](https://docs.astral.sh/uv/).

## Requirements

- [uv](https://docs.astral.sh/uv/getting-started/installation/)
- [Docker](https://docs.docker.com/get-docker/) (local PostgreSQL and Redis)

## Quick start

```bash
cp .env.example .env
make install
make db
make migrate
uv run python manage.py createsuperuser
make dev          # http://localhost:8000, with the background task worker
```

Useful URLs locally:

| URL | What |
|---|---|
| http://localhost:8000/health/ | Health check (`{"status": "ok"}`) |
| http://localhost:8000/admin/ | Django admin (log in with email) |
| http://localhost:8000/api/v1/me/ | Example endpoint: the logged-in user |
| http://localhost:8000/api/docs/ | Swagger UI (local only) |
| http://localhost:8000/api/schema/ | OpenAPI schema (local only) |
| ws://localhost:8000/ws/ping/ | Example WebSocket: send `{"type": "ping"}`, get `{"type": "pong"}` |

## Environment variables

`.env.example` lists every variable. Copy it to `.env` for local development; real environments set the variables directly.

| Variables | What they are for |
|---|---|
| `FRONTEND_URL` | Base URL of the Next.js frontend, used for links in emails. Required in production. |
| `DJANGO_CORS_ALLOWED_ORIGINS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `DJANGO_WEBSOCKET_ALLOWED_ORIGINS` | Frontend origins for CORS, CSRF and WebSocket origin checks. |
| `DJANGO_CSRF_COOKIE_DOMAIN` | Empty locally. In production, the shared parent domain (for example `.example.com`) when frontend and API run on different subdomains, so the frontend can read the `csrftoken` cookie. |
| `PRIVACY_POLICY_VERSION` | The privacy policy version the frontend shows, stored with each sign-up. Bump it on every policy change. |
| `DJANGO_LOCAL_SEND_EMAIL`, `DJANGO_DEFAULT_FROM_EMAIL`, `DJANGO_EMAIL_*` | Email. Production always sends over SMTP. Locally, emails are printed to the console unless `DJANGO_LOCAL_SEND_EMAIL=True`. With Gmail: host `smtp.gmail.com`, port 587, TLS on, the username is your Gmail address, the password is an app password (Google account → Security → App passwords), and `DJANGO_DEFAULT_FROM_EMAIL` must be the same Gmail address. |
| `SUPABASE_*` | Production only: Supabase Storage through its S3 API. Locally, uploads go to `./media`. |
| `SENTRY_DSN`, `DJANGO_SECURE_HSTS_SECONDS`, `DJANGO_LOG_LEVEL` | Production only and optional. |

## Commands

| Command | What it does |
|---|---|
| `make install` | Install all dependencies (`uv sync`) |
| `make db` | Start PostgreSQL and Redis in Docker and wait until healthy |
| `make dev` | Run the dev server and the background task worker together |
| `make server` | Run only the dev server (Daphne, HTTP + WebSockets) |
| `make worker` | Run only the background task worker (auto-reloads) |
| `make migrate` | Apply database migrations |
| `make test` | Run tests with coverage |
| `make lint` | Ruff lint |
| `make format` | Ruff format + auto-fix |
| `make typecheck` | mypy (strict) |
| `make comments` | Fail on any comment or docstring (see `docs/CLEAN_CODE.md`) |
| `make check` | Everything CI runs: format check, lint, mypy, comment check, Django checks, missing-migration check, tests |

## Project layout

```
config/
  settings/
    base.py         shared settings, everything from env
    local.py        development
    test.py         pytest
    production.py   deployment (security, CSP, SMTP, Supabase storage, Sentry)
  urls.py           HTTP routes
  routing.py        WebSocket routes
  asgi.py           HTTP + WebSocket entry point (production)
apps/
  core/             TimeStampedModel, health check, example WebSocket consumer
  users/            custom User model, sign-up, email verification, login/logout, guest login, /api/v1/me/
templates/          project templates (email/ for email bodies)
static/             project static files
```

## Frontend integration

- **Auth:** session cookies (see [ADR 0002](docs/adr/0002-login-with-session-cookies.md)). The frontend sends requests with `credentials: "include"`, and for unsafe methods it sends the `X-CSRFToken` header from the `csrftoken` cookie. Allowed frontend origins are set in `DJANGO_CORS_ALLOWED_ORIGINS`, `DJANGO_CSRF_TRUSTED_ORIGINS` and `DJANGO_WEBSOCKET_ALLOWED_ORIGINS`.
- **Login flow:** `GET /api/v1/auth/csrf/` once (sets the `csrftoken` cookie), then `POST /api/v1/auth/login/` with `{email, password}`; it answers with the user and sets the `sessionid` cookie. Logging in changes the CSRF token, so read the cookie on every request. `POST /api/v1/auth/logout/` ends the session.
- **Guest login:** `POST /api/v1/auth/guest-login/` (no body, same CSRF rules) creates a temporary guest account named "Gast" (`is_guest: true`) and logs it in. Guest accounts and their sessions end after 24 hours (see [ADR 0003](docs/adr/0003-guest-login.md)).
- **API contract:** [`openapi.yaml`](openapi.yaml) describes every endpoint: request fields, responses and error bodies. It's generated from the code with `make schema` and committed, so every API change shows up in the pull request diff. A test fails when it's out of date.
- **Browse it:** http://localhost:8000/api/docs/ (Swagger UI, local only) lists every endpoint and lets you try it.
- **TypeScript types:** the frontend generates its types from `openapi.yaml` (see the frontend README); never write API types by hand.
- **Errors:** `400` returns messages per field, `{"email": ["…"], "non_field_errors": ["…"]}`, or `{"detail": "…"}` when the request was well-formed but refused (for example a wrong password). Other errors (`403` not logged in or CSRF check failed, `429` too many requests) return `{"detail": "…"}`. All messages are German and ready to show.
- **WebSockets:** connect to `/ws/...`. The session cookie authenticates the user. In production, serve frontend and API under the same site (for example `app.example.com` and `api.example.com`) so the cookie is sent.

## Deployment (company VM)

The `Dockerfile` builds one image used for two processes:

| Process | Command |
|---|---|
| web | default `CMD`: `daphne --bind 0.0.0.0 --port 8000 --proxy-headers config.asgi:application` |
| worker | `python manage.py db_worker` |

Also needed: PostgreSQL 15 or newer, Redis (Channels layer and rate-limit cache), and a reverse proxy (nginx or Caddy) that terminates TLS, forwards `X-Forwarded-Proto` and passes WebSocket upgrades for `/ws/`. The proxy must **overwrite** `X-Forwarded-For` with the client address (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`), otherwise clients can fake their address and escape the rate limits.

1. Set the environment variables from `.env.example` on the server. Production requires `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`, `DATABASE_URL`, `REDIS_URL`, `DJANGO_EMAIL_HOST` (plus credentials), the `SUPABASE_*` storage variables and the frontend origins. `SENTRY_DSN` is optional.
2. Run migrations as a **separate release step** before starting the new version, never on every container start:
   `docker run --rm --env-file .env dabubble-backend python manage.py migrate`
3. Verify the configuration: `docker run --rm --env-file .env dabubble-backend python manage.py check --deploy`
4. Start or restart `web` and `worker`.
5. After HTTPS is confirmed working, raise `DJANGO_SECURE_HSTS_SECONDS` to `31536000`.

Supabase Storage: enable the S3 connection in the Supabase dashboard (Storage → Settings), create S3 access keys there and a **private** bucket. Copy the endpoint and region into the `SUPABASE_*` variables. The keys bypass Row Level Security, so keep them server-side only.
