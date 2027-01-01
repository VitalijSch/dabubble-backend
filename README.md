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
make demo-users
uv run python manage.py createsuperuser
make dev          # http://localhost:8000, with the background task worker
```

Useful URLs locally:

| URL | What |
|---|---|
| http://localhost:8000/health/ | Health check (`{"status": "ok"}`) |
| http://localhost:8000/admin/ | Django admin (log in with email) |
| http://localhost:8000/api/v1/me/ | The logged-in user (`403` when nobody is logged in) |
| http://localhost:8000/api/docs/ | Swagger UI (local only) |
| http://localhost:8000/api/schema/ | OpenAPI schema (local only) |
| ws://localhost:8000/ws/ping/ | Example WebSocket: send `{"type": "ping"}`, get `{"type": "pong"}` |

## Environment variables

`.env.example` lists every variable. Copy it to `.env` for local development; real environments set the variables directly.

| Variables | What they are for |
|---|---|
| `FRONTEND_URL` | Base URL of the Next.js frontend, used for links in emails and for the redirect after Google login. Required in production. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | OAuth client for "Log in with Google" (see [Google login setup](#google-login-setup)). Required in production; locally only needed to try Google login. |
| `DJANGO_CORS_ALLOWED_ORIGINS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `DJANGO_WEBSOCKET_ALLOWED_ORIGINS` | Frontend origins for CORS, CSRF and WebSocket origin checks. |
| `DJANGO_CSRF_COOKIE_DOMAIN` | Empty locally. In production, the shared parent domain (for example `.example.com`) when frontend and API run on different subdomains, so the frontend can read the `csrftoken` cookie. |
| `PRIVACY_POLICY_VERSION` | The privacy policy version the frontend shows, stored with each sign-up. Bump it on every policy change. |
| `DJANGO_LOCAL_SEND_EMAIL`, `DJANGO_DEFAULT_FROM_EMAIL`, `DJANGO_EMAIL_*` | Email. Production always sends over SMTP. Locally, emails are printed to the console unless `DJANGO_LOCAL_SEND_EMAIL=True`. With Gmail: host `smtp.gmail.com`, port 587, TLS on, the username is your Gmail address, the password is an app password (Google account → Security → App passwords), and `DJANGO_DEFAULT_FROM_EMAIL` must be the same Gmail address. |
| `SUPABASE_*` | Production only: Supabase Storage through its S3 API. Locally, uploads go to `./media`. |
| `SENTRY_DSN`, `SENTRY_ENVIRONMENT`, `SENTRY_TRACES_SAMPLE_RATE` | Production only and optional: error reports to Sentry. Without `SENTRY_DSN` nothing is sent. The sample rate goes from `0.0` (no performance traces) to `1.0` (all). |
| `DJANGO_SECURE_SSL_REDIRECT`, `DJANGO_SECURE_HSTS_SECONDS` | Production only and optional: redirect HTTP to HTTPS (on by default), and how long browsers remember to use HTTPS only. |
| `DJANGO_API_DOCS_ENABLED` | Optional: serve Swagger UI and the OpenAPI schema. Off by default, always on with the local settings. |
| `DJANGO_CONN_MAX_AGE`, `DJANGO_LOG_LEVEL` | Optional: how many seconds a database connection stays open for reuse (`60`), and the log level (`INFO`). |

## Commands

| Command | What it does |
|---|---|
| `make install` | Install all dependencies (`uv sync`) |
| `make db` | Start PostgreSQL and Redis in Docker and wait until healthy |
| `make dev` | Run the dev server and the background task worker together |
| `make server` | Run only the dev server (Daphne, HTTP + WebSockets) |
| `make worker` | Run only the background task worker (auto-reloads) |
| `make migrate` | Apply database migrations |
| `make demo-users` | Create the demo users new guests are friends with (safe to run again) |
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
  users/            custom User model, sign-up, email verification, login/logout, guest login, Google login, password reset, profile and email change (/api/v1/me/)
  friends/          friendships, invitations, who a user can see (/api/v1/friends/)
  notifications/    live events to the browser (/ws/notifications/)
  presence/         who is online, counted from the open notification WebSockets
templates/          project templates (email/ for email bodies)
static/             project static files
```

## Frontend integration

- **Auth:** session cookies (see [ADR 0002](docs/adr/0002-login-with-session-cookies.md)). The frontend sends requests with `credentials: "include"`, and for unsafe methods it sends the `X-CSRFToken` header from the `csrftoken` cookie. Allowed frontend origins are set in `DJANGO_CORS_ALLOWED_ORIGINS`, `DJANGO_CSRF_TRUSTED_ORIGINS` and `DJANGO_WEBSOCKET_ALLOWED_ORIGINS`.
- **Sign-up:** `POST /api/v1/auth/sign-up/check/` checks the first step (`full_name`, `email`, `password`, `accept_privacy_policy`) without saving, then `POST /api/v1/auth/sign-up/` sends the same fields plus either `avatar` (an image, as `multipart/form-data`) or `default_avatar`. The email links to `{FRONTEND_URL}/verify-email?uid=…&token=…`; that page sends both to `POST /api/v1/auth/verify-email/`. Logging in works only after that.
- **Login flow:** `GET /api/v1/auth/csrf/` once (sets the `csrftoken` cookie), then `POST /api/v1/auth/login/` with `{email, password}`; it answers with the user and sets the `sessionid` cookie. Logging in changes the CSRF token, so read the cookie on every request. `POST /api/v1/auth/logout/` ends the session.
- **Guest login:** `POST /api/v1/auth/guest-login/` (no body, same CSRF rules) creates a temporary guest account named "Gast" (`is_guest: true`) and logs it in. Guest accounts and their sessions end after 24 hours (see [ADR 0003](docs/adr/0003-guest-login.md)).
- **Google login:** the "Anmelden mit Google" button is a plain link to `GET /api/v1/auth/google/` on the API (not a `fetch`). The backend talks to Google and finally redirects the browser to `{FRONTEND_URL}/login/google?result=success` with the session cookie set, or to `{FRONTEND_URL}/login/google?error=<reason>` with `cancelled`, `emailNotVerified`, `tooManyRequests` or `failed`. Google's tokens never reach the browser (see [ADR 0004](docs/adr/0004-google-login.md)).
- **Password reset:** `POST /api/v1/auth/password-reset/` with `{email}` always answers `202`, whether or not an account exists. The email links to `{FRONTEND_URL}/reset-password?uid=…&token=…`. That page asks `POST /api/v1/auth/password-reset/check/` whether the link still works and sends `uid`, `token` and `new_password` to `POST /api/v1/auth/password-reset/confirm/`. Every session ends and the user logs in again (see [ADR 0005](docs/adr/0005-password-reset.md)).
- **Profile:** `GET /api/v1/me/` returns the logged-in user, and `PATCH /api/v1/me/` changes `full_name` and the avatar. The email changes in two steps: `POST /api/v1/me/email/` with the new `email` and the current `password` sends a link to `{FRONTEND_URL}/confirm-email-change?uid=…&token=…`, and that page sends both to `POST /api/v1/me/email/confirm/`. Guests and Google accounts can't change their profile and get `403` (see [ADR 0006](docs/adr/0006-profile-editing.md)).
- **API contract:** [`openapi.yaml`](openapi.yaml) describes every endpoint: request fields, responses and error bodies. It's generated from the code with `make schema` and committed, so every API change shows up in the pull request diff. A test fails when it's out of date.
- **Browse it:** http://localhost:8000/api/docs/ (Swagger UI, local only) lists every endpoint and lets you try it.
- **TypeScript types:** the frontend generates its types from `openapi.yaml` (see the frontend README); never write API types by hand.
- **Errors:** `400` returns messages per field, `{"email": ["…"], "non_field_errors": ["…"]}`, or `{"detail": "…"}` when the request was well-formed but refused (for example a wrong password). Other errors (`403` not logged in or CSRF check failed, `429` too many requests) return `{"detail": "…"}`. All messages are German and ready to show.
- **Friends:** `GET /api/v1/friends/` returns the logged-in user first (`is_you: true`), then their friends. Invite someone with `POST /api/v1/friends/invitations/` and `{email}`, read the waiting ones from `invitations/received/` and `invitations/sent/`, and answer with `POST invitations/{id}/accept/` or `DELETE invitations/{id}/` (declines a received one, withdraws a sent one). `DELETE /api/v1/friends/{user_id}/` ends a friendship. Guests can't invite or be invited (see [ADR 0007](docs/adr/0007-friends.md)).
- **WebSockets:** connect to `/ws/...`. The session cookie authenticates the user. In production, serve frontend and API under the same site (for example `app.example.com` and `api.example.com`) so the cookie is sent.
- **Live updates:** after login, open `/ws/notifications/` once per tab. Events like `{"type": "friend_invitation.sent", "invitation_id": 42}` only say what changed: refetch the matching lists on each event and after every reconnect (see [ADR 0008](docs/adr/0008-live-updates-over-websockets.md)).
- **Online status:** `GET /api/v1/friends/` returns `is_online` for each person and lists online friends before offline ones. Refetch it on `friend.online` and `friend.offline` (see [ADR 0009](docs/adr/0009-online-status.md)).

## Google login setup

1. In the [Google Cloud Console](https://console.cloud.google.com/), open **APIs & Services → OAuth consent screen** and configure it (scopes `openid`, `email`, `profile`).
2. Under **APIs & Services → Credentials**, create an **OAuth client ID** of type **Web application**.
3. Add these **Authorized redirect URIs**, exactly, with the trailing slash:

   | Environment | Redirect URI |
   |---|---|
   | Local | `http://localhost:8000/api/v1/auth/google/callback/` |
   | Production | `https://<api-domain>/api/v1/auth/google/callback/` (the host the API is served on, for example `https://api.example.com/api/v1/auth/google/callback/`) |

   No "Authorized JavaScript origins" are needed: the browser never talks to Google's API.
4. Put the client ID and secret into `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` (`.env` locally, the server's environment in production).

The backend builds the redirect URI from the request, so in production the reverse proxy must pass the original `Host` and `X-Forwarded-Proto: https`, or Google rejects the login with `redirect_uri_mismatch`.

## Deployment (company VM)

The `Dockerfile` builds one image used for two processes:

| Process | Command |
|---|---|
| web | default `CMD`: `daphne --bind 0.0.0.0 --port 8000 --proxy-headers config.asgi:application` |
| worker | `python manage.py db_worker` |

Also needed: PostgreSQL 15 or newer, Redis (Channels layer and rate-limit cache), and a reverse proxy (nginx or Caddy) that terminates TLS, forwards `X-Forwarded-Proto` and passes WebSocket upgrades for `/ws/`. The proxy must **overwrite** `X-Forwarded-For` with the client address (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`), otherwise clients can fake their address and escape the rate limits.

The image has a health check: Docker calls `/health/` inside the web container every 30 seconds. The worker serves no HTTP, so start it with `--no-healthcheck`, or Docker reports it as unhealthy.

1. Set the environment variables from `.env.example` on the server. Production requires `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`, `DATABASE_URL`, `REDIS_URL`, `FRONTEND_URL`, `DJANGO_EMAIL_HOST` (plus credentials), `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, the `SUPABASE_*` storage variables and the frontend origins. `SENTRY_DSN` is optional.
2. Run migrations as a **separate release step** before starting the new version, never on every container start:
   `docker run --rm --env-file .env dabubble-backend python manage.py migrate`
   then create the demo users, which keeps existing ones:
   `docker run --rm --env-file .env dabubble-backend python manage.py create_demo_users`
3. Verify the configuration: `docker run --rm --env-file .env dabubble-backend python manage.py check --deploy`
4. Start or restart `web` and `worker`.
5. After HTTPS is confirmed working, raise `DJANGO_SECURE_HSTS_SECONDS` to `31536000`.

Supabase Storage: enable the S3 connection in the Supabase dashboard (Storage → Settings), create S3 access keys there and a **private** bucket. Copy the endpoint and region into the `SUPABASE_*` variables. The keys bypass Row Level Security, so keep them server-side only.
