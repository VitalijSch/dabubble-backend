# 1. Reasons that used to live in code comments

Date: 2026-11-29

## Status

Accepted

## Context

The project follows `docs/CLEAN_CODE.md`: no comments and no docstrings in code or config. Most comments were removed because better names or tests now carry their meaning. Some explained a reason no name can carry: a law, a framework quirk or a deployment fact. Those reasons are kept here so they aren't lost.

## Decisions and their reasons

### Users and sign-up

- **Custom user model on `AbstractBaseUser`.** Users log in with their email and have one `full_name`. Building on `AbstractBaseUser` + `PermissionsMixin` (instead of `AbstractUser` with `username`, `first_name` and `last_name` set to `None`) keeps the model honest for the type checker. New user fields go on this model, not into a separate profile table.
- **Exactly one avatar.** A user has exactly one of an uploaded `avatar`, a `default_avatar` and a `google_picture_url` (Google accounts only, ADR 0004); a database constraint enforces it. `avatar_0` is the neutral placeholder, used when nobody picked one, for example for users created with `createsuperuser` or in the shell.
- **Uploads get a random file name.** The client's file name is never trusted or stored.
- **Privacy policy proof (GDPR Art. 5(2), accountability).** Every sign-up stores when the policy was accepted and which version (`PRIVACY_POLICY_VERSION`). Bump the version whenever the policy text changes. Users created outside the sign-up API have both fields empty.
- **The verification email is sent after the commit.** `transaction.on_commit` makes sure the background task never looks for a user that isn't in the database yet.
- **Verification tokens** reuse Django's password-reset token machinery. `email_verified_at` is part of the hash, so a link stops working once it was used, and every link expires after `EMAIL_VERIFICATION_LINK_LIFETIME` (3 days). ADR 0005 explains how each kind of link gets its own lifetime.
- **`sign-up/check/` is only a preview.** The frontend checks the first sign-up step before the avatar step, so problems like "email already in use" show right away. `sign-up/` checks everything again.
- **The password check is a field check**, not part of `validate`, so its messages come back together with the other field errors. It compares name and email as typed, before their own checks; that's good enough for a similarity check.
- **German password-similarity messages.** German declines the noun ("deiner E-Mail-Adresse", "deinem Namen"), so Django's message template can't simply be filled with a field name. The validator checks one attribute at a time to know which one matched. Outside German (the admin) Django's own message stays.

### Language

- Everything users see is German, including Django's and DRF's built-in messages. The admin is a staff tool and stays English (`EnglishAdminMiddleware`). `translation.override` restores the previous language afterwards, so English can't leak into the next request on the same thread.

### API and schema

- `openapi.yaml` is the contract the frontend generates its TypeScript types from. DRF's error bodies aren't described automatically, so endpoints add them with the helpers in `apps/core/openapi.py`. The 400 body is built from the serializer's writable fields, so it stays in sync when fields change.
- `COMPONENT_SPLIT_REQUEST` gives separate request and response components (`SignUpRequest` vs `User`): read-only fields aren't asked for in requests, and uploads are typed as binary. The frontend needs both for good generated types.
- Endpoints are grouped by feature ("auth", "me") instead of all under "v1".
- drf-spectacular takes endpoint and component descriptions from docstrings. Because the project has no docstrings, views pass `description=` to `extend_schema`, and serializers that need a component description set `__doc__ = ...` explicitly. These texts are API documentation for the frontend, not code comments; a test fails when `openapi.yaml` and the code disagree.
- A user with an uploaded avatar has `default_avatar: ""`; the serializer declares the field so the schema allows that value.
- Throttling: sign-up and email verification are public endpoints and have their own rates. The first-step check allows more requests than sign-up, because people fix typos a few times.

### Settings and deployment

- `daphne` must stay first in `INSTALLED_APPS`: it makes `runserver` serve ASGI (HTTP and WebSockets).
- In `config/asgi.py`, Django is set up before the Channels routing is imported, because the routing imports code that touches models.
- Passwords are hashed with Argon2; the other hashers stay so older hashes still verify and get upgraded on login. Tests use the MD5 hasher only to be fast.
- `.env` is read for local development only; real environments set variables directly, and those win.
- Local settings print emails to the console unless `DJANGO_LOCAL_SEND_EMAIL` is on.
- Production sits behind a TLS-terminating reverse proxy. `DJANGO_SECURE_HSTS_SECONDS` starts low on purpose; raise it to `31536000` once HTTPS works for the domain.
- **`HealthCheckMiddleware` comes first and answers `/health/` itself.** The container's health check calls `http://127.0.0.1:8000/health/`, without the proxy, so its host isn't in `DJANGO_ALLOWED_HOSTS` and it isn't HTTPS. Behind the host check and the HTTPS redirect it got `400`, and Docker marked a working container as unhealthy. Adding `127.0.0.1` to the allowed hosts was rejected, because every server would have to remember it, and the redirect would still send the check to HTTPS, which the container doesn't speak. The answer only says whether the API and its database work, so it is safe to give on any host.
- The Content Security Policy is strict, because the admin is the only HTML this API serves.
- Uploaded files go to Supabase Storage through its S3 API. Supabase has no S3 ACLs, so the bucket is private and URLs are signed and time-limited. The endpoint looks like `https://<project_ref>.storage.supabase.co/storage/v1/s3`.
- Sentry is only initialised when `SENTRY_DSN` is set and sends no user data by default (sentry-sdk 3).
- The CI pins `astral-sh/setup-uv` to a commit SHA (currently v10.4.0), because that action publishes no floating major tag.
- The Docker image installs dependencies before copying the code, so the dependency layer stays cached. `collectstatic` runs at build time with throwaway values, so no real secret is ever in the image. The same image runs the web server (Daphne, port 8000) and the background worker (`python manage.py db_worker`).

### Tooling

- Tests may use `assert` and fixed test passwords (`S101`, `S105`, `S106` are ignored in tests).
- `authlib`, `channels`, `daphne`, `environ` and `storages` ship no type hints, so mypy doesn't require them. Because `channels` is untyped, consumers may subclass its untyped classes.
- factory_boy's declaration classes have untyped constructors, so factories may call them.
- Django and DRF always pass `request` to views and the value to `validate_<field>` positionally; those signatures are fixed by the framework, so views (`views.py` or a `views/` package) may leave `request` unused and serializers may take a positional boolean.
- drf-spectacular's extension base classes have an untyped `__init_subclass__`, so `apps.core.schema_extensions` may call it. The module is loaded in `CoreConfig.ready()`, as drf-spectacular's docs recommend, because extensions register themselves when their class is created.
- The Claude Code format hook runs one fixed `uv` command, so Ruff's subprocess warnings don't apply there.

## Consequences

When one of these reasons changes, update this record in the same commit. New reasons that no name or test can carry get their own numbered ADR.
