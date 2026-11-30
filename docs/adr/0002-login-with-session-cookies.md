# 2. Login with session cookies

Date: 2026-11-30

## Status

Accepted

## Context

Users log in with email and password from the Next.js frontend. The API already authenticated with Django sessions, and Channels authenticates WebSockets from the same session cookie. The login had to be safe against the usual attacks: password guessing, credential stuffing, account enumeration, session fixation and login CSRF.

## Decisions and their reasons

### Sessions, not tokens

- **Session cookie instead of JWT.** For a browser app that talks to its own backend, current guidance (OWASP, IETF "OAuth 2.0 for Browser-Based Applications") recommends an `HttpOnly`, `Secure`, `SameSite=Lax` session cookie. JavaScript never sees the session, so an XSS bug can't steal it; logout really ends it on the server; and WebSockets get the user for free. JWTs would need refresh tokens, revocation lists and storage the browser can't protect.
- **`django.contrib.auth.login()`** gives a new session id when a session existed before (session fixation) and a new CSRF token. The frontend reads the `csrftoken` cookie on every request, so the new token is picked up without extra work. Logging in again as the same user keeps the session, which is Django's behaviour.

### CSRF

- **`GET auth/csrf/`** exists because the frontend has no `csrftoken` cookie before its first `POST`.
- **The login checks CSRF even though nobody is logged in yet.** DRF only checks CSRF for logged-in users, so without this a foreign site could log a victim into the attacker's account (login CSRF). `HasValidCsrfToken` runs Django's own CSRF check.
- **`SessionCookieAuthentication`** is DRF's `SessionAuthentication` with a German message when the CSRF check fails, so every endpoint answers with the same `detail` the frontend can show.
- **Logout needs no CSRF token when nobody is logged in**; there is nothing to end. When someone is logged in, the session authentication checks it.
- **`DJANGO_CSRF_COOKIE_DOMAIN`**: with the API on `api.example.com` and the frontend on `app.example.com`, the cookie must be set for `.example.com`, or the frontend can't read it. Locally both run on `localhost`, where cookies are shared across ports.

### Messages

- **One message for every failed login** ("E-Mail-Adresse oder Passwort ist falsch."): unknown email, wrong password and a deactivated account look the same, so nobody can find out who has an account.
- **"Please verify your email first" only with the right password.** Whoever sends the right password already owns the account, so telling them why they can't log in leaks nothing. Django's `ModelBackend` rejects inactive users, so the service checks the password of an unverified account itself. That second hash makes such a failed login slightly slower; the difference only shows that an account exists and isn't verified, which is accepted.

### Rate limits

- **Two limits on login:** per IP address (`login`) against one machine trying many accounts, and per email address (`login_email`) against many machines trying one account. A permanent lockout was rejected: anyone could lock a victim out on purpose. The email address is stored only as a salted hash in the cache key.
- **`NUM_PROXIES = 0`**: DRF then takes the client address from `REMOTE_ADDR`. Without it DRF used the whole `X-Forwarded-For` header, which the client controls, so changing it escaped every rate limit. Daphne (`--proxy-headers`) fills `REMOTE_ADDR` from the **first** entry of `X-Forwarded-For`, so the reverse proxy must overwrite that header with the real client address (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`, not `$proxy_add_x_forwarded_for`).
- **The cache is Redis.** Rate-limit counters used to live in each process's memory and were lost on restart. Redis already runs for Channels. Tests use the in-memory cache.

## Consequences

- The frontend calls `auth/csrf/` once, then `auth/login/`, and sends `X-CSRFToken` on every unsafe request.
- Guest login, password reset, resending the verification email and Google login build on the same session login later.
- Open WebSocket connections are not closed on logout yet; that comes with the first real consumer.
