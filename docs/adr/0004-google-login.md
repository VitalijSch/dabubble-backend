# 4. Log in with Google

Date: 2026-11-30

## Status

Accepted

## Context

Users should be able to log in with their Google account ("Anmelden mit Google"). The frontend is a Next.js app; the API already logs users in with Django session cookies (ADR 0002) and guests get temporary accounts (ADR 0003). Google login must end in the same session, and Google's tokens must not reach the browser.

## Decisions and their reasons

### The backend runs the whole flow

- **Backend redirect flow ("Backend for Frontend").** The IETF guidance "OAuth 2.0 for Browser-Based Applications" recommends that a backend is the only OAuth client: it keeps the client secret, and access and ID tokens never reach JavaScript, so an XSS bug can't steal them. The frontend's Google button is a plain link to `GET auth/google/`. The backend sends the browser to Google, Google sends it back to `GET auth/google/callback/`, and the backend logs the user in with `django.contrib.auth.login()` (new session id, new CSRF token, as in ADR 0002) and sends the browser back to the frontend.
- **OpenID Connect authorization code flow with PKCE (S256), `state` and `nonce`.** `state` ties Google's answer to the browser that started the login (login CSRF); PKCE stops a stolen or injected code from being redeemed; `nonce` ties the ID token to this login. All three live in the Django session, so they need no extra storage. An answer works once and for one hour (Authlib's default).
- **The session cookie stays `SameSite=Lax`.** Google sends the browser back with a top-level `GET`, and `Lax` cookies are sent with those, so the session that holds `state` arrives at the callback.
- **No `prompt` parameter.** A user who is signed in to Google and already allowed DABubble comes straight back without seeing Google's account chooser. `prompt=select_account` would always show it, which helps people with several Google accounts, but it was rejected to keep the login one click. Someone who wants another account signs out of Google or adds the account there.
- **Google's tokens are used once and thrown away.** The backend only needs the ID token's claims; it doesn't call Google APIs, so no access or refresh token is stored.

### Library

- **Authlib, not django-allauth.** Authlib only does the OAuth part: it creates `state`, `nonce` and the PKCE pair, keeps them in the session, swaps the code for tokens and checks the ID token's signature against Google's published keys. Our endpoints stay DRF views with `extend_schema`, so they appear in `openapi.yaml`, and they use our own throttling. allauth (headless) would have brought its own sign-up, login, email verification, tables, URLs (`/_allauth/...`), rate limits and OpenAPI spec next to the ones we already have, and starts the provider login with a `POST` form, not a link.
- **Authlib is wrapped in `apps/users/google.py`.** The rest of the code sees our names only: `GoogleAccount`, `GoogleLoginCancelledError`, `GoogleLoginFailedError`. Every Authlib, joserfc and network error is translated there.
- **Authlib's Django client needs `requests`**, which it doesn't install itself, so `requests` is a direct dependency.

### Checking Google's answer

- **Google's endpoints are fixed in code instead of read from the discovery document.** Starting the login then needs no network call, and tests are the same in any order. Google documents these endpoints as stable; if they change, the constants change.
- **The audience is checked explicitly.** Authlib only checks `aud` when it is told to: without it, an ID token issued for another app passes as long as its `azp` names our client ID. `ID_TOKEN_CHECKS` requires `aud` to be our client ID, and a test pins this, so an Authlib upgrade can't silently drop it.
- **Both of Google's issuer spellings are accepted**: `https://accounts.google.com` and `accounts.google.com`, as Google's documentation says.
- **Google's signing keys are cached in the process.** An ID token signed with an unknown key id makes Authlib download the keys once more (Google rotates them), then it fails.
- **Claims are checked by a serializer** (`sub`, `email`, `email_verified`, `name`) before the rest of the code sees them, like any other data from outside.
- **Network calls to Google time out after 10 seconds.**

### Users

- **Users are found by Google's `sub`**, stored in `User.google_sub`. Google may change an account's email; `sub` never changes. The column is unique when set, and empty for everyone without Google.
- **`email_verified` must be true for every Google login**, also for users already found by `sub`. Only then does the email in the token belong to whoever logs in.
- **An existing account with the same email is linked** (its `google_sub` is set) only when Google verified the email. An account already linked to a different Google account is not taken over: the login fails.
- **An unfinished sign-up with the same email is finished and loses its password.** Someone else could have signed up with that address and chosen the password, waiting for the owner to verify (pre-account hijacking). Google has now proved who owns the address, so the account is activated and only Google can log in to it until the owner sets a password.
- **Deactivated accounts can't log in with Google**, whether they are found by `sub` or by email.
- **New Google users** are active, their email counts as verified, they have no usable password, `full_name` is Google's `name` (or the part of the email before the `@` when Google sends none), cut to the longest name allowed, and their avatar is Google's profile picture, or the neutral default avatar `avatar_0` when there is none (see below).
- **Guests can't link Google.** The login never attaches Google to whoever is logged in now; it always logs in the account that belongs to the Google account and replaces the current session, like the other logins. A guest who logs in with Google leaves the guest account behind; it is deleted like any expired guest.

### Profile picture

- **Google's profile picture becomes the starting avatar of new Google users only.** Name and picture are copied once, when the account is created, and never synced again: the profile belongs to DABubble from then on, and a later login doesn't overwrite what the user changed here. Accounts that are linked by email, and returning Google users, keep their avatar.
- **The picture is copied, not linked.** It is downloaded and stored like an uploaded avatar (Supabase Storage in production). Linking Google's URL, as most auth libraries do by default, was rejected: Google's picture URLs can stop working, linking them would need Google's host in the Content Security Policy, and every page view would tell Google who looks at the profile.
- **The picture is copied during the login, before the browser goes back to the frontend.** A first version copied it in a background task, but the frontend loads `/me/` right after the redirect, about a second before the task finished, and showed `avatar_0` until a reload. Copying during the login means the first `/me/` already has the picture. The picture is small (about 1 to 5 KB at 96 pixels) and is copied only once per account, so the login gets only a little slower.
- **The login waits at most `PICTURE_TIMEOUT_SECONDS` (3 seconds) for Google's picture server**, per connection attempt and per read. If the download fails, takes too long or the picture is refused, the account starts with `avatar_0`, the login still works, and the reason is logged as a warning (without the picture URL).
- **Only `https` URLs on `*.googleusercontent.com` are downloaded, without following redirects.** The URL comes from Google's signed ID token, but the backend must never be talked into requesting another host (server-side request forgery).
- **The picture passes the same checks as an uploaded avatar** (`AvatarSerializer`: a real image, `jpg`/`png`/`webp`, at most `AVATAR_MAX_UPLOAD_SIZE`). The download stops one byte after that size, so a huge answer never sits in memory. The extension comes from Google's `Content-Type`.
- **The picture is stored in the size Google sends** (usually 96 × 96 pixels). Asking for a larger size means changing an undocumented part of Google's URL, so it isn't done.

### Answers to the browser

- **Every outcome redirects to `{FRONTEND_URL}/login/google`**: `?result=success`, or `?error=<reason>` with one of `cancelled` (the user cancelled at Google), `emailNotVerified`, `tooManyRequests` and `failed` (everything else). The URL never contains a token, email or other personal data, so nothing leaks into browser history, logs or `Referer` headers. The fixed set is the frontend's whole contract.
- **Why a login failed is logged as a warning on the server**, with user ids but no email or token, so `failed` can be investigated without telling an attacker which check stopped them.
- **Rate limit:** one per-IP scope, `google_login`, counts both endpoints. A login takes two requests, so `60/hour` allows as many logins as the password login's `30/hour`. When the limit is reached, the browser is redirected with `error=tooManyRequests` instead of getting a JSON `429`, because it is navigating, not calling the API.

### Setup

- **The callback URL is built from the request** (`build_absolute_uri`), so it follows the host the API runs on; behind the proxy, `SECURE_PROXY_SSL_HEADER` makes it `https`. It must be registered exactly in the Google Cloud Console (see the README).
- **`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are required in production** and empty by default locally. Tests use a random secret.

### Tests

- **Tests replace Google at the HTTP level** (`apps/users/tests/fake_google.py`): the fake signs real RS256 ID tokens with a test key, publishes it, and refuses a code whose PKCE verifier doesn't match. So the tests exercise Authlib's real checks (`state`, PKCE, `nonce`, signature, issuer, audience, expiry), not a mock of our own wrapper. No test touches the network.

## Consequences

- The frontend links its Google button to `{API}/api/v1/auth/google/` and adds a page at `/login/google` that reads `result` or `error`, then shows the app or a German message.
- Google users never accepted the privacy policy through our sign-up form, so `privacy_policy_accepted_at` stays empty for them. The frontend should show the policy next to the Google button; whether that has to be stored needs a decision.
- A Google user without a password can't use the password login until password reset exists.
