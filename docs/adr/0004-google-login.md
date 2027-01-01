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
- **Claims are checked by a serializer** (`sub`, `email`, `email_verified`, `name`, `picture`) before the rest of the code sees them, like any other data from outside.
- **Network calls to Google time out after 10 seconds.**

### Users

- **Google accounts are separate from email accounts, even with the same email.** Signing up with `test@mail.com` and logging in with the Google account `test@mail.com` gives two accounts. A Google login never links, changes or activates an email account, whether that account is active, deactivated or still waiting for its verification. A first version linked accounts by email. Without linking, someone who signs up with another person's address and waits for them to log in with Google (pre-account hijacking) gains nothing.
- **Users are found only by Google's `sub`**, stored in `User.google_sub`; when there is none, a new account is created. Google may change an account's email; `sub` never changes. The column is unique when set, and empty for email accounts.
- **The two kinds of account don't share the email column.** Django requires the login name to be unique (`auth.E003`, `auth.W004`), so `email` belongs to email accounts only. Google accounts leave it `NULL` and keep their address in `google_email`, which doesn't have to be unique. The database constraint `users_user_one_way_to_log_in` allows exactly one of the two ways to log in. The API still shows one `email` for both (`User.contact_email`).
- **`email_verified` must be true for every Google login**, also for users already found by `sub`. Only then does the email in the token belong to whoever logs in.
- **Deactivated Google accounts can't log in.**
- **New Google users** are active, their email counts as verified and they have no usable password.
- **Guests don't become Google accounts.** The login never attaches Google to whoever is logged in now; it always logs in the account that belongs to the Google account and replaces the current session, like the other logins. A guest who logs in with Google leaves the guest account behind; it is deleted like any expired guest.

### Name, email and picture

- **Name, email and picture are taken from Google on every login**, so a change at Google shows up at the next login. A first version copied name and picture once, when the account was created. Because the next login would overwrite them, Google users can't edit their profile here (ADR 0006).
- **`full_name` is Google's `name`**, or the part of the email before the `@` when Google sends none, cut to the longest name allowed.
- **Only the picture's address is stored** (`google_picture_url`), and the API returns it as `avatar`. Nothing is downloaded, so the login doesn't wait for Google's picture server and the backend never requests an address it was given. A first version downloaded the picture into our own storage; a file left over from it is deleted at the next login.
- **Only `https` addresses on `*.googleusercontent.com` with at most 2048 characters are used**, so the frontend never loads a picture from any other host. Without a usable picture the account shows `avatar_0`, and the login still works.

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
- One person can have two accounts with the same email, one for each way to log in. Each has its own profile and friends.
- Google accounts never have a password. A password reset for one sends a hint to log in with Google (ADR 0005).
- Whoever looks at a Google user's profile loads the picture from Google, so Google can see that request. If Google stops serving an address, the picture is missing until that user's next login.
