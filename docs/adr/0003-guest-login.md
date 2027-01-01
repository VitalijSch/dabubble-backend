# 3. Guest login

Date: 2026-11-30

## Status

Accepted

## Context

Visitors (for example recruiters looking at the project) should try DABubble without signing up. Guests need to write messages, join channels and so on, so everything that points to a user must work for them too. The guest login builds on the session login from ADR 0002.

## Decisions and their reasons

- **Every guest gets their own temporary account.** One shared guest account was rejected: all guests would see and edit each other's messages and profile, and one guest's changes would greet the next visitor. A real `User` row with `is_guest = True` means every feature that works for members works for guests, with no special cases.
- **Guests have a placeholder email on `guest.invalid`.** Every account without Google needs a unique email: only Google accounts may leave it empty, and a database constraint enforces that (ADR 0004). The `.invalid` top-level domain is reserved (RFC 2606) and can never receive email. The frontend uses `is_guest`, not the address, to tell guests apart.
- **Guests have no usable password**, so the only way into a guest account is the session started by the guest login.
- **Logging in as a guest again in the same browser keeps the same guest.** A double click or a reload of the start page doesn't create a pile of accounts. After logging out, the next guest login creates a new guest.
- **A guest login replaces any session that existed before**, like a normal login (`django.contrib.auth.login()`: new session id, new CSRF token).
- **Guest accounts live for `GUEST_ACCOUNT_LIFETIME` (24 hours).** The session expires at the same moment (`set_expiry`), so a guest is never logged in to an account that no longer exists.
- **Expired guests are deleted by a background task that every guest login starts** (`delete_expired_guests`). This needs no cron job or scheduler. If nobody logs in as a guest, old guest accounts stay until the next guest login; they can't be used, because their sessions have already ended. Deleting a guest deletes what belongs to them.
- **CSRF and rate limit like the login.** The guest login checks the CSRF token (login CSRF) and has its own per-IP limit (`guest_login`), because every call can create a database row.

## Consequences

- The frontend calls `auth/csrf/` once, then `POST auth/guest-login/` without a body, and gets the guest user back.
- Features that guests must not use check `is_guest`, for example changing the profile or the email (ADR 0006) and inviting friends (ADR 0007).
