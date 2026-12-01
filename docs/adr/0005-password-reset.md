# 5. Password reset

Date: 2026-12-01

## Status

Accepted

## Context

Users who forgot their password ask for an email on a "forgot password" page, follow the link to the frontend's reset page and choose a new password. The flow had to follow current guidance (OWASP Forgot Password Cheat Sheet) and fit the session login (ADR 0002), the guest login (ADR 0003) and the Google login (ADR 0004).

## Decisions and their reasons

### Three endpoints

- **`POST auth/password-reset/`** takes an email and always answers `202`, whether or not an account exists, so nobody can find out who has one. The background task looks the email up, not the view, so the answer also takes the same time for every email.
- **`POST auth/password-reset/check/`** tells the reset page whether the link still works, without using it up. It is a `POST` because email scanners open links in emails; nothing that changes state may happen on a `GET`.
- **`POST auth/password-reset/confirm/`** sets the new password.

### What each account gets

- **Active account with a password:** the reset link.
- **Sign-up not finished (email never verified):** the verification email again. A reset never activates an account, so sign-up and reset stay separate.
- **Google account without a password:** a hint to log in with Google. Adding a password would add a second way into the account that the user never asked for.
- **Unknown, guest or deactivated account:** nothing.

### The link

- **`PasswordResetTokenGenerator`, not a table of tokens.** The token is an HMAC over the user id, the password hash, `last_login`, the email and the time. Nothing secret is stored, so a database leak exposes no links. Setting a new password or logging in changes the hash, so a link works once and dies when the user logs in. `is_active` is part of the hash too, so deactivating an account kills its link.
- **Its own salt**, so a reset token is never a verification token and the other way round.
- **One hour.** OWASP asks for a short lifetime. Email verification keeps three days. Django checks every token against the single `PASSWORD_RESET_TIMEOUT`, so that setting is the longest of our lifetimes, and `LinkTokenGenerator` adds each link's own, shorter limit on top.
- **The link is built from `FRONTEND_URL`, never from the request's `Host` header**, so a forged header can't send the victim a link to an attacker's site (password reset poisoning).

### After the reset

- **Every session ends.** Django ties each session to a hash of the password, so changing it logs out every device, including an attacker's.
- **No automatic login.** OWASP advises against it; the user logs in with the new password, which also lets the browser's password manager save it.
- **The owner gets a "your password was changed" email** with a link back to the forgot-password page, so a reset they didn't do doesn't go unnoticed.
- **The new password is checked by the same validators as at sign-up**, with the account's name and email, so "too similar to your name" works here too.

### Abuse

- **Two rate limits on asking for a link**, as on login (ADR 0002): per IP address (`password_reset`) and per email address (`password_reset_email`, stored as a salted hash), so nobody can flood an inbox. Checking and confirming links share one limit per IP address (`password_reset_link`).
- **Asking and confirming need the CSRF token**, like login: both are unsafe requests from our own frontend.

## Consequences

- The frontend needs two pages: `/forgot-password` (email form) and `/reset-password?uid=…&token=…` (new password). The reset page should send `Referrer-Policy: no-referrer`, load no third-party scripts and remove the token from the address bar after reading it, so the token never leaks.
- The email address someone typed is stored in the task queue until the task runs.
