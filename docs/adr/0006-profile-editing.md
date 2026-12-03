# 6. Editing the profile

Date: 2026-12-03

## Status

Accepted

## Context

The frontend's "Dein Profil bearbeiten" card lets a user change their name, their email and their avatar (an uploaded picture or one of the default avatars). Name and avatar are plain profile data. The email is the login name, so changing it touches account security: whoever changes it decides where password-reset links go from then on (OWASP Authentication Cheat Sheet, "Changing A User's Registered Email Address").

## Decisions and their reasons

### Who can edit

- **Only email accounts edit their profile.** Google accounts take name and picture from Google on every login (see the commit "take name and picture from Google on every Google login"), so a change here would be gone after the next login; their email belongs to Google too. Guests are temporary accounts with a made-up email. Both get `403` with one German message. The frontend already shows "Bearbeiten" only when `has_password` is true, which matches.

### Name and avatar: `PATCH me/`

- **`PATCH`, not `PUT`.** The client sends only what changes; `PUT` answers `405`.
- **The avatar is an uploaded file or a default avatar, never both**, the same rule as the sign-up. An upload goes as `multipart/form-data`; name and default avatar also work as JSON.
- **Uploads pass the sign-up checks**: a real image (Pillow opens it), `jpg`/`png`/`webp`, at most `AVATAR_MAX_UPLOAD_SIZE`. The stored name is random.
- **A replaced uploaded avatar is deleted from storage after the database commit.** Deleting before the commit could leave the user pointing at a missing file if the save fails. Without the delete, every change would leave a file behind in Supabase Storage.
- **A blank name sent as a form field is refused.** DRF treats an empty form field of an optional field as "not sent", so clearing the name in the form would silently keep the old one. `CheckedWhenSentCharField` checks every value that was sent; the test `test_name_cannot_be_blank` pins this.
- **The email is not part of `PATCH me/`.** It is ignored there, so a client can't change the login email without the checks below.

### Email: `POST me/email/`, then the link

- **The current password is required.** A stolen session alone must not be enough to take over the account by moving its email (and with it the password reset) elsewhere. A wrong password is a field error on `password`, and the endpoint is rate-limited per user (`email_change`, `10/hour`), so it can't be used to guess the password.
- **The new address must prove it is reachable before it becomes the login.** The request stores it in `User.pending_email` and sends a link to the new address. The email changes only when that link is used (`POST me/email/confirm/`, `uid` + `token`). A typo can't lock the user out, and nobody can attach an address they don't own.
- **The link is a Django token over `email` and `pending_email`** (`EmailChangeTokenGenerator`, like the other links). It works once (the email changes, so the token no longer matches), for `EMAIL_CHANGE_LINK_LIFETIME` (24 hours), and asking again with another address makes the older link unusable. The email itself is never part of the URL.
- **Using the link needs no login**, like the verification link, because it is often opened on another device (a phone's mail app). The token is the proof.
- **The email is checked for being taken twice**: when asking (field error) and when the link is used (`detail`), because another account can take it in between. A database `IntegrityError` at the very end is translated into the same answer.
- **The old address is told after the change.** If someone else made it, the owner learns about it at the address they still control.
- **Sessions stay logged in.** The session is tied to the password, not to the email; the password didn't change.
- **The new email counts as verified** (`email_verified_at` is set), because the link proved it.

## Consequences

- The frontend sends name and avatar with `PATCH me/`. When the email field changed, it asks for the current password and calls `POST me/email/`, then shows "Wir haben dir einen Link an … geschickt" (from `pending_email`). It needs a page at `/confirm-email-change` that posts `uid` and `token` to `me/email/confirm/`.
- The email to the old address has no "undo" link. If one is wanted, it needs its own token and endpoint.
- ADR 0004's section "Profile picture" describes the earlier copy-once behaviour; the Google profile is now taken from Google on every login.
