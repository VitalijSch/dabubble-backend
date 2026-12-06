# 7. Friends decide who a user can see

Date: 2026-12-04

## Status

Accepted

## Context

DABubble shows other people in many places: a user list, the direct-message picker, the "add people" dialog of a channel, online status. Until now no endpoint showed one user another. We want a user to see only the people they chose, not every account in the database.

## Decisions and their reasons

### A friendship is mutual and starts with an accepted invitation

- **A invites B; both see each other only after B accepts.** If inviting alone made someone visible, anyone could make themselves show up for anyone. A friendship always goes both ways.
- **One `Friendship` row per pair**: `inviter`, `invitee`, `accepted_at` (empty while pending). A check constraint forbids inviting yourself, and a unique constraint on the pair in either order (`Least`/`Greatest`) means A→B and B→A can never both exist.
- **When B already invited A and A now invites B, B's invitation is accepted.** Both clearly want the friendship; a second row would break the pair rule.
- **Declining, withdrawing and unfriending delete the row.** Nothing is kept, so either side can invite again later. Either side can end a friendship at any time.

### Inviting

- **Invitations go to an exact email of an existing account**: `email` for email accounts, `google_email` for Google accounts. There is no search and no autocomplete, because a search would show every user and undo the rule.
- **An unknown email is a clear error, not a silent success.** A real invitation appears in the inviter's sent list and a made-up one wouldn't, so a uniform answer would hide nothing. What stops testing many addresses is the rate limit per user (`friend_invitation`, `20/hour`).
- **Only active, non-guest accounts can be invited.** Guests have a placeholder email on `guest.invalid` (ADR 0003) and unfinished sign-ups are not active.
- **Guests can't send invitations.** They are temporary and anonymous; invitations from "Gast" would only bother real members.
- **Inviting someone without an account does not send them an email.** Invitations work only between existing accounts.

### One place decides visibility

- **`visible_users(viewer)` is the only answer to "who can this user see?"** The user list, the direct-message picker, channel dialogs and online status all ask it, so the rule changes in one place.
- **A user you can't see is `404`, not `403`.** `403` would tell that the ID exists.
- **`GET friends/` starts with the logged-in user, marked `is_you`, then their friends.** The direct-message list in the sidebar shows "Name (Du)" first, so you can write notes to yourself. Only `friends_list` adds you; `visible_users` never contains you, so online events, unfriending and every later "who can I see?" check keep leaving you out.

### Guests see demo users

- **Demo users are real accounts with `is_demo = True`**, created by a management command. A new guest becomes friends with all of them, so a visitor trying the app (ADR 0003) doesn't start with an empty list.
- **Demo users have a placeholder email on `demo.invalid` and no usable password**, like guests (ADR 0003): nobody can log in as one or receive their email. Creating them again finds the existing ones, so the command is safe to run on every deploy.

## Consequences

- The frontend needs an "invite by email" form and lists for received and sent invitations with accept, decline and withdraw.
- When channels exist, the rule becomes "friends, plus people you share a channel with": hiding the author of a message you can read would feel broken. Friendship still decides who you can start a direct message with and add to a channel. `visible_users` is where this changes.
- When direct messages exist, a conversation stays readable after unfriending but takes no new messages.
