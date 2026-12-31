# 8. Live updates over one WebSocket per user

Date: 2026-12-05

## Status

Accepted

## Context

A user who gets a friend invitation should see their counter change without reloading, and an inviter should see at once when the invitation is accepted. Later, channels, threads and direct messages need the same kind of push. The REST endpoints for invitations (ADR 0007) already exist and stay the way the frontend reads data.

## Decisions and their reasons

### REST is the truth, the WebSocket only says "something changed"

- **An event carries only its type and an ID**, for example `{"type": "friend_invitation.sent", "invitation_id": 42}`. The frontend refetches the lists it shows (`friends/invitations/received/`, `friends/invitations/sent/`, `friends/`). Sending whole objects would make a second source of truth that drifts from the API after a missed message.
- **The frontend refetches after every reconnect.** WebSockets don't promise delivery: events sent while a laptop sleeps or the network drops are lost. Because REST holds the truth, a lost event costs one refetch, nothing more.
- **The counter is the length of the received list**, not a stored number. A stored count could disagree with the rows it counts.

### One connection per user, one group per user

- **`ws/notifications/` is the only notifications route.** Every logged-in browser tab opens it once. Features don't get their own sockets; they send new event types over this one.
- **Each connection joins the Channels group `user_<id>`.** All tabs of one user are in the group, so an action in one tab updates the others. Channels removes the connection from its groups when it closes (pinned by a learning test).
- **Each connection also joins the group of its login session.** Logging out closes every tab of that session with `4401`, and the user's other devices stay connected. Without this, the sockets of a logged-out browser stay open and keep receiving events. The user's group can't be used for it, because it would log every device out of live updates.
- **A connection checks its login after joining the session's group.** A logout can happen between recognising the user and joining, and then the message that closes the tabs finds the group still empty. The order matters: checked before joining, the same gap stays open.
- **Every open connection checks its login again every 30 seconds** and closes with `4401` when it has ended. Only a logout sends a message to close tabs. A password change, a switch to another account in the same browser, a deactivated account and an expired session send none, and expiry has no moment at which code runs. One repeated check covers them all, and also a logout whose message was lost because Redis was down. The price is a delay of up to 30 seconds.
- **The check is Channels' own `get_user` on a freshly loaded session**, so a WebSocket and a request agree on who is logged in. The session a connection starts with is a copy that never changes. When the password no longer matches, `get_user` also deletes the session, which the browser's next request would do anyway.
- **The session's group is named with a salted hash of the session key.** The key alone is enough to act as the user, so it must not be readable in Redis, and group names are.
- **Anonymous connections are closed with `4401`**, the same code as `ws/ping/`. The session cookie authenticates the WebSocket (ADR 0002).
- **Only `apps/notifications/services.py` sends.** `notify_user(user_id, event)` delivers an event and `close_tabs_of_session(session_key)` closes tabs. Other services call these and never touch the channel layer, so Channels stays behind our own names.

### Events go out after the commit

- **`transaction.on_commit`** holds every event until the database has saved the change. Sent earlier, a browser could refetch before the commit and still see the old list; a rolled-back change would be announced although it never happened.
- **A live update that can't be delivered never fails the request** (`on_commit(..., robust=True)`). When Redis is down, the change is already saved; answering `500` would tell the user it failed, and a retry would hit "already invited". Django logs the error with its traceback, so the outage is visible. Nothing else is lost: open sockets drop with Redis, and the browser refetches after it reconnects. This is the one place where logging an error is its whole handling, because a missed event is an outcome this design already accepts. Closing the tabs after a logout works the same way: the logout always succeeds.

### Friend invitation events

| Event | Sent when | Sent to |
|---|---|---|
| `friend_invitation.sent` | an invitation is created | inviter and invitee |
| `friend_invitation.accepted` | the invitee accepts, or invites the inviter back | inviter and invitee |
| `friend_invitation.removed` | the invitee declines or the inviter withdraws | inviter and invitee |

- **Both people get every event**, the one who acted too, so their other tabs update.

### Friendship events

| Event | Sent when | Sent to |
|---|---|---|
| `friendship.ended` | either friend unfriends the other | both, each with `friend_id` set to the other person |

- **`friend_id` instead of the friendship's ID.** The friends list shows people, not friendship rows, so the user ID is what the frontend can act on, for example to close an open direct message with that person.

### Online status events

| Event | Sent when | Sent to |
|---|---|---|
| `friend.online` | a user opens their first tab | each of their friends, with `friend_id` set to that user |
| `friend.offline` | a user closes their last tab, or logs out on their last device | each of their friends, with `friend_id` set to that user |

- **The rules for when someone counts as online** are in ADR 0009.

### A decline is silent

- **Decline and withdraw send the same `removed` event.** The inviter's sent list loses the invitation, but nothing says it was declined, not even in the browser's developer tools. Being told "X declined you" is awkward for both sides; most social apps don't show it either. The frontend shows no message for `removed`.

### The Redis socket timeout is longer than the Channels wait

- **`socket_timeout` is 15 seconds** (`CHANNEL_LAYER_SOCKET_TIMEOUT_SECONDS`). `channels-redis` waits up to 5 seconds for the next message, and `redis-py` also gives up on a silent socket after 5 seconds by default. With both at 5, a tab that got no events crashed after a few seconds. A test pins that our timeout stays above the wait.

## Consequences

- The frontend opens `ws/notifications/` after login, refetches on each event and after each reconnect, and shows the received-invitations counter from the list.
- `openapi.yaml` doesn't describe WebSocket events; this ADR is their contract. A new event type is added to the table above.
- With Redis as the channel layer, events reach users connected to any server process.
