# 9. Online status from one row per open tab

Date: 2026-12-05

## Status

Accepted

## Context

The sidebar shows a green or grey dot next to each friend, and the friends list should show online friends first. A user can have several browser tabs open, a laptop can sleep without closing its sockets, and a server process can crash. The live updates from ADR 0008 already give every logged-in tab one WebSocket.

## Decisions and their reasons

### A user is online while they have an open, fresh connection

- **One `Connection` row per open `ws/notifications/` socket**, holding the user and the Channels name of that socket. A user is online while at least one of their rows is fresh, so closing one of several tabs doesn't make them look offline.
- **Rows live in PostgreSQL, not in Redis.** Large chat apps keep presence in memory, but here the friends list has to be sorted online first across pages. With rows in the database that is one `Exists` subquery in the friends query; with Redis it would need a second lookup and a hand-built sort. The tests also need no Redis. Everything sits behind the `presence` selectors and services, so moving to Redis later touches only that app.
- **A browser that disappears is noticed by Daphne.** Its WebSocket ping closes a socket that stops answering, and the consumer deletes the row.
- **The row is deleted and the heartbeat stopped however the connection ends**, also when the consumer crashes. Channels calls `disconnect` only after a normal close, so the clean-up is in a `finally` around the whole connection. In `disconnect`, a crash would leave a running heartbeat behind that keeps the user online for as long as the server runs.
- **Logging out closes the tabs of that session** (ADR 0008), so the user goes offline at once unless another device is still connected.
- **A server that dies is covered by a heartbeat.** Each open socket refreshes its row every 30 seconds (`REFRESH_INTERVAL`) on the server, and a row older than three missed refreshes (90 seconds) no longer counts. The frontend sends nothing for this.
- **The heartbeat checks the login before it refreshes the row** (ADR 0008). A user whose login has ended goes offline within 30 seconds instead of counting as online for as long as the tab stays open.
- **A heartbeat that hits a database error closes its tab with `1011`.** Without a heartbeat the tab would stay open while its user looks offline and its login is never checked again. The browser reconnects after any code except `4401`, and the new connection starts a new heartbeat.

### Who sees it and how it changes

- **Only friends see someone's online status**, because only friends see each other at all (ADR 0007).
- **`GET friends/` returns `is_online` and lists online friends first**, then offline ones, each group by name. The database sorts, so an online friend on page 2 still moves to page 1.
- **Friends get `friend.online` when the first tab opens and `friend.offline` when the last one closes**, each with `friend_id`. Like every event (ADR 0008), it only says "refetch the friends list".
- **"First tab" is checked before saving the row, "last tab" after deleting it.** When two tabs open or close at the same moment, friends may get the same event twice, which costs one refetch. The other order could skip the event completely.

## Consequences

- When a server crashes, friends get no `friend.offline`. The user simply stops counting as online after 90 seconds, and friends see it on their next refetch or reconnect.
- Rows left behind by a server crash are never counted. The user's next connection deletes their stale rows, so the table doesn't grow with every crash.
- Each open tab reads its session and user and writes one row every 30 seconds. That is fine at DABubble's size; at a much larger scale the rows would move to Redis.
- There is no "last seen" and no way to appear offline.
