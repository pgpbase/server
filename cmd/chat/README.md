# chat server

A standalone server that speaks the Keybase chat wire protocols: `gregor.1.auth` + `gregor.1.incoming` (notification/state) and `chat.1.remote` (the actual chat service).

## Status (v2 — push notifications)

Working. Both protocols implemented over framed-msgpack-RPC + TLS. Three round-trip tests cover the full happy path: create a conversation, post a message, fetch the inbox, fetch the thread, **and now also broadcast pushes back to subscribers over their open gregor connection**.

```
go test ./cmd/chat -v
=== RUN   TestChatRoundTrip       (serverNow → newConv → post → inbox → thread → markRead)
--- PASS: TestChatRoundTrip (0.01s)
=== RUN   TestPushNotification    (gregor sub → chat post → gregor push received)
--- PASS: TestPushNotification (0.11s)
=== RUN   TestGregorRoundTrip     (authenticateSessionToken, ping)
--- PASS: TestGregorRoundTrip (0.00s)
PASS
```

The push test proves the bidirectional path: client A dials gregor and registers a `gregor.1.outgoing.broadcastMessage` handler on its end, client B dials chat and calls `postRemote`, the chat handler triggers a broker broadcast that travels back over A's already-open gregor connection to A's handler. Real go-framed-msgpack-rpc multiplexes both directions on the same transport.

## Wire protocols

| Service | Protocol name | Methods | Source AVDL |
|---|---|---|---|
| Gregor auth | `gregor.1.auth` | 1 | `protocol/avdl/gregor1/auth.avdl` |
| Gregor incoming | `gregor.1.incoming` | 10 | `protocol/avdl/gregor1/incoming.avdl` |
| Chat remote | `chat.1.remote` | 51 | `protocol/avdl/chat1/remote.avdl` |

Both protocols are imported as the upstream-generated Go code (`go/protocol/{gregor1,chat1}/*.go`) via the existing `go.mod` replace directive on `github.com/keybase/client/go`. On-the-wire bytes are byte-identical to what the upstream client dials.

## Topology

One binary; the daemon uses one TLS listener.

- `-gregor-addr` (default `:9911`) — Gregor (auth + incoming + chat remote on the same connection)
- `-chat-addr` (default empty = off) — optional chat-only port for isolated tests (chat remote + gregor auth), with the same session checks

Every connection must authenticate (`chat.1.remote.syncAll`, as the daemon's OnConnect does first, or `gregor.1.auth.authenticateSessionToken`) before any chat or gregor-state call except `ping`/`version`; with `-api-url` the session NIST must verify against the user's keys. Chat calls then act only on conversations that uid belongs to, and gregor state calls only on that uid.

The defaults mirror the upstream `DevelGregorServerURI = fmprpc://localhost:9911` / `DevelMpackAPIServerURI = fmprpc://localhost:9914` constants — pick the dev ports so a `KEYBASE_RUN_MODE=devel` client finds the emulator without config changes (except for the chat port which upstream defaults to a different number per build flavor).

## What's implemented vs stubbed

**chat.1.remote (51 methods)** — 12 with real behavior:

| Method | Behavior |
|---|---|
| `serverNow` | Returns server timestamp |
| `newConversationRemote` / `newConversationRemote2` | Creates a conv (random 16-byte ConvID), stores the intro `TLFMessage` as msg #1 |
| `postRemote` | Appends MessageBoxed, assigns monotonic MessageID, returns `MessageServerHeader` |
| `getInboxRemote` | Returns all stored conversations + current inbox version (VERSIONHIT if client's vers is current) |
| `getThreadRemote` | Returns messages newest-first, honors `Pagination.Num` |
| `getMessagesRemote` | Filters thread to specific message IDs |
| `markAsRead` | Updates per-(conv,uid) read pointer |
| `getInboxVersion` | Returns current inbox version counter |
| `getUnreadUpdateFull` | Returns current inbox vers (empty badge state) |
| `syncInbox` / `syncChat` / `syncAll` | Honors version comparison; returns full conv list as INCREMENTAL |

The remaining 39 methods are stubs: `getS3Params` / `s3Sign` return zero values (attachments not supported), join/leave/preview/delete-conversation are no-ops, bot commands and retention-policy methods return empty results, etc. None of them error; clients see empty/successful responses.

**gregor.1.auth (1 method)**: `authenticateSessionToken` verifies the NIST (with `-api-url`; otherwise trusts the uid it names) and refuses anything else.

**gregor.1.incoming (10 methods)**: `ping → "pong"`, `version → "emulator-v1"`. The state/consume/describe methods all return empty/no-op — the emulator does not yet maintain gregor state or deliver push notifications.

## Admin / test fixtures — `/__emulator/*` (on the attachments HTTP port)

Test-only introspection endpoints, mounted on the same HTTP port as the attachment store (`-attachments-addr`, default `:9913`). Not part of the chat wire protocol. Used by `cmd/integration-test/` as the fast oracle for push-verification.

| Path | Method | Behavior |
|---|---|---|
| `/__emulator/broker_state?uid=<hex>` | GET | Returns the recent (capped at 128) chat-activity broadcasts the broker dispatched on behalf of the given UID, as `{uid, count, deliveries:[{conv_id, msg_id, ctime_unix},...]}`. UIDs are populated when (a) a member set was supplied with the broadcast or (b) the subscriber explicitly authed in the fallback-to-all case. |

## Build & Run

```sh
go build ./cmd/chat
./chat server                                            # gregor :9911, ephemeral cert
./chat server -gregor-addr :9911 -chat-addr :9912 \
    -cert ./server.crt -key ./server.key                   # persist cert to disk
```

## What's NOT in v2

- **Per-UID subscription scoping.** The broker fans every chat.activity broadcast out to every connected gregor subscriber. Real Keybase filters by UID + per-team membership so users only see notifications for conversations they're in.
- **Attachments.** `getS3Params` returns zero values, so the client gets an error when it tries to upload. The chat happy path for text messages works; attachments don't.
- **Real encryption.** The emulator stores `MessageBoxed.HeaderCiphertext` / `BodyCiphertext` as opaque blobs and returns them verbatim. Real Keybase relies on TLF crypto for E2EE — the emulator preserves the bytes but does no validation.
- **Persistence.** Conversations and messages are in `map[string]*conversationState`. Restart loses all chat history.
- **Team conversations.** `membersType` is recorded but team-specific behavior (team retention, role enforcement, channel creation) is stubbed.
- **Search / pagination cursors.** `Pagination.Next` / `.Previous` cursors are ignored — only `Num` is honored.
- **Bot commands, unfurls, ephemeral messages, reactions, edits, deletes.** All stubbed.

These prevent some flagship features (sending images, search, real teams) from working, but **the core text-chat happy path is real**: create a conv, post a text message, fetch it back.
