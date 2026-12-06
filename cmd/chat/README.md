# chat server

Chat, gregor (the push channel and per-user notification state) and the attachment store, in one binary.

## Listeners

| Flag | Default | Serves |
|---|---|---|
| `-gregor-addr` | `:9911` | framed-msgpack-RPC: `gregor.1.auth`, `gregor.1.incoming` and `chat.1.remote` on the same connection, as the daemon uses it (`go/service/gregor.go`). Pushes go back over that connection as `gregor.1.outgoing.broadcastMessage`. |
| `-chat-addr` | off | an extra chat-only port (`gregor.1.auth`, `chat.1.remote`) with the same checks; the daemon never uses it, the integration test starts it |
| `-attachments-addr` | `:9913` | plain HTTP: the S3-shaped attachment store, and the `/__emulator/*` admin routes |

The RPC ports use TLS unless `-no-tls` is given (the daemon's devel mode dials `fmprpc://`). `-cert`/`-key` load a PEM pair; if the files don't exist, or no paths are given, a self-signed certificate is generated (and written to the paths when given).

Other flags: `-attachments-url` (base URL handed to clients for uploads, default `http://localhost<attachments-addr>`), `-state-dir`, `-blob-store`, `-api-url` and `-api-ca` (below). `scripts/run-all.sh` shows a full command line:

```sh
./bin/chat -gregor-addr :9911 -attachments-addr :9913 -attachments-url http://localhost:9913 \
    -no-tls -state-dir state/chat -api-url http://localhost:3000
```

## Sessions and access

A connection must identify itself before any chat call and before the gregor state calls: through `chat.1.remote.syncAll` (what current daemons send first) or `gregor.1.auth.authenticateSessionToken`. With `-api-url` the session NIST must verify against the user's active keys from the api; without it, the uid the client names is trusted (development and unit tests only). `ping` and `version` need no identity.

After that, every call acts as the connection's user (`conn_scope.go`):

- Conversations are visible to their members. For an explicit team's conversation that is every member of the team, so a member sees every channel and can join it. Team membership comes from the api, which posts it to `/__emulator/explicit_team` after team links that create a team, change its members, rename or delete it.
- Implicit-team conversations (`alice,bob`, `alice,bob#carol`) get their members from the TLF name. Only a member may create a conversation, and a second member creating the same one gets the existing conversation back.
- Gregor state calls (`sync`, `state`, `consumeMessage`, ...) must name the connection's own uid.
- Pushes go only to connections of the conversation's members. The inbox version is kept per user.

## chat.1.remote

Of the 53 methods, these do real work: `newConversationRemote`, `newConversationRemote2`, `getInboxRemote`, `getThreadRemote`, `getMessagesRemote`, `postRemote` (stores the boxed message and pushes `chat.activity` to the members), `markAsRead`, `markAsReadBatch`, `getUnreadlineRemote`, `getInboxVersion`, `getUnreadUpdateFull`, `syncInbox`, `syncChat`, `syncAll` (also returns the user's gregor state), `serverNow`, `getS3Params` and `s3Sign` (attachments), `setConvRetention` and `setTeamRetention` (stored and pushed to members), `setConvMinWriterRole`, `validateTeamGitChatConv`.

The other 32 return empty results without error: join, leave, preview, delete and remove-from-conversation, bot commands, default team channels, `getTLFConversations`, typing notifications, app notification settings, share posts, and the rest.

Messages are stored as the clients box them; the server never sees plaintext. Edits, deletes, reactions, attachments metadata, exploding messages and channel join/leave are messages the clients post like any other. Search and unfurling run in the client.

## gregor

`gregor.1.incoming` keeps each user's in-band items (`gregor_store.go`): `consumeMessage` applies creations and dismissals, and `sync`, `state` and `stateByCategoryPrefix` serve what is left. The api creates items through `/__emulator/gregor_item`: `kbfs.favorites` after a favorites change, and `team.change`, `team.exit`, `team.rename`, `team.delete` and `team.newly_added_to_team` after team links. They are stored and pushed to the user's live connections. `ping` answers `pong`.

## Attachments

`attachments.go` serves the S3 calls the daemon's S3 client makes: single PUTs, multipart uploads (the daemon uses them above 5 MB), GETs with ranges, DELETE. One object is capped at 1 GiB. Contents go to the store chosen with `-blob-store` (memory, `fs`, `fs:<dir>` or `s3://bucket/prefix`; see the root README). Requests are not authenticated: object names are random, and the clients encrypt the contents.

## State

With `-state-dir`, `chat.json` (conversations, messages, read pointers, inbox versions, the team registry), `attachments.json` and `gregor.json` are written every 30 seconds and on SIGTERM or SIGINT, and read at startup. Retention policies and minimum writer roles are kept in memory only and lost on restart.

## Admin routes

On the attachments port, loopback callers only (`internal/loopback`):

| Route | Use |
|---|---|
| `POST /__emulator/explicit_team` `{team_id, name, uids}` | the api registers a team's members; `GET ?team_id=` reads them back |
| `POST /__emulator/gregor_item` `{uid, category, body, key}` | the api creates a gregor item for a user and pushes it; a new item replaces the user's earlier ones of that category (with a key, only those with the same key) |
| `GET /__emulator/broker_state?uid=` | the last 128 `chat.activity` deliveries addressed to a uid; the integration test checks pushes with it |

## Limits

- `getThreadRemote` returns the newest `Pagination.Num` messages and ignores the `Next`/`Previous` cursors. `getInboxRemote` ignores its query and returns every conversation the user can see.
- Channel membership inside a team is not recorded: join, leave and remove-from-channel succeed and change nothing on the server.
- Team roles are not checked: any member may set a conversation's retention or minimum writer role, the minimum writer role is not enforced on posts, and the server does not delete messages that retention has expired.
- Team membership reaches chat through the api's best-effort HTTP push; if chat is down when a team changes, it keeps the old member list until the next membership change.
- Phones get no push notifications (see the root README).
