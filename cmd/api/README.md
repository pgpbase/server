# api server

The REST API the Keybase clients call at `<server>/_/api/1.0/<endpoint>.json`, with the user and team sigchains and the signed merkle tree behind it.

## What it serves

`handlers.go` maps 209 endpoint names to handlers; an unknown endpoint gets HTTP 404 with a `NOT_FOUND` status. Responses use the standard envelope (`status.code`, `status.name`) and the shapes the clients decode. For the endpoints the pinned client calls, with call sites, see [spec/](../../spec/).

| Group | Endpoints (examples) | Notes |
|---|---|---|
| Signup, login, sessions | `signup`, `getsalt`, `login`, `new_session`, `sesscheck`, `me`, `passphrase/*` | Passphrase login checks the posted pdpka5/pdpka4 signature, or the stored pwh, or (for website-style signups) a scrypt verifier of the passphrase. Calls also authenticate with a NIST signed by an active device key. |
| Users | `user/lookup`, `user/names`, `user/card`, `user/user_search`, `user/keys`, `user/*_ek*` | UIDs are `sha256(username)[:15] ‖ 0x19`, as `libkb.UsernameToUID` computes them. |
| Sigchains and keys | `sig/multi`, `sig/post`, `sig/get`, `key/multi`, `key/add`, `key/revoke`, `follow`, `key/fetch_private` | Links are verified and replayed with the client's own code before they are stored; see "Server-side sigchain validation" in the [root README](../../README.md#what-works). |
| Merkle | `merkle/root`, `merkle/path`, `merkle/first_root_with_skips`, `merkle/first_root_with_hidden` | Signed roots with history and skip sequences. Roots also carry the KBFS merkle roots the kbfs server commits. |
| Teams | `team/get`, `team/implicit`, `team/exists`, `team/storage`, `team/team_ek`, `team/*_showcase`, ... | Teams come from their sigchains: membership and roles are read from upstream's team chain player state. `team/get` answers `TEAM_READ_ERROR` (2623) to a non-member of a private team. The team key-value store (`team/storage`, `keybase kvstore`) is open to explicit members: readers read, writers and above write and delete; each entry is returned with the device that signed it. After each team link the members are sent `team.change`, `team.exit`, `team.rename`, `team.delete` or `team.newly_added_to_team` gregor items through the chat server. |
| Devices | `device/update`, `device/check_name`, `kex2/send`, `kex2/receive` | `kex2/*` relay device-provisioning messages; `kex2/receive` long-polls. |
| KBFS | `kbfs/favorite/*`, `kbfs/git/team/*`, `kbfs/pseudonym/*`, `kbfs/problem_sets` | Favorites changes reach the user's daemons as `kbfs.favorites` gregor items. |
| Stellar | 39 `stellar/*` endpoints | A simulated ledger; see the root README. |
| Account and profile | `account/*`, `email/*`, `user/phone_number*`, `profile-edit*`, `home/*`, `user/set_blocks`, ... | |

Outside `/_/api/1.0/` it serves `/source` (the `-source-url` link) and, with `-instance-ca`, `/.well-known/keybase-instance.json`, the description the pgpbase Android build reads.

## Security

See [Security](../../README.md#security) in the root README: the merkle key, seeded test users and the admin routes are the parts that concern this server.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `:3000` | listen address (`:3000` is the client's devel-mode server URI) |
| `-cert`, `-key` | none | serve HTTPS with this PEM certificate and key; set both or neither |
| `-state-dir` | none | directory for the JSON snapshots; empty means no persistence |
| `-merkle-seed-file` | none | merkle signing key seed, created with a random seed if missing; empty means the built-in development key |
| `-chat-admin-url` | none | the chat server's admin base (`http://localhost:9913/__emulator`); team membership and gregor items go there |
| `-source-url` | `https://github.com/pgpbase/server` | what `/source` points to (AGPL section 13) |
| `-instance-ca` | none | CA served in the instance description; setting it turns the description on |
| `-instance-name`, `-instance-host`, `-instance-api-url` | none | name and public address in the description; host and URL default to the request's |
| `-instance-push-port`, `-instance-push-tls` | `9911`, `true` | gregor port and whether it speaks TLS |
| `-instance-bserver-port`, `-instance-mdserver-port` | `7443`, `7444` | kbfs ports |
| `-instance-http-addr` | none | also serve only the description over plain HTTP on this address, for an https api whose CA clients learn from the description |

`scripts/run-all.sh` (`make run`) shows a full command line. By hand:

```sh
./bin/api -addr :3000 -state-dir state/api -merkle-seed-file state/api/merkle.seed \
    -chat-admin-url http://localhost:9913/__emulator
```

## State

With `-state-dir`, these files are written every 30 seconds and on SIGTERM or SIGINT, and read at startup: `users.json`, `sigchain.json`, `teams.json`, `merkle.json` (root history, so daemons that cached a root don't see a rollback after a restart), `ek.json`, `stellar.json`, `favorites.json`.

Everything else is in memory and lost on restart: login sessions (daemons using NISTs are not affected), kex2 mailboxes, and the smaller stores such as blocks, phone numbers, uploaded PGP private keys, showcases, invitations and home-screen items.

## Admin routes

`/__emulator/*` on the same port answers only loopback callers that don't look like a browser (`internal/loopback`). The kbfs server calls `team_members` and `kbfs_roots`; the rest seed test fixtures.

| Route | Use |
|---|---|
| `GET /__emulator/team_members?team_id=` or `?tlf_id=` | a team's explicit members and roles, and its newest per-team encryption KID; kbfs folder access uses it |
| `POST /__emulator/kbfs_roots` | the kbfs server commits KBFS merkle roots into a new main root |
| `POST /__emulator/seed_device`, `seed_team`, `seed_special_key`, `seed_problem_set`, `seed_teambot_box`, `seed_pubsub_event`, `seed_endangered_tlf`, `seed_home_todo`, `seed_home_announcement`, `seed_stellar_asset`, `seed_inflation_destination` | test fixtures |
| `POST /__emulator/reset` | clear devices, teams and the auxiliary in-memory stores |

## Limits

- The main merkle tree is a single leaf node holding every user's and team's chain tail; `merkle/path` returns that node. It grows with the number of users.
- Seeded users (alice, bob, carol) have no passphrase credential, so `login` accepts them without one.
- Push notifications to phones are not sent (see the root README).
