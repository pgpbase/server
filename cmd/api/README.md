# api server

A minimal REST server that implements the auth subset of `api.keybase.io` — enough to bring an unmodified Keybase daemon past startup.

## Status (v4 — auth + teams + kex2 device pairing)

All 8 endpoints in the auth subset are wired and end-to-end smoke-tested.

```
=== 1. login alice          → {session, csrf_token, uid, me.basics, status: OK}
=== 2. me (with session)    → {me: {basics, devices, public_keys, sigchain}, status: OK}
=== 3. user/lookup          → {them: [alice, null], status: OK}
=== 4. new_session refresh  → fresh {session, csrf_token, status: OK}
=== 5. me w/o session       → {status: BAD_SESSION, "X-Keybase-Session header missing"}
=== 6. login unknown user   → {status: BAD_LOGIN_USER_NOT_FOUND}
=== 7. sig/multi, merkle/path, key/multi → all return OK envelopes with stub payloads
```

## Endpoints

Response shapes follow what the clients decode (and, where the client reads fields ad hoc, observed responses).

### Auth (9)

| Endpoint | Method | Auth | Behavior |
|---|---|---|---|
| `getsalt` | GET | none | Returns hex salt + base64 login_session for known users |
| `login` | POST | none | Mints session+csrf for known users (passphrase *not* verified) |
| `new_session` | POST | session | Refreshes session+csrf tokens |
| `me` | GET | session | Returns current user's basics + devices/public_keys (from seed_device) |
| `user/lookup` | GET | none | Resolves `usernames=a,b,c` or `username=a` (singular form used by libkb resolver) or `uids=` to user records; unknown → null. `basics` now includes `status: 0` (active) per upstream's expectation in resolve.go. |
| `user/names` | POST | none | Reverse-lookup batch: `uids=` (comma-separated) → `{users: {<uid>: {username, full_name, eldest_seqno, status}}}`. Used by uidmap/uidmap.go's MapUIDsToUsernamePackages. |
| `sig/multi` | GET | none | Returns empty `sigs` array (no chain links to apply) |
| `merkle/path` | GET | none | Returns placeholder merkle root + empty path (note: upstream verifies merkle-root signatures — this stub is rejected by `keybase service`'s MerkleClient. See [root README's "Why no sigchain validation yet"](../../README.md#why-no-sigchain-validation-yet).) |
| `key/multi` | GET | none | Returns empty `keys` array |

**Seeded users now use real UIDs** derived as `sha256(lowercase_username)[0:15] || 0x19` (matching upstream's `libkb/uid.go::UsernameToUID`). Upstream verifies this mapping in `uidmap.go::CheckUIDAgainstUsername`, so round-number UIDs like `00…0119` don't work end-to-end:

| Username | UID |
|---|---|
| alice | `2bd806c97f0e00af1a1fc3328fa76319` |
| bob   | `81b637d8fcd2c6da6359e6963113a119` |
| carol | `4c26d9074c27d89ede59270c0ac14b19` |

### Teams (8)

| Endpoint | Method | Auth | Behavior |
|---|---|---|---|
| `team/exists` | GET | session | Returns `{exists, sc}` for the name (true for seeded teams: `alice.dev_team`, `bob.house`) |
| `team/storage` | GET | session | Reads one encrypted KV entry by `(team_id, namespace, entry_key)` |
| `team/storage` | POST | session | Writes a KV entry; rejects with REVISION_CONFLICT if claimed revision ≤ stored revision |
| `team/storage/list` | GET | session | Lists all entries in a namespace as `[{entry_key, revision}]` |
| `team/blocks` | GET | session | Lists team names the current user has blocked (empty by default) |
| `team/mentiondesc` | GET | session | Returns autocomplete data: `[{name, num_members, open}]` for all known teams |
| `team/key_pseudonym` | GET / POST | session | Get/store opaque per-team-key-generation 8-byte identifiers (stubbed to empty/no-op) |
| `team/get_invite_details` | GET | optional | INVITE_NOT_FOUND for any invite ID — emulator doesn't track invites |
| `team/reject_invite_acceptance` | POST | session | No-op success |

### Device provisioning (2)

| Endpoint | Method | Auth | Behavior |
|---|---|---|---|
| `kex2/send` | POST | none | Appends one message to the kex session mailbox (args: `I`=sessID hex, `sender`=deviceID hex, `seqno`=int, `msg`=base64) |
| `kex2/receive` | GET | none | Returns messages addressed to `receiver` (not from `receiver`) with `seqno > low`. Long-polls up to `poll` ms for new messages (wakes immediately when one arrives via `sync.Cond.Broadcast`) |

### Shape-only endpoints (14)

Each handler returns the response shape the client expects. Empty/null responses are the "no state yet" case.

| Endpoint | Method | Behavior |
|---|---|---|
| `user/user_ek` | GET | `{sigs: {}}` — no ephemeral keys for the queried UIDs |
| `user/user_ek_box` | GET | `EPHEMERAL_DEVICE_AFTER_EK` (code 2906) — this emulator device cannot decrypt |
| `user/device_ek` | POST | Accepts + stores the EK metadata sig under the user; returns `{status: OK}` |
| `user/device_eks` | GET | `{sigs: []}` — no device EKs registered |
| `team/team_ek` | GET | `{sig: ""}` — no team EK seeded |
| `team/team_ek_box` | GET | `{result: null}` — no team EK box |
| `team/member_eks` | GET | `{sigs: {}}` — no member EKs |
| `device/update` | POST | Registers a `Device` under the session's user (LKS halves not stored) |
| `follow` | POST | Accept-and-store as a track sigchain link; returns `{payload_hash, sig_id, status}` |
| `key/add` | POST | Accept-and-store as a sibkey/subkey link; returns `{kid, self_signed, sig_id, status, ukbids}` |
| `key/fetch_private` | GET | `{devices: {}, mtime: 0, per_user_key: null, private_keys: {}, version: 1}` |
| `merkle/first_root_with_skips` | GET | Reuses `MerkleSigner.IssueRoot` |
| `passphrase/recover` | GET | `{ctext: "", passphrase_generation: 1}` |
| `user/list_followers_for_display` | GET | `{csrfToken, users: [], version: 1}` — note camelCase per `autoCamel=1` |


## Session model

Sessions are minted on `login` (and refreshed by `new_session`) and live in an in-memory `Sessions` map keyed by token. Auth on session-required endpoints is by header: `X-Keybase-Session: <token>`. CSRF tokens are minted alongside but not validated — adding CSRF enforcement is a one-line check in `requireSession`.

The emulator does **not** validate passphrases. A login attempt against a known user always succeeds. Real Keybase performs PDPKA (Password-Derived Public-key Authentication) verification using the user's server-side salt and a triplesec-hashed passphrase; doing that here would require importing the upstream crypto packages.

## Build & Run

```sh
go build ./cmd/api
./api server                                       # listens on :3000 (matches DevelServerURI)
./api server -addr :8443 -cert s.crt -key s.key    # TLS for stage/prod-mode clients
```

For devel-mode clients (`KEYBASE_RUN_MODE=devel`), plain HTTP on :3000 is what the upstream `DevelServerURI` constant resolves to. For stage/prod mode the client requires HTTPS — supply a cert.

## What's NOT here

- **Passphrase verification.** Login accepts any passphrase for known users.
- **Signed sigchain links.** Every user has an empty `sigchain` array.
- **Real merkle tree.** `merkle/path` returns a placeholder root that clients with strict merkle verification will reject.
- **Per-device keys via sigchain.** Devices come from `/__emulator/seed_device` rather than from the upstream device-provisioning flow. `me.public_keys.all_bundles` and `me.devices` populate from seeded records.
- **Full user fields.** Real responses include things like email, picture, profile, follower counts — only the auth-critical basics + seeded devices are emitted.
- **Persistence.** Sessions and the kex mailbox are transient. User devices (added via `/__emulator/seed_device`) and team state are snapshotted to JSON every 30s and on SIGTERM, restored on next boot.
- **Team creation via sigchain.** Real Keybase teams come into existence by the founder posting a `team.root` sigchain link via `sig/post*`. The emulator does NOT validate sig payloads, so a client trying to create a new team fails. Use the seeded teams (`alice.dev_team`, `bob.house`) or extend `teams_store.go::Seed()` to add more by hand.
- **Team membership enforcement.** `team/storage` doesn't check that the calling session belongs to the team — any logged-in user can write to any team's KV. Real Keybase enforces this via the team's per-team-key generation.
- **kex2 → session promotion.** The kex mailbox transports the device-pairing messages correctly, but the *outcome* of a successful pairing (the new device posting a sigchain link to add itself, and the server gating subsequent `me`/`login` calls on the new device's keys) is not wired. The kex flow can complete bytes-wise; the new device won't show up in `me.devices`.

These gaps prevent a real Keybase client from completing provisioning, but the daemon does get past the initial `me` / `getsalt` / `login` round-trip — and now also resolves seeded team names and serves the team KV store. Goal of the emulator's auth + teams subset.
