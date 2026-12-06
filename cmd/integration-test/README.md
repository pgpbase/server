# integration-test

A Go binary that drives an unmodified Keybase daemon through the user journey login → KBFS write → chat send → push received, against the api/kbfs/chat emulators in this repo. It is the executable proof that the project thesis (running an unmodified client against open-source infrastructure) holds end to end.

## How to run

```sh
make test-integration
```

That target:

1. Builds `bin/{api,kbfs,chat,integration-test}-emulator` from this repo.
2. Builds `bin/keybase` from the upstream worktree at `$UPSTREAM_ROOT` (default `../client`) — runs `go build` from inside the upstream module so its go.sum resolves the daemon's many transitive deps.
3. Stops any prior emulators started by `make run`.
4. Runs `./bin/integration-test`, which:
   - Verifies the upstream worktree's HEAD matches `cmd/integration-test/upstream_pin.txt` (currently `59b24b9c83`).
   - Spawns the three emulator binaries into `./logs/integration-test/`: api and chat with `-no-tls` (devel mode uses `fmprpc://` not `fmprpc+tls://`), kbfs with TLS on a certificate the harness makes (libkbfs only dials the block/md servers over TLS).
   - Polls every TCP port + an api server HTTP probe for readiness.
   - Seeds alice + bob devices via `POST /__emulator/seed_device`.
   - Spawns two `keybase service` instances under per-test `KEYBASE_HOME` tmp dirs, each with its own `kbfsfuse -mount-type=none` (the service forwards `keybase fs` / SimpleFS calls to it) trusting the harness CA via `KEYBASE_TEST_ROOT_CERT_PEM`.
   - Drives `keybase oneshot`, `keybase fs write`, `keybase chat send` as alice.
   - Verifies push to bob via `GET /__emulator/broker_state` on chat server.
   - Tears everything down on success; keeps `./logs/integration-test/` + the per-test homes on failure for forensics.

Override the upstream worktree path:

```sh
UPSTREAM_ROOT=/path/to/client make test-integration
```

## Architecture (council recommendation)

Mixed CLI + RPC, with a hard division:

- **CLI** drives the verbs a user actually types: `login`, `fs write`, `chat send`. These are the contract being demonstrated — they go through `exec.Command("keybase", …)` in `cli.go`.
- **RPC** over the daemon's Unix socket (`$XDG_CACHE_HOME/keybase/keybased.sock`) drives assertions and tight-loop waits — typed `chat1.LocalClient` / `keybase1.LoginClient` instead of scraping CLI text. (Not yet built in this iteration — TODO in `scenario_login_chat_push.go`.)

The split exists because parsing human-formatted CLI output for assertions is the brittlest possible substrate; typed RPC clients are already on disk via the `replace` directive in `go.mod`.

## File layout

| File | Role |
|---|---|
| `main.go` | flag parsing, top-level orchestration, exit codes |
| `harness.go` | start/stop emulators + daemons, manage temp `KEYBASE_HOME`s, readiness polling |
| `cli.go` | typed wrappers around `exec.Command("keybase", …)` and admin HTTP calls |
| `scenario_login_chat_push.go` | the actual scenario steps + push verification |
| `syscall_unix.go` | Linux-specific process attributes (Setpgid for isolation) |
| `upstream_pin.txt` | the upstream commit this scenario was written against |

## Honest gaps (current state — as of the first run that drove the upstream daemon)

The harness gets the daemon through the following chain successfully:

1. emulator startup (api, kbfs, chat) on the harness's high-port range with `-no-tls`
2. `/__emulator/seed_device` for alice + bob
3. `keybase service` startup against per-test `KEYBASE_HOME`
4. `keybase oneshot --username alice` → daemon calls:
   - `GET user/lookup.json?username=alice&multi=1` ✓ (array form, used by libkb's resolver)
   - `POST user/names.json` ✓
   - `GET merkle/root.json?c=1` ✓ **signed by the emulator's deterministic ed25519 key; daemon accepts via KEYBASE_MERKLE_KIDS**
   - `GET merkle/path.json?uid=…&load_deleted=1&…` ✓ (returns top-level uid/username/sigs/uid_proof_path)
   - `GET user/lookup.json?uid=…&load_deleted=1` ✓ (dict form, used by upak_loader)
   - `GET sig/get.json?uid=…&low=0` ✓ (returns empty `sigs` array)
   - `LoadUser → InsertEldestLink → ok` ✓ (Phase E2: V1 NaCl eldest link signed by alice's deterministic eldest key, payload + si1 + sig_version=1)
   - `oneshot --paperkey <dummy> → FindDeviceKey → ok` ✓ (Phase E3: V1 NaCl sibkey link delegating the paper-key KID, with the reverse_sig cycle; paper-key KID derived from upstream's scrypt+ed25519 recipe so it matches what the daemon derives client-side)
   - `oneshot → checkLogin → sesscheck 200` ✓
   - `oneshot → commitLoginChanges → ok` ✓
   - `keybase status --json` → `"Username": "alice", "LoggedIn": true, "SessionIsValid": true` ✓ ✓ ✓
   - `keybase fs write /keybase/private/alice/integ.txt` ✓ (there is no `simplefs` verb: until the harness ran kbfsfuse it was a no-op printing "No help topic"; `scenario_kbfs_access.go` now checks folder access across alice, bob and carol)
   - `keybase chat send alice,bob` partially:
     - `team/implicit.json` ✓ (returns `SC_TEAM_READ_ERROR` 2623 — daemon decides to create)
     - `LookupOrCreateImplicitTeam → CreateImplicitTeam → ok` ✓ (precheck passes thanks to per_user_key links, so alice has a PUK and becomes the team owner)
     - `sig/multi POST team_root` ✓ (`SigchainStore` accepts the team chain link)
     - `TeamLoader#load2(<team_id>)` ✓ (merkle history layer + skip-sequence verification + team leaf in private slot for private teams + hidden chain advertisement → daemon parses the merkle leaf cleanly, calls team/get to fetch the chain)
     - `team/get.json?id=<team_id>` ✓ (returns the stored sigchain links + minimal metadata)
     - Team chain link replay ✗ → **V2 outer-link reconstruction wall** — the daemon validates each chain link by recomputing its link_id from the wrapped V2 "outer link" bytes (sig2_imploded packet's outer link), not just sha256(payload). We stored sig + sig_inner from the original POST but not the V2 outer-link structure. To replay the team_root link successfully, the emulator would need to reconstruct the sig2Imploded outer link from the stored fields (curr=sha512(payload), prev, seqno, link_type, sig_inner_hash) and emit it as the `si2` field in team/get's chain array.

Walls cleared in this autonomous run: `HasActiveKey()=false` → `InsertServerEldestKey` (PGP-only) → `InsertEldestLink` → `No device found for paper key` → `commit/sesscheck` → **alice login succeeded + KBFS write succeeded** → `team has no owners` (per_user_key links unlock implicit team creation) → `team/implicit 404` (added stub returning SCTeamReadError) → merkle root/path hash consistency (added skip table in payload + tail-gated SCMerkleUpdateRoot) → **the daemon's full team_root POST cycle completes** → halts at TeamLoader's skip-sequence demand.

The integration test now demonstrates that an unmodified `keybase service`:
1. Authenticates as a real user via paper-key (full crypto verification)
2. Writes to KBFS
3. Resolves implicit teams with valid per_user_keys
4. Creates a team locally + posts its root link to the server

Remaining (chat-send): implement the merkle history layer so the daemon's `verifySkipSequence` can accept tree advancement, then the team's chat conversation lookup, message storage, and push-broadcast flows.

The current block is `InsertServerEldestKey` in `libkb/keyfamily.go:375` returning `KeyFamilyError{"InsertServerEldestKey found a non-PGP key."}`. The daemon falls into that path when (a) the merkle leaf carries a non-nil eldest_kid (Phase E fixed this), AND (b) the user's sigchain is empty (sig/get returns no links). In that branch the daemon assumes the eldest key must be PGP; NaCl eldest_kids without a sigchain are rejected.

The unblock is *Eldest-link synthesis*: return one real signed `eldest` sigchain link from `sig/get`. The daemon then goes through `verifySubchain` → `InsertEldestLink` instead, which handles NaCl eldest. Synthesizing requires implementing the V1 NaCl "si1 imploded" format (libkb/chain_link_parse_2.go::importLinkFromServerV1NaCl, lines 154-212) or the V2 unstubbed variant (decodeSig2Imploded + OuterLink construction). Both are real work — see the Phase E TODO in `cmd/api/merkle.go`.

So the integration test now stops at sigchain validation — the same fundamental boundary the README has always called out. Earlier blocks (merkle/root, missing fields, wrong response shapes) have all been resolved. Steps that would follow once sigchain is unblocked:

5. `fs write` — KBFS path. The daemon's `keybase service` doesn't serve KBFS itself; the harness runs a `kbfsfuse -mount-type=none` per daemon.
6. `chat send` — chat is served via `keybase service`; routes through gregor connection to chat server's chat.1.remote (now registered on the gregor port).
7. Push verification two ways (broker_state oracle + `chat api-listen` on bob).

**What the harness already proved:**

- emulator binaries come up clean with `-no-tls` and the high-port range
- the daemon's devel-mode URI defaults can be overridden via `KEYBASE_SERVER_URI` / `KEYBASE_PUSH_SERVER_URI`
- the daemon's socket lands at `$XDG_RUNTIME_DIR/keybase.devel/keybased.sock`
- the api server's `user/lookup` is consumed correctly in both array (`multi=1`) and dict shapes
- `user/names`, `sig/get`, `basics.status`, real UIDs (sha256(username)[0:15] || 0x19) are now in place
- `merkle/root` is **signed** by an emulator-owned ed25519 key with a deterministic seed; harness sets `KEYBASE_MERKLE_KIDS` so the daemon trusts it
- `merkle/path` emits the full top-level field set the daemon's `readUserFromAPIRes` expects (uid, username, uid_proof_path, reset_chain, sigs)
- `public_keys.all_bundles` is a `[]string` of raw KID hexes (per upstream `libkb/keyfamily.go::RawKeyFamily`), not nested objects
- `/__emulator/seed_device` + the broker-state oracle endpoints work and are smoke-tested

**Smaller follow-ups, not yet handled:**

- The `oneshot` CLI invocation uses a dummy paper-key phrase. Once merkle is unblocked, the daemon will still want a real device key to bind the session — `seed_device` registers the public KIDs but the daemon needs to sign with the matching private key.
- The "receiver via `chat api-listen`" verification is a planned follow-up; today the test verifies push delivery solely via the chat server broker_state admin oracle.
- The pin-check is exact-prefix string compare, not a real git ancestry check. Suitable for "did the worktree drift?" not for "is this a descendant of the pinned commit."

These are all real, expected limits — not hidden defects. The harness's value today is precisely that it surfaces each failure with a clear, actionable next step rather than pretending to pass.
