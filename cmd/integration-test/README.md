# integration-test

Drives unmodified Keybase daemons (`keybase service` plus `kbfsfuse`, built from the pinned client) against this repo's api, kbfs and chat servers, and checks what the users see. The run passes end to end at the client commit in `upstream_pin.txt` (`59b24b9c83`).

## Running it

```sh
make test-integration
```

That target:

1. Builds `bin/{api,kbfs,chat,integration-test,openapi-extract}` (`make build`).
2. Builds `bin/keybase` and `bin/kbfsfuse` from the client checkout at `$UPSTREAM_ROOT` (default `../client`). The build runs inside the client's own module so its `go.sum` covers the daemon's dependencies.
3. Runs `bin/integration-test -repo-root . -upstream-root $UPSTREAM_ROOT -timeout 1800s`, which:
   - refuses to start if the client checkout's `HEAD` does not match `upstream_pin.txt` (`-pin-check=false` overrides);
   - starts api, kbfs and chat on ports of its own (api 13000, gregor 19911, chat-only 19912, kbfs 17443 and 17444, kbfs admin 17445, attachments 19913), so a stack started with `make run` is left alone. api and chat run without TLS (the daemon's devel-mode `http://` and `fmprpc://` URIs); kbfs uses TLS on a certificate the harness makes, because libkbfs only dials TLS. kbfs and chat get `-api-url`, so sessions and folder access are checked as under `run-all.sh`;
   - starts one daemon and one `kbfsfuse -mount-type=none` per user, each under a fresh `KEYBASE_HOME`, with the server URIs, the api's merkle KID (`KEYBASE_MERKLE_KIDS`) and the kbfs CA (`KEYBASE_TEST_ROOT_CERT_PEM`) set;
   - runs the scenario below and prints `integration-test: PASS`, or `integration-test: FAIL` with the reason.

With `BLOB_STORE=fs`, `fs:<dir>` or `s3://bucket/prefix` the scenario runs with KBFS blocks and attachments in that store. The other flags are `-keybase-bin`, `-keep` and `-timeout` (`bin/integration-test -h`).

## What the scenario covers

Steps are numbered in the source, up to 540. The scenario stops at the first failing step.

| Area | What happens | Where |
|---|---|---|
| Login | alice and bob are seeded with `/__emulator/seed_device` and log in with `keybase oneshot` and the seeded paper key; `keybase status` must show them logged in. A third daemon, carol, joins for the KBFS checks. | `scenario_login_chat_push.go` Steps 1-5 |
| KBFS | `keybase fs write` through alice's kbfsfuse (Step 4). Step 4a waits for the private KBFS merkle root to be committed into the api's signed main root, checks it decodes the way the daemon decodes it, and has alice's daemon load a user against it. | `scenario_kbfs_merkle.go` |
| KBFS access | Private, shared (`alice,bob`), reader (`alice#bob`), public and team folders: who may read, who may write, and that carol, a non-member, is refused. In the team folder bob writes, is removed, his daemon gets `team.exit`, his KBFS flushes its team cache, and he can no longer read old or new files. All checks run and failures are reported together. | `scenario_kbfs_access.go` |
| Chat and push | `chat api-listen` runs on both daemons. Messages, replies, edits, reactions, deletes and an attachment must reach the other daemon's listener, and the chat server's `/__emulator/broker_state` must record the delivery, and none for a non-member. An exploding message is sent (the sender side of the ephemeral-key flow). Team channels: create, list, add, join, remove from, rename. | `scenario_login_chat_push.go` Steps 6-12, 44-50, 59-69, 527, 535-539 |
| Teams | Explicit team create, add and remove members, role changes (writer, admin, bot, restricted bot), leave, open-team settings, key rotation, subteams and nested subteams with chat, subteam rename and delete. | `scenario_login_chat_push.go` Steps 13-37, 77 |
| Restarts | api and chat are stopped with SIGTERM and started again on the same state directory; users, teams and the chat server's team registry must survive, and a user who never existed must still be refused. | Steps 528 and 534 |
| CLI and API surface | Several hundred probes: CLI verbs (`id`, `follow`, `device list`, `team list-memberships`, `chat list`, `sign`, `home`, ...), `keybase apicall <endpoint>` for endpoints the daemon rarely calls on its own, and direct HTTP calls for flows no daemon verb drives here (website-style signup, the kex2 mailbox, the simulated Stellar endpoints, the KBFS public-folder admin routes). | `scenario_apicall_passthrough.go`, `scenario_cli_surface.go` |

## Reading a failure

The last line names the failing step and usually quotes the CLI's stdout and stderr. Then look in `logs/integration-test/`:

| File | Contents |
|---|---|
| `api.log`, `kbfs.log`, `chat.log` | server logs (a restarted server appends to its log) |
| `daemon-<user>.log` | `keybase service --debug` output |
| `kbfsfuse-<user>.log` | the user's KBFS client |

The servers' state is in `state/integration-test/`. Both directories are kept after every run and wiped when the next run starts. The daemons' home directories (`$TMPDIR/keybase-integ-<user>-*`) are removed at the end of a passing run unless `-keep` was given; a failed or timed-out run keeps them.

## Limits

- Fixed ports: run one instance at a time.
- Users log in with seeded devices and a fixed paper key (`IntegrationPaperKeyPhrase` in `cmd/api/sigchain_signer.go`). `keybase signup` and kex2 device provisioning are not driven through a daemon; their server endpoints get HTTP probes only.
- Only api and chat are restarted; kbfs persistence is covered by its unit tests.
- The pin check compares `HEAD` with the pinned commit as a prefix, so a descendant of the pin fails it.
- Linux only: the harness uses process groups and runs some CLI verbs under `script(1)` to give them a terminal.

## Files

| File | Role |
|---|---|
| `main.go` | flags, pin check, run and exit code |
| `harness.go` | starts, stops and restarts the servers and daemons; ports; readiness checks |
| `cli.go` | runs `keybase` verbs (with or without a terminal), streams `chat api-listen`, calls admin routes |
| `chain_signer.go` | signs V1 chain links for users created by HTTP-level signup probes |
| `scenario_*.go` | the steps |
| `syscall_unix.go` | process-group setup |
| `upstream_pin.txt` | the client commit the scenario runs against |
