# pgpbase server

An independent, open-source server for the open-source Keybase clients. Run your own instance and use the stock desktop app, CLI and (with the [pgpbase client](https://github.com/pgpbase/client) server picker) the Android app against it: signup and devices, end-to-end encrypted chat with push, teams, KBFS private/public/shared folders, attachments.

**Not affiliated with Keybase, Inc. or Zoom.** "Keybase" is their trademark and is used here only to say which clients this server works with. Nothing here is endorsed by them.

**Experimental and unaudited.** Use it for self-hosting with people you trust, testing and research. Read [Security](#security) before exposing it to a network.

pgpbase is meant as a foundation: a working, documented base that others can fork and take in their own direction.

## Why

The Keybase clients have always been open source (BSD-3-Clause, [github.com/keybase/client](https://github.com/keybase/client)); the server never was. The hosted service has been losing features (keybase.pub, public folders, the Stellar wallet, Web of Trust; see [the full list since 2016](docs/keybase-removals.md)) and every installation depends on it. This project reimplements the server side from the clients' published protocol definitions and observed wire behaviour, so the clients keep working against infrastructure anyone can run.

## Quickstart

Needs Go 1.26+ and `openssl`.

```sh
git clone https://github.com/pgpbase/server && cd server
make build      # → bin/{api,kbfs,chat,integration-test,openapi-extract}
make certs      # → tls/ (a private CA and a leaf certificate)
make run        # api, kbfs and chat in the background; `make stop` to stop
```

| Service | Address | Wire |
|---|---|---|
| REST API | `http://localhost:3000/_/api/1.0/` | HTTP (HTTPS with `TLS=1`) |
| KBFS block server | `localhost:7443` | TLS + framed-msgpack-RPC (always TLS) |
| KBFS metadata server | `localhost:7444` | TLS + framed-msgpack-RPC (always TLS) |
| gregor + chat | `localhost:9911` | framed-msgpack-RPC (TLS with `TLS=1`) |
| attachments (S3-shaped) | `http://localhost:9913` | HTTP |
| source offer | `http://localhost:3000/source` | HTTP |

State goes to `state/`, logs to `logs/`. Ports: `PORT_API`, `PORT_KBFS_BLOCK`, `PORT_KBFS_MD`, `PORT_GREGOR`, `PORT_ATTACHMENTS`, `PORT_KBFS_ADMIN`.

```sh
curl 'http://localhost:3000/_/api/1.0/getsalt.json?email_or_username=alice'
```

### File storage

KBFS blocks and chat attachments are kept in memory and saved in `state/` JSON snapshots by default. `BLOB_STORE` moves file contents out (metadata stays in the snapshots):

| `BLOB_STORE=` | contents go to |
|---|---|
| `memory` (default) | the JSON snapshots |
| `fs` | `state/kbfs/blobs/`, `state/chat/blobs/` |
| `fs:/some/dir` | that directory (`kbfs/` and `chat/` under it) |
| `s3://bucket/prefix` | any S3-compatible store; set `S3_ENDPOINT`, `S3_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` |
| `garage` | a local single-node [Garage](https://garagehq.deuxfleurs.fr) started and provisioned by `scripts/garage.sh` (needs the `garage` binary) |

Switching to a blob store moves existing contents into it; switching back to `memory` is refused at startup rather than losing data. Clients encrypt both blocks and attachments, so the store only sees ciphertext. Snapshots are written every 30 seconds, so a crash can lose a few seconds of metadata and leave an orphaned object behind.

## Using the clients

### Desktop daemon and CLI

`scripts/kb-client.sh` runs an unmodified client (`make client` builds `bin/keybase` and `bin/kbfsfuse` from a checkout of the client at `../client`, or `UPSTREAM_ROOT=...`). Each profile gets its own home under `clients/<profile>`:

```sh
make client
scripts/kb-client.sh dana up
scripts/kb-client.sh dana signup --username dana --no-email
scripts/kb-client.sh erin up && scripts/kb-client.sh erin signup --username erin --no-email
scripts/kb-client.sh dana chat send erin "hello"
echo hi | scripts/kb-client.sh dana fs write /keybase/private/dana,erin/hi.txt
scripts/kb-client.sh erin fs read /keybase/private/dana,erin/hi.txt
```

The client runs in devel mode with the server URLs, the server's merkle key (read from `/.well-known/keybase-instance.json`) and the stack's CA set for it. For a stack started with `TLS=1`, run it as `TLS=1 scripts/kb-client.sh ...`.

### Android

The [pgpbase client](https://github.com/pgpbase/client) Android build adds a server picker. It reads `/.well-known/keybase-instance.json`, which `make run` serves. For a phone on your network:

```sh
rm -f tls/server.crt tls/server.key            # keeps the CA, reissues the leaf
CERT_HOSTS=192.0.2.10 make certs               # the name/IP the phone uses
PUBLIC_HOST=192.0.2.10 TLS=1 make run
```

In the app, change the server and enter `http://192.0.2.10:3001`. With the stack's private CA the description (which carries the CA) comes over plain http, so do this on a network you trust. A bare address (`kb.example.com`) means https with a certificate the phone already trusts.

## What works

Checked with `make test-integration` (an unmodified daemon driven through ~540 steps) against the client pinned in `go.mod` and `cmd/integration-test/upstream_pin.txt`, and by hand with desktop daemons and the Android build.

| Feature | Status | Notes |
|---|---|---|
| Signup, login, devices, paper keys | ✓ | Sigchains posted by the clients are stored and served; passphrase login checks the pdpka signature; session tokens must be signed by one of the user's keys. |
| Merkle tree | ✓ | Signed roots in devel run mode, with a per-instance key. |
| Chat, push, team channels | ✓ | Per-user inbox versions; pushes reach members only. |
| KBFS | ✓ | Private, public, shared and team folders. Per-folder access checks: writers write, readers read, anyone reads a public folder; team folders follow team roles. Folder contents stay end-to-end encrypted. |
| Attachments | ✓ | S3-shaped store with multipart uploads and ranged reads. |
| Stellar wallet API | ◐ | **Simulated** ledger kept by this server: balances come from signed transactions the client submits. Never connected to the Stellar network; nothing has value. |
| Server-side sigchain validation | ✓ | Every chain-posting endpoint (`sig/multi`, `key/multi`, `sig/post`, `key/add`, `follow`) verifies each link's signature (NaCl, or OpenPGP against the PGP keys the poster delegated) by an active key of the poster, requires `body.key.uid` to be the poster, refuses a link whose seqno is not the chain tail + 1 or whose prev is not the tail's link ID, and lets only one of two posts racing for the same tail land. Both kinds of chain are then replayed, before anything is stored, with the upstream code the daemon runs when it loads them. User links: the chain as `sig/get` serves it, new links on top, goes through libkb's `SigChain.LoadServerBody` and `VerifySigsAndComputeKeys` against the key family `user/lookup` serves, so the server enforces the key family rules clients would: an eldest key starts each subchain (an eldest re-key starts a new one and retires the old keys), delegations and revocations are signed by a sibkey active at the link, sibkey and per-user-key reverse signatures verify, delegated keys are in the key family, uid and username match on every link; and a subkey's parent must be an active sibkey. The active keys NIST, KBFS and chat trust are the ones that replay leaves active. Team links: upstream's team chain player (`teams.AppendChainLink`) enforces link rules per type, the role each link needs, member and invite sanity, implicit-team rules, team ID = hash of the root name, subteam naming and renames, and per-team-key reverse signatures; the server adds next-generation per-team keys, a root team keeping an owner, both halves of subteam create/rename/delete, and owner-only root deletion. Not checked: signing-key validity at a link's merkle time, revoking an unknown or already revoked key (libkb accepts it), PGP-signed V2 links (refused, as libkb cannot import them), proofs' remote content, ratchets and the hidden team chain. Clients still verify every chain they load. |
| Push notifications to phones | ✗ | The apps register a Firebase (Android) or APNs (iOS) token with `device/push_token`, and only Keybase holds the credentials to send to those. Phones get new messages while the app is connected. A client fork can ship its own Firebase project, or switch to [UnifiedPush](https://unifiedpush.org/) for push without Google services. |

## Client versions and removed features

The server builds against `github.com/keybase/client/go` at the commit in `go.mod` (currently upstream master `59b24b9c83`, client 6.7.x). Upstream has removed features since the 2024 fork point of [pgpbase/client](https://github.com/pgpbase/client); the server still implements the endpoints for those that had server-side state. To bring one back in a client fork, revert these upstream commits (and their follow-ups). [docs/keybase-removals.md](docs/keybase-removals.md) lists every removal since 2016 with its source.

| Feature | Removed in | Notes |
|---|---|---|
| Stellar wallet (send, receive, trustlines, chat payments, CLI) | `87059b9d98` (2026-11-23, #29917) | −45k lines; the current client keeps only view/export/delete. This server still answers the `stellar/*` endpoints. |
| Web of Trust (vouching for other users) | `ef69fd23d6` (2026-08-27, #29528), `1e19a5da4e` | |
| Public KBFS folder writes | `1be7e8a034` (2026-11-20, #29914) | Keybase disabled writes server-side; this commit only improves the client's error. This server allows writes. |
| Blind merkle tree (hidden team chains) | `1bed523ded` (2026-08-18, #29555) | |
| Browser extensions, kbnm | `e3770b5750` (2026-08-17, #29542) | |
| Owner-device lookup during provisioning | `a701bba10d` (2026-07-28, #29468) | Endpoint `key/owner/device`; still served here. |

## Security

Know what this server does not protect against before exposing it:

- **Merkle key.** `make run` creates a per-instance signing key in `state/api/merkle.seed`. Without `-merkle-seed-file` (tests, `MERKLE_SEED=builtin`) the api uses a development key derived from a public string, which anyone can sign with.
- **Seeded test users** (`/__emulator/seed_*`, loopback only) have keys derived from constants in the source, including a known paper key.
- **KBFS** with `-api-url` (`run-all.sh` sets it) checks each folder's members, taken from its latest metadata, or from the handle its ID was allocated for, or from the team its ID was made from. Private folders: writers read and write, readers read. Public folders: anyone reads, including logged-out daemons; writers write. Team folders: team readers read, writers and above write, with roles fetched from the api and cached for 2 seconds, so a removed member loses access within that time. Unresolved assertions (`bob@twitter`) get no access. Only the folder's own readers may look up or create a folder by handle. A metadata update must name the connection's user and device as its last modifier, and readers may put only a rekey. Metadata must be validly signed by the connection's device and follow the folder's latest revision; out-of-date writes get the conflict errors the daemon resolves. New-revision notices stop once a connection's user can no longer read the folder, and team quota is shown only to team members. Not enforced: key-half deletion (any signed-in user can delete a half if they know its id). Without `-api-url` any signed-in user can read and write any folder. Server key halves are released only to the user and device they were stored for.
- **Chat** verifies gregor sessions against the user's active keys when started with `-api-url` (`run-all.sh` does). Every chat and gregor call is bound to the connection's verified user and checked against conversation or team membership. Without `-api-url` (dev mode) the uid a client names at `syncAll` is trusted.
- **Attachments** (port 9913) take any GET, PUT or DELETE without auth. Object names are unguessable, but anyone who can reach the port and learns a name can fetch, overwrite or delete it.
- `/__emulator/*` admin routes answer only loopback callers, and refuse requests that look like they came from a browser (an `Origin` header, a non-loopback `Host`, or a body that isn't `application/json`). Don't reverse-proxy them.
- **Instance descriptor.** Clients fetch `/.well-known/keybase-instance.json`, including the TLS CA and merkle key, over whatever URL the user typed. Over plain HTTP that is trust on first use: serve it over HTTPS, or check the values out of band.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Repository layout

```
cmd/api/              REST API, merkle tree, sigchains, teams, device pairing, simulated Stellar ledger
cmd/kbfs/             KBFS block and metadata servers
cmd/chat/             chat.remote, gregor push, attachment store
cmd/integration-test/ end-to-end harness: the servers plus an unmodified daemon
internal/blobstore/   memory / directory / S3 object storage
spec/                 OpenAPI 3.1 description of the REST API, with source traceability
tools/openapi-extract generates spec/ from the client's Go source
scripts/              certs, run/stop, client wrapper, Garage, notices
```

`make spec` regenerates `spec/keybase-api.openapi.json` from a client checkout (`UPSTREAM_ROOT`). `-corpus <dir>` optionally adds response shapes from recorded responses of your own server.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Commits are signed off under the [Developer Certificate of Origin](https://developercertificate.org/) (`git commit -s`).

## License

[GNU Affero General Public License v3.0 or later](LICENSE). If you run a modified version for others, offer them its source: `-source-url` sets what `/source` points to.

The server links code from the Keybase client (BSD-3-Clause, Copyright (c) 2015 Keybase) and other libraries; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES), regenerated by `scripts/gen-notices.sh`.
