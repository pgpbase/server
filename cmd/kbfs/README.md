# kbfs server

A standalone server that speaks both KBFS RPC protocols: the BlockServer (encrypted block storage) and the MDServer (folder metadata).

## Status (v2)

Working. Both protocols implemented over framed-msgpack-RPC + TLS, with round-trip tests proving the wire format matches what the upstream Keybase client dials.

```
go test ./cmd/kbfs -v
=== RUN   TestEmulatorRoundTrip      (Block: put/get/ping)
--- PASS: TestEmulatorRoundTrip (0.00s)
=== RUN   TestMDServerRoundTrip      (MD: ping/put/get/getKeyBundles/lock/releaseLock)
--- PASS: TestMDServerRoundTrip (0.00s)
PASS
```

## Wire protocols

| Service | Protocol name | Methods | Source AVDL |
|---|---|---|---|
| BlockServer | `keybase.1.block` | 17 | `protocol/avdl/keybase1/block.avdl` |
| MDServer | `keybase.1.metadata` | 27 | `protocol/avdl/keybase1/metadata.avdl` |

Both protocols are imported as the upstream-generated Go code (`go/protocol/keybase1/{block,metadata}.go`) via the `go.mod` replace directive pointing at the local client checkout — no hand-rolled wire types. On-the-wire bytes are byte-identical to what `bserver_remote.go` / `mdserver_remote.go` expect.

## Topology

One binary, two TLS listeners. Both share a single self-signed certificate by default (configurable per-listener if you split them later).

- `-block-addr` (default `:7443`) — BlockServer
- `-md-addr` (default `:7444`) — MDServer

The upstream client expects them on different ports (it dials `bserver.*` and `mdserver.*` as distinct connections), so the dual-listener shape is what the client wants.

## Implementation summary

### BlockServer (`blockserver.go` + `store.go`, ~290 lines)

| Method group | Behavior |
|---|---|
| `getSessionChallenge`, `authenticateSession` | Single-use challenge; the token is verified with upstream `auth.VerifyToken` and, with `-api-url`, its KID must be one of the user's active keys |
| `putBlock`, `putBlockAgain` | Stores block contents in the configured blob store (memory, fs or S3), keyed by `(folder, blockHash)`; folder writers only |
| `getBlock` | Returns stored payload + size + status (LIVE if any live refs, else ARCHIVED); folder readers only |
| `getBlockSizes` | Batch size/status lookup |
| `addReference`, `delReference`, `archiveReference` | Live/archived ref tracking by nonce |
| `delReferenceWithCount`, `archiveReferenceWithCount` | Same with `liveCount` returned |
| `getReferenceCount` | Live or archived count from the store |
| `getUserQuotaInfo` family | Generous defaults (1 TiB user, 1 GiB git) |
| `blockPing` | Empty success |

### MDServer (`mdserver.go` + `mdstore.go`, ~290 lines)

| Method group | Behavior |
|---|---|
| `getChallenge`, `authenticate` | Same handshake as the block server |
| `putMetadata`, `getMetadata`, `getMetadataByTimestamp` | Stores ordered MDBlock revisions per folder, returns inclusive ranges |
| `getKeyBundles` | Returns the bundles supplied at the most recent putMetadata for that folder |
| `lock`, `releaseLock` | Per-folder lock IDs |
| `truncateLock`, `truncateUnlock` | Reuse folder lock with ID=1 |
| `getFolderHandle`, `getLatestFolderHandle` | Synthesized handle on first request, persisted in store |
| `registerForUpdates` | Pushes new revisions to subscribed connections (`mdbroker.go`) |
| `putKeys`, `getKey`, `deleteKey` | Server key halves; `getKey` releases a half only to the user and device it was stored for |
| `pruneBranch` | Forgets the calling device's unmerged branch (as upstream's in-memory md server does) |
| `getFoldersForRekey`, `startImplicitTeamMigration` | No-ops with logging |
| `ping`, `ping2` | Liveness, returns server timestamp |
| `getMerkleRoot*`, `getMerkleNode`, `findNextMD` | KBFS merkle trees (`merkle.go`): per tree (public, private, team) TLF ID → head revision leaf, built with upstream go-merkle-tree; private and team leaves encrypted to the folder's TLF key or the team's key; roots committed into the api's signed main merkle root; `findNextMD` returns the second root after a main root with its node path |
| `setImplicitTeamModeForTest`, `forceMerkleBuildForTest` | No-ops |

## Build & Run

```sh
go build ./cmd/kbfs
./kbfs server                                    # defaults: block :7443, md :7444, ephemeral cert
./kbfs server -block-addr :7443 -md-addr :7444 \
    -cert ./server.crt -key ./server.key            # persist cert to disk so client can pin it
```

If `-cert`/`-key` are set but the files don't exist, a fresh self-signed ECDSA cert is generated and written to those paths. If both are empty, the cert is generated in memory each startup and never persisted — fine for tests, painful for clients that need to trust the cert.

## Access control

With `-api-url` (as `run-all.sh` starts it), every block and metadata call is checked against the folder's members (`acl.go`): private folders allow writers to read and write and readers to read; public folders allow anyone to read and writers to write; team folders follow team roles, fetched from the api's loopback `/__emulator/team_members` route. Without `-api-url`, any authenticated connection may use any folder (unit tests and local experiments only).

## Not implemented

- **Parts of the merkle tree.** Trees are rebuilt from the folder heads every `-merkle-interval` (10s) after a change and every 6 hours regardless, and the last 256 roots per tree are kept (`merkle.json`); `findNextMD` past them answers "no root yet", which the daemon accepts by checking the latest roots' times instead. Roots are committed into the main merkle root only with `-api-url`, and team-keyed leaves need it too (the team's key comes from the api), else those folders are left out. The main merkle root's `ctime` is the api's first-boot time, so the daemon's fallback time check (latest roots within 4 days) fails on an api older than that.
- **Quota enforcement.** Every quota query returns generous defaults.
- **Parts of MD validation.** With `-api-url`, `putMetadata` checks signatures (`IsValidAndSigned`, `IsLastModifiedBy`) and revision chaining (`CheckValidSuccessorForServer`, returning the conflict errors the daemon resolves), and keeps unmerged branches apart (`mdvalidate.go`, `mdstore.go`). Not checked: a put's lock context, that a copied writer signature belongs to the writer, and handle changes between revisions. Pruned branches are kept, as upstream does. Without `-api-url` nothing is checked.

## Why this works without importing libkbfs

The earlier plan considered vendoring upstream's `bserver_memory.go` / `mdserver_memory.go`. That would pull in the full KBFS dependency tree (fuse, bleve, stellar, …). Instead, the emulator only imports `github.com/keybase/client/go/protocol/keybase1` (via a `replace` directive in `go.mod` pointing at the local client checkout) — that gives us the generated wire types and `BlockProtocol(i)` / `MetadataProtocol(i)` registration functions. The `BlockInterface` and `MetadataInterface` implementations are bespoke and small (~140 + ~180 lines respectively, plus ~150 + ~110 lines of in-memory stores).
