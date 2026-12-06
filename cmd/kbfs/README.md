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
| `getSessionChallenge`, `authenticateSession` | Stubbed — every session accepted |
| `putBlock`, `putBlockAgain` | Stores into in-memory map keyed by `(folder, blockHash)` |
| `getBlock` | Returns stored payload + size + status (LIVE if any live refs, else ARCHIVED) |
| `getBlockSizes` | Batch size/status lookup |
| `addReference`, `delReference`, `archiveReference` | Live/archived ref tracking by nonce |
| `delReferenceWithCount`, `archiveReferenceWithCount` | Same with `liveCount` returned |
| `getReferenceCount` | Stubbed: always `liveCount: 1` |
| `getUserQuotaInfo` family | Generous defaults (1 TiB user, 1 GiB git) |
| `blockPing` | Empty success |

### MDServer (`mdserver.go` + `mdstore.go`, ~290 lines)

| Method group | Behavior |
|---|---|
| `getChallenge`, `authenticate` | Stubbed — every session accepted (returns proto version 1) |
| `putMetadata`, `getMetadata`, `getMetadataByTimestamp` | Stores ordered MDBlock revisions per folder, returns inclusive ranges |
| `getKeyBundles` | Returns the bundles supplied at the most recent putMetadata for that folder |
| `lock`, `releaseLock` | Per-folder lock IDs |
| `truncateLock`, `truncateUnlock` | Reuse folder lock with ID=1 |
| `getFolderHandle`, `getLatestFolderHandle` | Synthesized handle on first request, persisted in store |
| `registerForUpdates`, `pruneBranch`, `putKeys`, `getKey`, `deleteKey`, `getFoldersForRekey`, `startImplicitTeamMigration` | No-ops with logging |
| `ping`, `ping2` | Liveness, returns server timestamp |
| `getMerkleRoot*`, `getMerkleNode`, `findNextMD` | Canned merkle root (real merkle tree is out of scope) |
| `setImplicitTeamModeForTest`, `forceMerkleBuildForTest` | No-ops |

## Build & Run

```sh
go build ./cmd/kbfs
./kbfs server                                    # defaults: block :7443, md :7444, ephemeral cert
./kbfs server -block-addr :7443 -md-addr :7444 \
    -cert ./server.crt -key ./server.key            # persist cert to disk so client can pin it
```

If `-cert`/`-key` are set but the files don't exist, a fresh self-signed ECDSA cert is generated and written to those paths. If both are empty, the cert is generated in memory each startup and never persisted — fine for tests, painful for clients that need to trust the cert.

## What's NOT in v2

- **Persistence.** Both stores are pure `map`. Restart loses all blocks and MD. The shape mirrors upstream's `bserver_disk.go` / `mdserver_disk.go` if you want to add it.
- **Real auth.** Both `authenticateSession` (block) and `authenticate` (md) accept any signature. Real KBFS validates against the server's view of the user's sigchain. Tying this to the api server's session table is the next step toward end-to-end client integration.
- **Merkle tree.** The MD server returns a canned merkle root for every query. A real implementation maintains a signed, append-only merkle tree.
- **Quota enforcement.** Every quota query returns generous defaults.
- **Subscription notifications.** `registerForUpdates` is a no-op; the client won't be told when peers post new MD.

## Why this works without importing libkbfs

The earlier plan considered vendoring upstream's `bserver_memory.go` / `mdserver_memory.go`. That would pull in the full KBFS dependency tree (fuse, bleve, stellar, …). Instead, the emulator only imports `github.com/keybase/client/go/protocol/keybase1` (via a `replace` directive in `go.mod` pointing at the local client checkout) — that gives us the generated wire types and `BlockProtocol(i)` / `MetadataProtocol(i)` registration functions. The `BlockInterface` and `MetadataInterface` implementations are bespoke and small (~140 + ~180 lines respectively, plus ~150 + ~110 lines of in-memory stores).
