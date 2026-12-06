# kbfs server

The KBFS block server (encrypted file contents) and metadata server (folder revisions, key bundles, merkle trees) the KBFS client (`kbfsfuse`, or KBFS inside the desktop app) talks to.

## Wire protocols

| Service | Protocol | Methods | Default address |
|---|---|---|---|
| Block server | `keybase.1.block` | 17 | `-block-addr :7443` |
| Metadata server | `keybase.1.metadata` | 28 | `-md-addr :7444` |

Both use the client's generated Go code from `github.com/keybase/client/go/protocol/keybase1`, so the wire format is what `bserver_remote.go` and `mdserver_remote.go` dial. The client connects to them separately and only over TLS (`NewTLSConnectionWithDialable`), so `-no-tls` listeners are of no use to it. Metadata errors go out as `keybase1.Status` values that the client's `kbfsmd.ServerErrorUnwrapper` decodes (`wrapMDError` in `auth.go`).

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-cert`, `-key` | none | PEM certificate and key for both listeners. Missing files are generated (self-signed ECDSA) and written to those paths; with no paths, a certificate is generated in memory at every start. |
| `-api-url`, `-api-ca` | none | the api server, and the CA for an https api. Turns on per-folder access checks, metadata validation and merkle commits (below). |
| `-state-dir` | none | directory for the JSON snapshots |
| `-blob-store` | none (memory) | where block contents go: `memory`, `fs`, `fs:<dir>` or `s3://bucket/prefix` (see the root README) |
| `-merkle-interval` | `10s` | how often the KBFS merkle trees of changed folders are rebuilt and committed |
| `-admin-addr` | off | plain-HTTP `/__emulator/public/*` routes (below) |
| `-no-tls` | false | plain TCP listeners |

As `scripts/run-all.sh` starts it:

```sh
./bin/kbfs -block-addr :7443 -md-addr :7444 -admin-addr 127.0.0.1:9915 \
    -cert tls/server.crt -key tls/server.key -state-dir state/kbfs -blob-store memory \
    -api-url http://localhost:3000 -api-ca tls/ca.crt
```

## Block server

| Methods | Behavior |
|---|---|
| `getSessionChallenge`, `authenticateSession` | Single-use challenge; the token is checked with upstream `auth.VerifyToken`, and with `-api-url` its KID must be one of the user's active keys |
| `putBlock`, `putBlockAgain` | Stores block contents keyed by folder and block ID; folder writers only |
| `getBlock`, `getBlockSizes` | Returns contents or sizes and live/archived status; folder readers only |
| `addReference`, `delReference`, `archiveReference`, `delReferenceWithCount`, `archiveReferenceWithCount`, `getReferenceCount` | Reference counting by nonce |
| `getUserQuotaInfo`, `getTeamQuotaInfo` and the `*2` variants | A fixed limit of 1 TiB (1 GiB for git); usage is the live bytes in the whole store. Team quota answers team members only. |
| `blockPing` | Empty success |

## Metadata server

| Methods | Behavior |
|---|---|
| `getChallenge`, `authenticate` | Same handshake as the block server |
| `putMetadata`, `getMetadata`, `getMetadataByTimestamp` | Ordered revisions per folder and branch; ranges are inclusive |
| `getKeyBundles` | The writer and reader key bundles with the IDs asked for (stored per folder by bundle ID at `putMetadata`) |
| `lock`, `releaseLock`, `truncateLock`, `truncateUnlock` | Per-folder lock IDs; the truncate lock is lock ID 1 |
| `getFolderHandle`, `getLatestFolderHandle` | The stored handle, or a placeholder stored on first request |
| `registerForUpdates` | Pushes new revisions to subscribed connections (`mdbroker.go`), only while the connection's user may read the folder |
| `putKeys`, `getKey`, `deleteKey` | Server key halves; `getKey` releases a half only to the user and device it was stored for |
| `pruneBranch` | Forgets the calling device's unmerged branch |
| `getMerkleRoot`, `getMerkleRootLatest`, `getMerkleRootSince`, `getMerkleNode`, `findNextMD` | KBFS merkle trees (`merkle.go`), below |
| `getFoldersForRekey`, `startImplicitTeamMigration`, `setImplicitTeamModeForTest`, `forceMerkleBuildForTest` | No-ops |
| `ping`, `ping2` | Liveness; `ping2` returns the server time |

## Access control

With `-api-url`, every block and metadata call is checked against the folder's members (`acl.go`, modelled on the client's in-memory test server, `mdserver_memory.go`). Members come from the folder's latest metadata, or before the first revision from the handle its ID was allocated for, or for a team folder from the team.

- Private folders: writers read and write, readers (after `#`) read. A reader may put only a valid rekey.
- Public folders: anyone reads, including a connection that has not authenticated; writers write.
- Team folders: team readers read, writers and above write. Roles come from the api's loopback `/__emulator/team_members`, which lists explicit members only, so implicit admins of a parent team get no access until they add themselves, as upstream. Answers are cached for 2 seconds.
- Unresolved assertions (`bob@twitter`) grant nothing.

Without `-api-url` any authenticated connection may use any folder. The root README's Security section lists what is not enforced.

## Merkle trees

`merkle.go` keeps three trees (public, private, team) mapping folder ID to head-revision leaf, built with `github.com/keybase/go-merkle-tree` and the client's own tree configuration. Private and team leaves are encrypted to the folder's or team's key. The trees are rebuilt every `-merkle-interval` after a change and every 6 hours regardless, and each new root is committed to the api (`POST /__emulator/kbfs_roots`), which mints a signed main merkle root carrying it with the current time. `findNextMD` returns the second KBFS root after a given main root, with its node path.

The last 256 roots per tree are kept. `findNextMD` for an older root answers "no root yet", which the client accepts if the latest roots are recent enough; the 6-hour rebuild keeps them within its 4-day window. Without `-api-url` nothing is committed, and team-keyed leaves are left out because their key comes from the api.

## Admin routes

With `-admin-addr`, `/__emulator/public/{users,seed,stat,list,raw}` (loopback only) serve a store of public-folder files for kbfs-public. It holds what was posted to `/public/seed`; it does not read folders the clients wrote.

## State

With `-state-dir`: `block.json`, `md.json`, `keyhalves.json`, `public.json` and `merkle.json`, written every 30 seconds and on shutdown, read at startup.

## Limits

- Quota is reported, never enforced.
- Metadata validation (`mdvalidate.go`, with `-api-url`) checks signatures (`IsValidAndSigned`, `IsLastModifiedBy`) and revision chaining (`CheckValidSuccessorForServer`, returning the conflict errors the client resolves). Not checked: a put's lock context, that a copied writer signature belongs to the writer, and handle changes between revisions. Pruned branches are kept, as upstream does.
- No rekey queue: `getFoldersForRekey` does nothing.

## Dependencies

The server does not import libkbfs. From the client module it uses `protocol/keybase1` (wire types), `kbfs/kbfsmd`, `kbfs/kbfscrypto`, `kbfs/kbfsblock`, `kbfs/kbfscodec` and `kbfs/tlf` (metadata decoding, validation and IDs), `auth` (session tokens) and `libkb` (to import a team's encryption key for merkle leaves); plus `go-framed-msgpack-rpc` and `go-merkle-tree`.
