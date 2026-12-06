# spec

Generated specifications for the Keybase server surface.

| File | Source of truth | Format | Generator |
|---|---|---|---|
| `keybase-api.openapi.json` | Upstream Go source + observed responses | OpenAPI 3.1 (JSON) | `tools/openapi-extract/` |
| `endpoint_index.json` | Same as above | JSON | `tools/openapi-extract/` |
| `kbfs-block.avdl` | `protocol/avdl/keybase1/block.avdl` in upstream | AVDL | Copy from upstream |
| `kbfs-metadata.avdl` | `protocol/avdl/keybase1/metadata.avdl` in upstream | AVDL | Copy from upstream |
| `kbfs-protocol.md` | The two AVDL files above | Markdown | TBD (avdl2md tool) |

The OpenAPI file is checked into git so the spec is browseable without running tooling. It is regenerated, not hand-edited; manual edits should go into the extractor's annotations.

## Status (v2 — per-endpoint schemas)

Real per-endpoint response schemas. Numbers from the latest run against upstream `master @ 7c434a86`:

- **118** unique endpoints, **141** call sites with file:line traceability
- HTTP method resolved for **all 141** call sites (77 POST, 63 GET, 1 DELETE)
- Response type name captured for **65** call sites (via `&resp` to a typed variable or `&Type{}` literal)
- **2883** local struct + alias types indexed (from `go/{libkb,engine,stellar,chat,service,protocol/keybase1}`)
- **99** schema components emitted (55 root response types + 44 transitively-referenced types)
- **58** endpoints reference a type-specific schema; the remaining **60** still reference the generic envelope (no Decode sink; recorded responses from a server would fill these)
- **20** external type references remain unresolved (mostly from third-party packages); they appear as `{type: object, additionalProperties: true, x-go-type: pkg.Name}` stubs with a `description` flagging them

## Schema fidelity

Captured per response struct:

- **Struct types** → object with `properties` populated from JSON tags
- **Embedded fields** (e.g. `AppStatusEmbed`) → properties merged into parent
- **Type aliases** (e.g. `type UID string`, `type HashMeta []byte`, `type Seqno int64`) → emitted with the underlying primitive type and `x-go-type` annotation
- **`[]byte` fields** → `string` with `format: byte` (base64)
- **Maps** → `object` with `additionalProperties` typed
- **JSON tag `omitempty`** → field excluded from `required`; `-` → field skipped entirely
- **`x-go-type`** annotation on every schema preserves Go-side identity for codegen tools

## Known gaps

1. **60 endpoints still envelope-stubbed.** These have no Decode sink — the upstream code reads response fields ad-hoc via `res.Body.AtKey(...)`. Recorded responses (`-corpus`) are the right fill for these.
2. **Request parameters not yet emitted.** `APIArg.Args` HTTPArgs keys would map cleanly to OpenAPI `parameters: [...]`. Adding this is straightforward AST work.
3. **Dynamic endpoints missed.** Endpoints whose name is built via `fmt.Sprintf` (a handful in `team/` and `kbfs/git/`) aren't captured statically.
4. **Test files skipped.** `*_test.go` is excluded from scanning. Some test-only endpoints (`test/*`) exist upstream but aren't in the spec.
5. **20 external types stubbed.** Mostly third-party (`time.Time`, etc.) — easy to extend the indexer to handle these explicitly.
