# spec

An OpenAPI description of the REST endpoints the Keybase client calls, generated from the client's Go source by [tools/openapi-extract](../tools/openapi-extract/).

| File | Contents |
|---|---|
| `keybase-api.openapi.json` | OpenAPI 3.1: one path per endpoint (`/<endpoint>.json`), each operation with its call sites (`x-call-sites`), session requirement and response schema |
| `endpoint_index.json` | endpoint → call sites (file, line, HTTP method, session type, response type) |

Both are generated; don't edit them by hand. This is what the client calls, not what the api server serves: the server's own list is the `handlers` map in `cmd/api/handlers.go` (209 endpoints, including ones removed from the current client).

## Regenerating

From the repo root, with a client checkout at the commit in `go.mod`:

```sh
go run ./tools/openapi-extract -client ../client -upstream 59b24b9c83
```

`-upstream` is only the label written into `info.version`. `-corpus <dir>` adds response shapes inferred from recorded responses (one JSON file per request) for endpoints whose response type the source doesn't name.

## Current numbers

From the run against client `59b24b9c83` without `-corpus`:

- 80 endpoints from 98 call sites: 55 POST, 42 GET, 1 DELETE.
- 86 operations (an endpoint called with two methods has two).
- 30 call sites name a response type. 28 endpoints have a type-specific response schema; the other 52 use `GenericResponse` (the status envelope with any other fields).
- 2785 struct and alias types indexed from `go/{libkb,engine,stellar,chat,service,protocol/keybase1}`; 64 response schema components resolved from 27 root types, plus `GenericResponse`. 2 root types (`apiRes`, `getBlockResult`) are not found in the scanned packages and are stubs, and 3 references to external types are left unresolved.

## Schema mapping

- Struct fields become `properties`, named by their JSON tags; embedded structs are merged into the parent.
- Fields without `omitempty` are `required`; `json:"-"` fields are skipped.
- Type aliases (`type UID string`) become the underlying type; `[]byte` becomes `string` with `format: byte`; maps become `additionalProperties`.
- Every schema carries `x-go-type` with its Go type name.

## Gaps

- Only `libkb.APIArg{Endpoint: "..."}` literals with a constant endpoint in `go/{libkb,engine,stellar,chat,service}` are found. Endpoints built with `NewAPIArg(...)` or helper functions, built with `fmt.Sprintf`, or called from other packages (for example `team/get` in `go/teams`) are missing.
- Request parameters are not emitted.
- `*_test.go` files are skipped.
