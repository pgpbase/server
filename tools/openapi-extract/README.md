# openapi-extract

A Go AST walker that reads the upstream Keybase client repo and emits an OpenAPI 3.1 spec for `api.keybase.io`.

## How it works (planned)

1. Parse every `.go` file under `go/{libkb,engine,stellar,chat,service}/`.
2. Find composite literals of type `libkb.APIArg{...}` with an `Endpoint:` field set to a string constant.
3. For each, walk the enclosing function to find the response sink:
   - `g.API.PostDecode(arg, &someResponseType{})` — schema = type of `someResponseType`
   - `g.API.GetDecode(arg, &someResponseType{})` — same
   - `g.API.Get(arg)` / `g.API.Post(arg)` followed by `res.Body.AtKey(...)` — dynamic, fall back to corpus
4. Resolve `someResponseType` via `go/types`. Read JSON tags. Emit a JSON Schema component.
5. Read `arg.Args` (HTTPArgs) keys to declare query parameters.
6. Read `arg.SessionType` to declare `security: [{sessionAuth: []}]` for `REQUIRED`/`OPTIONAL`.
7. Optionally (`-corpus <dir>`), infer schemas for endpoints the AST can't resolve from a directory of recorded responses (one JSON file per request, from your own server).
8. Group operations by endpoint prefix (`user/*`, `team/*`, `sig/*`, `kbfs/*`, `stellar/*`, …) for tagging.
9. Emit:
   - `../../spec/keybase-api.openapi.yaml` — the spec
   - `../../spec/endpoint_index.json` — `{endpoint: {file: "go/libkb/foo.go", line: 123, response_type: "loginReply"}}` traceability map

## Usage

```sh
go run ./tools/openapi-extract \
    -client ../client \
    -out-spec ./spec/keybase-api.openapi.json \
    -out-index ./spec/endpoint_index.json
```

## Status (v2)

Working end-to-end with real per-endpoint schemas. Against upstream `master @ 7c434a86`:

- 118 unique endpoints, 141 call sites
- HTTP method resolved for all 141 (77 POST, 63 GET, 1 DELETE)
- 2883 local struct + alias types indexed (across `go/{libkb,engine,stellar,chat,service,protocol/keybase1}`)
- 99 schema components emitted from static analysis; 66 endpoints reference a type-specific schema, 47 still use the generic envelope, **21 use shapes inferred from observed responses**.
- 8 brand-new endpoint paths added from corpus that the static AST did not find (`device/update`, the `*_ek*` ephemeral-key endpoints, etc.). Marked with `x-corpus-only: true` in the spec.
- Each corpus-derived schema is `Corpus_<endpoint_underscores>` in `components.schemas`, with `x-corpus-samples` showing how many capture instances backed the shape inference.
- 20 external type references stubbed with `x-go-type` markers

See `../../spec/README.md` for the detailed breakdown.
