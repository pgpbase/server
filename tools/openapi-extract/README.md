# openapi-extract

A Go AST walker that reads the upstream Keybase client repo and emits an OpenAPI 3.1 spec for `api.keybase.io`.

## How it works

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
   - `../../spec/keybase-api.openapi.json` — the spec
   - `../../spec/endpoint_index.json` — `{endpoint: {file: "go/libkb/foo.go", line: 123, response_type: "loginReply"}}` traceability map

## Usage

```sh
make spec        # runs the extractor against $(UPSTREAM_ROOT) at the pinned commit
```

or directly:

```sh
go run ./tools/openapi-extract \
    -client ../client \
    -upstream 59b24b9c83 \
    -out-spec ./spec/keybase-api.openapi.json \
    -out-index ./spec/endpoint_index.json
```

`-upstream` only labels the output (`info.version`); check out that commit in the client first. Add `-corpus <dir>` to infer shapes for endpoints the AST can't resolve from recorded responses (one JSON file per request, from your own server).

## Status

The current numbers (endpoints, call sites, schemas, gaps) are in [`../../spec/README.md`](../../spec/README.md), taken from the last run.
