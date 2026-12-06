// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package main is the AST extractor that turns the upstream Keybase client
// Go source into an OpenAPI 3.1 spec for api.keybase.io.
//
// V1 scope:
//   - Find every libkb.APIArg{Endpoint: "..."} composite literal.
//   - Infer HTTP method from the enclosing call site (g.API.Get / .Post / ...).
//   - Record SessionType from the literal (NONE / OPTIONAL / REQUIRED).
//   - Record the response type *name* when a PostDecode/GetDecode call is
//     adjacent (full schema resolution comes in v2).
//   - Emit OpenAPI 3.1 JSON with one path per endpoint, tagged by prefix,
//     and a parallel endpoint_index.json with file:line traceability.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type config struct {
	clientDir string
	corpusDir string
	outSpec   string
	outIndex  string
	upstream  string // commit ref, recorded in spec metadata
}

type callSite struct {
	File         string `json:"file"`
	Line         int    `json:"line"`
	Method       string `json:"method"`
	SessionType  string `json:"session_type"`
	ResponseType string `json:"response_type,omitempty"`
}

// endpointRecord aggregates every observed call site for one logical endpoint.
type endpointRecord struct {
	Endpoint  string     `json:"endpoint"`
	CallSites []callSite `json:"call_sites"`
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.clientDir, "client", "../client",
		"path to upstream keybase/client checkout (default: sibling ../client)")
	flag.StringVar(&c.corpusDir, "corpus", "",
		"optional directory of recorded responses (one JSON file per request) to infer response shapes from; empty = static analysis only")
	flag.StringVar(&c.outSpec, "out-spec", "./spec/keybase-api.openapi.json",
		"OpenAPI 3.1 output path (JSON)")
	flag.StringVar(&c.outIndex, "out-index", "./spec/endpoint_index.json",
		"endpoint → call-site traceability map output path")
	flag.StringVar(&c.upstream, "upstream", "7c434a86",
		"upstream commit ref recorded in spec metadata")
	flag.Parse()
	return c
}

func main() {
	cfg := parseFlags()
	if _, err := os.Stat(cfg.clientDir); err != nil {
		fmt.Fprintf(os.Stderr, "openapi-extract: client dir not found: %s\n", cfg.clientDir)
		os.Exit(2)
	}
	records := scanRepo(cfg.clientDir)
	log.Printf("openapi-extract: discovered %d unique endpoints across %d call sites",
		len(records), totalCallSites(records))

	idx := buildSchemaIndex(cfg.clientDir)
	roots := uniqueResponseTypes(records)
	schemas := idx.resolveAllSchemas(roots)
	log.Printf("openapi-extract: indexed %d local struct types, resolved %d response components (from %d root types, %d external refs left unresolved)",
		len(idx.structs), len(schemas), len(roots), len(idx.referencedExternals))

	corpusSchemas := loadCorpusSchemas(cfg.corpusDir)

	if err := writeIndex(cfg.outIndex, records); err != nil {
		log.Fatalf("write index: %v", err)
	}
	log.Printf("openapi-extract: wrote %s", cfg.outIndex)

	if err := writeSpec(cfg.outSpec, cfg.upstream, records, schemas, corpusSchemas); err != nil {
		log.Fatalf("write spec: %v", err)
	}
	log.Printf("openapi-extract: wrote %s", cfg.outSpec)
}

// scanRepo walks the upstream client repo and returns one endpointRecord per
// unique endpoint string, with all observed call sites aggregated.
func scanRepo(clientDir string) []endpointRecord {
	dirs := []string{"go/libkb", "go/engine", "go/stellar", "go/chat", "go/service"}
	byEndpoint := make(map[string]*endpointRecord)

	for _, d := range dirs {
		root := filepath.Join(clientDir, d)
		_ = filepath.WalkDir(root, func(p string, dirent fs.DirEntry, err error) error {
			if err != nil || dirent.IsDir() {
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			sites := extractFromFile(p)
			if len(sites) == 0 {
				return nil
			}
			rel, relErr := filepath.Rel(clientDir, p)
			if relErr != nil {
				rel = p
			}
			for _, s := range sites {
				s.site.File = rel
				rec, ok := byEndpoint[s.endpoint]
				if !ok {
					rec = &endpointRecord{Endpoint: s.endpoint}
					byEndpoint[s.endpoint] = rec
				}
				rec.CallSites = append(rec.CallSites, s.site)
			}
			return nil
		})
	}

	out := make([]endpointRecord, 0, len(byEndpoint))
	for _, rec := range byEndpoint {
		sort.Slice(rec.CallSites, func(i, j int) bool {
			a, b := rec.CallSites[i], rec.CallSites[j]
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Line < b.Line
		})
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Endpoint < out[j].Endpoint })
	return out
}

type rawSite struct {
	endpoint string
	site     callSite
}

// extractFromFile parses one .go file and returns every APIArg literal with
// a string-constant Endpoint field, annotated with the HTTP method inferred
// from where the literal is consumed.
//
// Two consumption patterns are recognized:
//
//  1. Inline:    g.API.Get(m, APIArg{Endpoint: "user/lookup", ...})
//  2. Variable:  apiArg := APIArg{Endpoint: "foo"}
//     ...
//     g.API.GetDecode(m, apiArg, &resp)
//
// Literals with no recognized consumer are recorded with method "UNKNOWN".
func extractFromFile(path string) []rawSite {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil
	}
	var out []rawSite
	seen := map[token.Pos]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		out = append(out, extractFromFunc(fn, fset, seen)...)
	}
	// Catch any APIArg literals outside function bodies (rare: top-level vars).
	ast.Inspect(file, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || !isAPIArgType(cl.Type) || seen[cl.Pos()] {
			return true
		}
		rs, ok := readAPIArg(cl, fset)
		if !ok {
			return true
		}
		rs.site.Method = "UNKNOWN"
		out = append(out, rs)
		seen[cl.Pos()] = true
		return true
	})
	return out
}

// extractFromFunc handles a single function: builds varname→APIArg bindings
// and varname→type bindings for response sinks, then resolves each API method
// call to the literal feeding it (and the response type it decodes into).
func extractFromFunc(fn *ast.FuncDecl, fset *token.FileSet, seen map[token.Pos]bool) []rawSite {
	varBinding := map[string]*ast.CompositeLit{}
	varType := map[string]string{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == 1 && len(s.Rhs) == 1 {
				if cl, ok := unwrapAPIArgLiteral(s.Rhs[0]); ok {
					if ident, ok := s.Lhs[0].(*ast.Ident); ok {
						varBinding[ident.Name] = cl
					}
				} else if cl, ok := s.Rhs[0].(*ast.CompositeLit); ok && cl.Type != nil {
					if id, ok := s.Lhs[0].(*ast.Ident); ok {
						if name := exprTypeName(cl.Type); name != "" {
							varType[id.Name] = name
						}
					}
				}
			}
		case *ast.DeclStmt:
			gd, ok := s.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				return true
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if vs.Type != nil {
					if name := exprTypeName(vs.Type); name != "" {
						for _, n := range vs.Names {
							varType[n.Name] = name
						}
					}
				}
				if len(vs.Names) == 1 && len(vs.Values) == 1 {
					if cl, ok := unwrapAPIArgLiteral(vs.Values[0]); ok {
						varBinding[vs.Names[0].Name] = cl
					}
				}
			}
		case *ast.GenDecl:
			for _, spec := range s.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
					continue
				}
				if cl, ok := unwrapAPIArgLiteral(vs.Values[0]); ok {
					varBinding[vs.Names[0].Name] = cl
				}
			}
		}
		return true
	})

	var out []rawSite
	record := func(cl *ast.CompositeLit, method, respType string) {
		if seen[cl.Pos()] {
			return
		}
		rs, ok := readAPIArg(cl, fset)
		if !ok {
			return
		}
		rs.site.Method = method
		rs.site.ResponseType = respType
		seen[cl.Pos()] = true
		out = append(out, rs)
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		method := classifyAPIMethod(call)
		if method == "" {
			return true
		}
		respType := resolveResponseType(call, varType)
		for _, arg := range call.Args {
			if cl, ok := unwrapAPIArgLiteral(arg); ok {
				record(cl, method, respType)
				continue
			}
			if ident, ok := arg.(*ast.Ident); ok {
				if cl, found := varBinding[ident.Name]; found {
					record(cl, method, respType)
				}
			}
		}
		return true
	})

	// Any remaining APIArg bindings whose consumer wasn't a recognizable API
	// method: emit with UNKNOWN so they show up in the index.
	for _, cl := range varBinding {
		if !seen[cl.Pos()] {
			record(cl, "UNKNOWN", "")
		}
	}
	return out
}

// unwrapAPIArgLiteral pulls an APIArg composite literal out of an expression
// of the form `APIArg{...}` or `&APIArg{...}`.
func unwrapAPIArgLiteral(expr ast.Expr) (*ast.CompositeLit, bool) {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok || !isAPIArgType(cl.Type) {
		return nil, false
	}
	return cl, true
}

// classifyAPIMethod returns the HTTP method (GET / POST / DELETE) if call looks
// like a recognizable Keybase API method dispatch, else "".
func classifyAPIMethod(call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if !looksLikeAPIReceiver(sel.X) {
		return ""
	}
	switch sel.Sel.Name {
	case "Get", "GetDecode", "GetResp", "GetDecodeCtx", "GetRaw":
		return "GET"
	case "Post", "PostDecode", "PostJSON", "PostJSONDecode", "PostResp", "PostRaw", "PostDecodeCtx":
		return "POST"
	case "Delete":
		return "DELETE"
	}
	return ""
}

// resolveResponseType inspects a *Decode call's arguments for a response sink
// (a `&someType{}` literal or a `&varname` reference to a previously declared
// variable of known type). Returns "" for non-Decode calls or unresolvable
// references.
func resolveResponseType(call *ast.CallExpr, varType map[string]string) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !strings.HasSuffix(sel.Sel.Name, "Decode") {
		return ""
	}
	for _, a := range call.Args {
		u, ok := a.(*ast.UnaryExpr)
		if !ok || u.Op != token.AND {
			continue
		}
		if cl, ok := u.X.(*ast.CompositeLit); ok {
			if name := exprTypeName(cl.Type); name != "" {
				return name
			}
		}
		if id, ok := u.X.(*ast.Ident); ok {
			if t, found := varType[id.Name]; found {
				return t
			}
		}
	}
	return ""
}

// exprTypeName extracts a printable type name from a type expression like
// `Foo`, `pkg.Foo`, `*Foo`, etc.
func exprTypeName(t ast.Expr) string {
	switch x := t.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name + "." + x.Sel.Name
		}
		return x.Sel.Name
	case *ast.StarExpr:
		return exprTypeName(x.X)
	}
	return ""
}

// looksLikeAPIReceiver returns true if the receiver expression for a Get/Post
// call appears to be a Keybase API engine — heuristics to filter out unrelated
// Get/Post calls (e.g. on http.Client, slices, etc.).
func looksLikeAPIReceiver(x ast.Expr) bool {
	switch e := x.(type) {
	case *ast.SelectorExpr:
		// matches g.API, mctx.G().API, etc.
		if e.Sel.Name == "API" {
			return true
		}
		// chained: m.G().API → SelectorExpr{X: CallExpr{Fun: SelectorExpr{Sel: G}}}
		return looksLikeAPIReceiver(e.X)
	case *ast.CallExpr:
		return looksLikeAPIReceiver(e.Fun)
	case *ast.Ident:
		// bare identifiers like `api` could be API engines; allow.
		lowered := strings.ToLower(e.Name)
		return strings.Contains(lowered, "api")
	}
	return false
}

func isAPIArgType(t ast.Expr) bool {
	switch x := t.(type) {
	case *ast.Ident:
		return x.Name == "APIArg"
	case *ast.SelectorExpr:
		return x.Sel.Name == "APIArg"
	}
	return false
}

// readAPIArg pulls the Endpoint and SessionType fields from an APIArg literal.
// Returns ok=false if Endpoint is not a string constant.
func readAPIArg(cl *ast.CompositeLit, fset *token.FileSet) (rawSite, bool) {
	endpoint := ""
	sessionType := "NONE" // upstream default when SessionType is omitted
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "Endpoint":
			if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				endpoint = strings.Trim(lit.Value, `"`)
			}
		case "SessionType":
			if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
				sessionType = strings.TrimPrefix(sel.Sel.Name, "APISessionType")
			} else if ident, ok := kv.Value.(*ast.Ident); ok {
				sessionType = strings.TrimPrefix(ident.Name, "APISessionType")
			}
		}
	}
	if endpoint == "" {
		return rawSite{}, false
	}
	pos := fset.Position(cl.Pos())
	return rawSite{
		endpoint: endpoint,
		site: callSite{
			Line:        pos.Line,
			SessionType: sessionType,
		},
	}, true
}

func totalCallSites(records []endpointRecord) int {
	n := 0
	for _, r := range records {
		n += len(r.CallSites)
	}
	return n
}

func writeIndex(path string, records []endpointRecord) error {
	b, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// writeSpec emits an OpenAPI 3.1 JSON document with one path per endpoint.
// resolvedSchemas is a map of typeName → JSON Schema for every response type
// found in the v1 pass (and their transitively-referenced local types).
// Endpoints whose response type is in resolvedSchemas reference it directly;
// the rest fall back to the generic envelope.
func writeSpec(path, upstream string, records []endpointRecord, resolvedSchemas map[string]interface{}, corpusSchemas map[string]map[string]interface{}) error {
	schemas := map[string]interface{}{
		"AppStatus": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"code":   map[string]string{"type": "integer"},
				"name":   map[string]string{"type": "string"},
				"desc":   map[string]string{"type": "string"},
				"fields": map[string]interface{}{"type": "object", "additionalProperties": map[string]string{"type": "string"}},
			},
			"required": []string{"code", "name"},
		},
		"GenericResponse": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status": map[string]string{"$ref": "#/components/schemas/AppStatus"},
			},
			"additionalProperties": true,
		},
	}
	for name, sch := range resolvedSchemas {
		schemas[name] = sch
	}
	// Each corpus-derived schema becomes a named component under
	// Corpus_<endpoint_with_underscores>. buildOperation prefers these
	// over the static GenericResponse when the endpoint has captures.
	for ep, sch := range corpusSchemas {
		schemas[corpusComponentName(ep)] = sch
	}

	spec := map[string]interface{}{
		"openapi": "3.1.0",
		"info": map[string]interface{}{
			"title":   "Keybase API",
			"version": "extracted-" + upstream,
			"description": "Auto-extracted from github.com/keybase/client at upstream commit " +
				upstream + " by pgpbase tools/openapi-extract. " +
				"Per-endpoint response schemas are derived from the Go response struct " +
				"identified at each call site (where present). External types " +
				"(keybase1.UID, etc.) are stubbed with x-go-type markers — refine by " +
				"loading recorded responses (-corpus) or extending the schema indexer.",
		},
		"servers": []map[string]string{
			{"url": "https://api.keybase.io/_/api/1.0", "description": "Production"},
			{"url": "https://api-1.core.keybaseapi.com/_/api/1.0", "description": "Production (alt)"},
			{"url": "http://localhost:3000/_/api/1.0", "description": "Development (api server)"},
		},
		"components": map[string]interface{}{
			"securitySchemes": map[string]interface{}{
				"sessionAuth": map[string]string{"type": "apiKey", "in": "header", "name": "X-Keybase-Session"},
				"csrfAuth":    map[string]string{"type": "apiKey", "in": "header", "name": "X-CSRF-Token"},
			},
			"schemas": schemas,
		},
		"paths": buildPaths(records, resolvedSchemas, corpusSchemas),
	}

	b, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func buildPaths(records []endpointRecord, resolvedSchemas map[string]interface{}, corpusSchemas map[string]map[string]interface{}) map[string]interface{} {
	paths := make(map[string]interface{}, len(records))
	known := make(map[string]bool, len(records))
	for _, r := range records {
		operations := make(map[string]interface{})
		methods := dominantMethods(r.CallSites)
		if len(methods) == 0 {
			methods = []string{"get"} // fallback for UNKNOWN-only endpoints
		}
		for _, m := range methods {
			operations[m] = buildOperation(r, m, resolvedSchemas, corpusSchemas)
		}
		paths["/"+r.Endpoint+".json"] = operations
		known[r.Endpoint] = true
	}
	// Corpus-only endpoints — production endpoints the AST extractor missed.
	// Materialize a record with method/auth inferred from the corpus capture
	// metadata (loadCorpusSchemas already discarded the request data, so we
	// fall back to POST as a sensible default for "we know it exists, we
	// know the response shape, but we don't have an upstream call site").
	for ep := range corpusSchemas {
		if known[ep] {
			continue
		}
		rec := endpointRecord{
			Endpoint:  ep,
			CallSites: []callSite{{Method: "POST", SessionType: "REQUIRED"}},
		}
		op := buildOperation(rec, "post", resolvedSchemas, corpusSchemas)
		op["x-corpus-only"] = true
		paths["/"+ep+".json"] = map[string]interface{}{"post": op}
	}
	return paths
}

// corpusComponentName converts an endpoint name to a safe OpenAPI component
// identifier (alpha + underscores only): "user/lookup" → "Corpus_user_lookup".
func corpusComponentName(endpoint string) string {
	repl := strings.NewReplacer("/", "_", "-", "_", ".", "_")
	return "Corpus_" + repl.Replace(endpoint)
}

// dominantMethods returns the lowercase HTTP methods observed at call sites
// for this endpoint (one operation per method).
func dominantMethods(sites []callSite) []string {
	seen := map[string]bool{}
	for _, s := range sites {
		if s.Method != "" && s.Method != "UNKNOWN" {
			seen[strings.ToLower(s.Method)] = true
		}
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func buildOperation(r endpointRecord, httpMethod string, resolvedSchemas map[string]interface{}, corpusSchemas map[string]map[string]interface{}) map[string]interface{} {
	tag := strings.SplitN(r.Endpoint, "/", 2)[0]

	security := []interface{}{}
	needsAuth := false
	for _, s := range r.CallSites {
		switch s.SessionType {
		case "REQUIRED", "OPTIONAL":
			needsAuth = true
		}
	}
	if needsAuth {
		security = append(security, map[string][]string{"sessionAuth": {}, "csrfAuth": {}})
	}

	// Schema preference order:
	//   1. Corpus-derived shape (real production response bytes)
	//   2. Statically-resolved Go response struct
	//   3. GenericResponse envelope
	respRef := "#/components/schemas/GenericResponse"
	respSource := "generic"
	if _, ok := corpusSchemas[r.Endpoint]; ok {
		respRef = "#/components/schemas/" + corpusComponentName(r.Endpoint)
		respSource = "corpus"
	} else {
		for _, s := range r.CallSites {
			if s.ResponseType == "" || strings.Contains(s.ResponseType, ".") {
				continue
			}
			if _, ok := resolvedSchemas[s.ResponseType]; ok {
				respRef = "#/components/schemas/" + s.ResponseType
				respSource = "static"
				break
			}
		}
	}

	return map[string]interface{}{
		"summary":                  r.Endpoint,
		"operationId":              operationID(r.Endpoint, httpMethod),
		"tags":                     []string{tag},
		"security":                 security,
		"x-call-sites":             r.CallSites,
		"x-response-schema-source": respSource,
		"responses": map[string]interface{}{
			"200": map[string]interface{}{
				"description": "Standard Keybase envelope. Inspect status.code for application-level success/failure.",
				"content": map[string]interface{}{
					"application/json": map[string]interface{}{
						"schema": map[string]string{"$ref": respRef},
					},
				},
			},
		},
	}
}

func operationID(endpoint, method string) string {
	repl := strings.NewReplacer("/", "_", "-", "_")
	return method + "_" + repl.Replace(endpoint)
}
