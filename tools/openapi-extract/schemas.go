// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// schemaIndex maps simple Go type names (e.g. "GetContactSettingsResponse")
// to their type definition. Package qualifiers are dropped; collisions are
// resolved by last-write-wins (rare in practice — most response types are
// unique).
//
// Two kinds of definitions are tracked:
//   - structs:  named struct types → emitted as object schemas with properties
//   - aliases:  everything else (`type UID string`, `type HashMeta []byte`,
//     `type Seqno int64`, etc.) → emitted as schemas of the
//     underlying type with an x-go-type annotation
type schemaIndex struct {
	structs map[string]*ast.StructType
	aliases map[string]ast.Expr
	// referencedExternals collects all `pkg.Type` references we couldn't
	// resolve locally — emitted as x-go-external markers in the spec for
	// later refinement.
	referencedExternals map[string]bool
}

func buildSchemaIndex(clientDir string) *schemaIndex {
	idx := &schemaIndex{
		structs:             make(map[string]*ast.StructType),
		aliases:             make(map[string]ast.Expr),
		referencedExternals: make(map[string]bool),
	}
	dirs := []string{
		"go/libkb", "go/engine", "go/stellar", "go/chat", "go/service",
		// Include the generated protocol package so types like keybase1.UID,
		// keybase1.LeaseID, keybase1.HashMeta, keybase1.Seqno etc. resolve
		// to real schemas instead of `additionalProperties: true` stubs.
		"go/protocol/keybase1",
	}
	for _, d := range dirs {
		root := filepath.Join(clientDir, d)
		_ = filepath.WalkDir(root, func(p string, dirent fs.DirEntry, err error) error {
			if err != nil || dirent.IsDir() {
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				return nil
			}
			for _, decl := range file.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, spec := range gd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					if st, ok := ts.Type.(*ast.StructType); ok {
						idx.structs[ts.Name.Name] = st
					} else {
						idx.aliases[ts.Name.Name] = ts.Type
					}
				}
			}
			return nil
		})
	}
	return idx
}

// resolveSchema returns a JSON Schema for the named Go type, recursively
// resolving locally-known struct types. Unknown types (external packages,
// e.g. keybase1.UID) get a generic object schema with an x-go-type marker
// so a human reviewer knows what to fill in.
//
// resolved is the set of types already emitted as top-level components;
// extra collects any additional types this call discovered that should be
// emitted alongside.
func (idx *schemaIndex) resolveSchema(typeName string, resolved map[string]bool, extra map[string]bool) map[string]interface{} {
	if st, ok := idx.structs[typeName]; ok {
		props := make(map[string]interface{})
		required := []string{}
		idx.expandStructFields(st, props, &required, resolved, extra)
		out := map[string]interface{}{
			"type":       "object",
			"properties": props,
			"x-go-type":  typeName,
		}
		if len(required) > 0 {
			sort.Strings(required)
			out["required"] = required
		}
		return out
	}
	if alias, ok := idx.aliases[typeName]; ok {
		sch := idx.typeSchema(alias, resolved, extra)
		sch["x-go-type"] = typeName
		return sch
	}
	idx.referencedExternals[typeName] = true
	return map[string]interface{}{
		"type":                 "object",
		"additionalProperties": true,
		"x-go-type":            typeName,
		"description":          "type " + typeName + " not found in scanned upstream packages — refine manually or with recorded responses",
	}
}

func (idx *schemaIndex) expandStructFields(st *ast.StructType, props map[string]interface{}, required *[]string, resolved, extra map[string]bool) {
	if st.Fields == nil {
		return
	}
	for _, f := range st.Fields.List {
		// Embedded fields: type only, no field name
		if len(f.Names) == 0 {
			embeddedName := exprTypeName(f.Type)
			if embeddedName == "" {
				continue
			}
			if embSt, ok := idx.structs[embeddedName]; ok {
				idx.expandStructFields(embSt, props, required, resolved, extra)
				continue
			}
			// Unknown embedded type (e.g. AppStatusEmbed from upstream that we
			// didn't find): document it but don't expand.
			props["_embedded_"+embeddedName] = map[string]interface{}{
				"x-go-embedded":        embeddedName,
				"type":                 "object",
				"additionalProperties": true,
			}
			continue
		}
		name, omitempty, skip := parseJSONTag(f.Tag, f.Names[0].Name)
		if skip {
			continue
		}
		schema := idx.typeSchema(f.Type, resolved, extra)
		props[name] = schema
		if !omitempty {
			*required = append(*required, name)
		}
	}
}

// typeSchema returns a JSON Schema for a Go type expression.
func (idx *schemaIndex) typeSchema(t ast.Expr, resolved, extra map[string]bool) map[string]interface{} {
	switch x := t.(type) {
	case *ast.Ident:
		if s, ok := primitiveSchema(x.Name); ok {
			return s
		}
		// Locally-defined struct type — emit a $ref and queue it for emission.
		if _, ok := idx.structs[x.Name]; ok {
			if !resolved[x.Name] {
				extra[x.Name] = true
			}
			return map[string]interface{}{"$ref": "#/components/schemas/" + x.Name}
		}
		// Locally-defined type alias — also a $ref so the schema components
		// section captures the alias name and underlying shape.
		if _, ok := idx.aliases[x.Name]; ok {
			if !resolved[x.Name] {
				extra[x.Name] = true
			}
			return map[string]interface{}{"$ref": "#/components/schemas/" + x.Name}
		}
		// Unknown local type / interface — opaque object with marker.
		return map[string]interface{}{"type": "object", "additionalProperties": true, "x-go-type": x.Name}
	case *ast.SelectorExpr:
		// pkg.Type — try the simple name in the local index first (since the
		// keybase1 protocol package is scanned, `keybase1.UID` resolves to UID).
		name := exprTypeName(x)
		if _, known := idx.structs[x.Sel.Name]; known {
			if !resolved[x.Sel.Name] {
				extra[x.Sel.Name] = true
			}
			return map[string]interface{}{"$ref": "#/components/schemas/" + x.Sel.Name}
		}
		if _, known := idx.aliases[x.Sel.Name]; known {
			if !resolved[x.Sel.Name] {
				extra[x.Sel.Name] = true
			}
			return map[string]interface{}{"$ref": "#/components/schemas/" + x.Sel.Name}
		}
		idx.referencedExternals[name] = true
		return map[string]interface{}{"type": "object", "additionalProperties": true, "x-go-type": name}
	case *ast.StarExpr:
		return idx.typeSchema(x.X, resolved, extra)
	case *ast.ArrayType:
		// []byte → string format: byte (base64)
		if id, ok := x.Elt.(*ast.Ident); ok && id.Name == "byte" {
			return map[string]interface{}{"type": "string", "format": "byte"}
		}
		return map[string]interface{}{
			"type":  "array",
			"items": idx.typeSchema(x.Elt, resolved, extra),
		}
	case *ast.MapType:
		return map[string]interface{}{
			"type":                 "object",
			"additionalProperties": idx.typeSchema(x.Value, resolved, extra),
		}
	case *ast.InterfaceType:
		// interface{} — any value.
		return map[string]interface{}{}
	case *ast.StructType:
		// Anonymous struct literal — expand inline.
		props := make(map[string]interface{})
		required := []string{}
		idx.expandStructFields(x, props, &required, resolved, extra)
		out := map[string]interface{}{"type": "object", "properties": props}
		if len(required) > 0 {
			sort.Strings(required)
			out["required"] = required
		}
		return out
	}
	return map[string]interface{}{"type": "object", "additionalProperties": true}
}

func primitiveSchema(name string) (map[string]interface{}, bool) {
	switch name {
	case "string":
		return map[string]interface{}{"type": "string"}, true
	case "bool":
		return map[string]interface{}{"type": "boolean"}, true
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "byte", "rune":
		return map[string]interface{}{"type": "integer"}, true
	case "float32", "float64":
		return map[string]interface{}{"type": "number"}, true
	case "any":
		return map[string]interface{}{}, true
	}
	return nil, false
}

// parseJSONTag pulls the JSON tag from a struct field. Returns (name,
// omitempty, skip). When the tag is `json:"-"`, skip is true.
// When the tag is empty/missing the Go field name (lowercased first letter)
// is used and the field is treated as required.
func parseJSONTag(tag *ast.BasicLit, goName string) (name string, omitempty bool, skip bool) {
	if tag == nil {
		return goName, false, false
	}
	raw := strings.Trim(tag.Value, "`")
	for _, part := range strings.Split(raw, " ") {
		if !strings.HasPrefix(part, "json:") {
			continue
		}
		val := strings.Trim(strings.TrimPrefix(part, "json:"), `"`)
		fields := strings.Split(val, ",")
		jname := fields[0]
		if jname == "-" {
			return "", false, true
		}
		if jname == "" {
			jname = goName
		}
		for _, opt := range fields[1:] {
			if opt == "omitempty" {
				omitempty = true
			}
		}
		return jname, omitempty, false
	}
	return goName, false, false
}

// uniqueResponseTypes pulls every distinct response_type name out of the
// endpoint records (skipping pkg-qualified names like "keybase1.UID" which
// aren't response envelopes).
func uniqueResponseTypes(records []endpointRecord) []string {
	seen := map[string]bool{}
	for _, r := range records {
		for _, s := range r.CallSites {
			if s.ResponseType == "" || strings.Contains(s.ResponseType, ".") {
				continue
			}
			seen[s.ResponseType] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// resolveAllSchemas builds schema components for the given root types plus
// every locally-defined type they transitively reference. Returns the
// components map keyed by type name.
func (idx *schemaIndex) resolveAllSchemas(roots []string) map[string]interface{} {
	resolved := map[string]bool{}
	queue := append([]string(nil), roots...)
	out := make(map[string]interface{})
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if resolved[name] {
			continue
		}
		resolved[name] = true
		extra := map[string]bool{}
		out[name] = idx.resolveSchema(name, resolved, extra)
		for n := range extra {
			queue = append(queue, n)
		}
	}
	return out
}
