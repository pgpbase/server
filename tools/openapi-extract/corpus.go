// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// loadCorpusSchemas walks corpusDir for recorded JSON response files and
// returns a per-endpoint schema inferred from the observed response_body
// samples. Subdirectories under corpusDir are sessions (e.g. "_smoke",
// "20260531-1835") — all are scanned.
//
// Endpoint shapes (in the filename, e.g. ..._user_lookup_<hash>.json) are
// reverse-mapped to the canonical slash form: `user_lookup` → `user/lookup`.
//
// Returns a map: endpoint name → OpenAPI schema for the 200 response body.
// Caller is free to prefer this over statically-extracted shapes; when a
// captured shape is available, it reflects real-world response bytes.
func loadCorpusSchemas(corpusDir string) map[string]map[string]interface{} {
	if _, err := os.Stat(corpusDir); err != nil {
		return nil
	}
	samples := make(map[string][]map[string]interface{}) // endpoint → response_body samples

	_ = filepath.WalkDir(corpusDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".json") {
			return nil
		}
		if strings.HasSuffix(p, "README.md") {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		var rec struct {
			Endpoint     string                 `json:"endpoint"`
			StatusCode   int                    `json:"status_code"`
			ResponseBody map[string]interface{} `json:"response_body"`
		}
		if jerr := json.Unmarshal(raw, &rec); jerr != nil {
			return nil
		}
		if rec.Endpoint == "" || rec.ResponseBody == nil || rec.StatusCode != 200 {
			return nil
		}
		samples[rec.Endpoint] = append(samples[rec.Endpoint], rec.ResponseBody)
		return nil
	})

	if len(samples) == 0 {
		return nil
	}

	out := make(map[string]map[string]interface{}, len(samples))
	for ep, sams := range samples {
		out[ep] = inferSchemaFromSamples(sams)
	}
	log.Printf("openapi-extract: mined %d endpoints from %d captures in %s",
		len(out), totalSamples(samples), corpusDir)
	return out
}

func totalSamples(m map[string][]map[string]interface{}) int {
	n := 0
	for _, s := range m {
		n += len(s)
	}
	return n
}

// inferSchemaFromSamples returns an OpenAPI schema for a set of
// homogeneously-typed response objects. The first sample establishes the
// shape; subsequent samples widen the type (e.g. always-int + sometimes-null
// → nullable integer) and union the key sets (keys present in some but not
// all samples become optional in `required`).
func inferSchemaFromSamples(samples []map[string]interface{}) map[string]interface{} {
	merged := map[string]interface{}{}
	keyCounts := map[string]int{}
	for _, sample := range samples {
		for k := range sample {
			keyCounts[k]++
		}
	}
	allKeys := make([]string, 0, len(keyCounts))
	for k := range keyCounts {
		allKeys = append(allKeys, k)
	}
	sort.Strings(allKeys)

	properties := map[string]interface{}{}
	for _, k := range allKeys {
		var vals []interface{}
		for _, sample := range samples {
			if v, ok := sample[k]; ok {
				vals = append(vals, v)
			}
		}
		properties[k] = inferValueSchema(vals)
	}
	required := make([]string, 0, len(allKeys))
	for _, k := range allKeys {
		if keyCounts[k] == len(samples) {
			required = append(required, k)
		}
	}
	merged["type"] = "object"
	merged["properties"] = properties
	if len(required) > 0 {
		merged["required"] = required
	}
	merged["x-corpus-samples"] = len(samples)
	return merged
}

// inferValueSchema returns a schema for a heterogeneous set of values at one
// JSON path. Aggregates the union of observed JSON types (string/number/bool/
// object/array/null) and, for objects/arrays, recurses to infer the element
// or property shapes.
func inferValueSchema(vals []interface{}) map[string]interface{} {
	if len(vals) == 0 {
		return map[string]interface{}{}
	}
	typeSet := map[string]bool{}
	var objects []map[string]interface{}
	var arrays [][]interface{}
	hasNull := false
	for _, v := range vals {
		switch t := v.(type) {
		case nil:
			hasNull = true
		case bool:
			typeSet["boolean"] = true
		case float64:
			// json.Unmarshal turns all numbers into float64. We can't reliably
			// distinguish integer from float without examining the bytes. Mark
			// "number" if any fractional part exists, else "integer".
			if t == float64(int64(t)) {
				typeSet["integer"] = true
			} else {
				typeSet["number"] = true
			}
		case string:
			typeSet["string"] = true
		case []interface{}:
			typeSet["array"] = true
			arrays = append(arrays, t)
		case map[string]interface{}:
			typeSet["object"] = true
			objects = append(objects, t)
		}
	}

	// Reconcile integer ⊆ number (if both, prefer number).
	if typeSet["number"] && typeSet["integer"] {
		delete(typeSet, "integer")
	}

	types := make([]string, 0, len(typeSet))
	for t := range typeSet {
		types = append(types, t)
	}
	sort.Strings(types)

	out := map[string]interface{}{}
	switch len(types) {
	case 0:
		// All nulls — leave type unset; mark nullable.
	case 1:
		out["type"] = types[0]
	default:
		out["type"] = types // multi-type per OpenAPI 3.1
	}
	if hasNull {
		out["nullable"] = true
	}

	// Recurse into objects.
	if len(objects) > 0 {
		out["properties"] = inferSchemaFromSamples(objects)["properties"]
		if req := inferSchemaFromSamples(objects)["required"]; req != nil {
			out["required"] = req
		}
	}
	// Recurse into array element schema (first non-empty array's contents
	// merged across all observed arrays).
	if len(arrays) > 0 {
		var allElems []interface{}
		for _, a := range arrays {
			allElems = append(allElems, a...)
		}
		if len(allElems) > 0 {
			out["items"] = inferValueSchema(allElems)
		} else {
			out["items"] = map[string]interface{}{}
		}
	}
	return out
}
