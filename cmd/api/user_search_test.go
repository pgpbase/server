// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// userSearch drives GET user/user_search.json and returns the decoded body.
func userSearch(t *testing.T, store *UserStore, q, numWanted string) map[string]any {
	t.Helper()
	url := "/_/api/1.0/user/user_search.json?q=" + q
	if numWanted != "" {
		url += "&num_wanted=" + numWanted
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	w := httptest.NewRecorder()
	handleUserSearch(w, req, store, nil)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode user_search: %v; body=%s", err, w.Body.String())
	}
	return out
}

// TestUserSearch covers user/user_search.json: prefix match on username, the
// enriched result shape (keybase.{username,uid,full_name,picture_url}), the
// num_wanted limit, and the empty-query / no-match paths.
func TestUserSearch(t *testing.T) {
	store := NewUserStore()
	store.Add(&User{Username: "alice", UID: deriveUID("alice"),
		FullName: "Alice A", AvatarURL: "https://example/a.jpg"})
	store.Add(&User{Username: "alicia", UID: deriveUID("alicia")})
	store.Add(&User{Username: "bob", UID: deriveUID("bob")})

	// Prefix "al" matches alice + alicia, not bob.
	out := userSearch(t, store, "al", "")
	if code := int(out["status"].(map[string]any)["code"].(float64)); code != SCOk {
		t.Fatalf("status code %d", code)
	}
	list, _ := out["list"].([]any)
	if len(list) != 2 {
		t.Fatalf("prefix 'al': got %d results, want 2 (%v)", len(list), out["list"])
	}
	// alice's stored full_name + avatar are surfaced under keybase.*.
	var sawAlice bool
	for _, e := range list {
		kb := e.(map[string]any)["keybase"].(map[string]any)
		if kb["username"] == "alice" {
			sawAlice = true
			if kb["full_name"] != "Alice A" || kb["picture_url"] != "https://example/a.jpg" {
				t.Fatalf("alice result missing full_name/picture_url: %v", kb)
			}
			if kb["uid"] != deriveUID("alice") {
				t.Fatalf("alice uid mismatch: %v", kb["uid"])
			}
		}
	}
	if !sawAlice {
		t.Fatalf("alice not in results: %v", list)
	}

	// num_wanted caps the result set.
	if l, _ := userSearch(t, store, "al", "1")["list"].([]any); len(l) != 1 {
		t.Fatalf("num_wanted=1: got %d, want 1", len(l))
	}

	// Empty query and a non-matching prefix both return an empty list, status OK.
	if l, _ := userSearch(t, store, "", "")["list"].([]any); len(l) != 0 {
		t.Fatalf("empty query should return no results, got %d", len(l))
	}
	if l, _ := userSearch(t, store, "zzz", "")["list"].([]any); len(l) != 0 {
		t.Fatalf("no-match prefix should return no results, got %d", len(l))
	}
}
