// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTeamPageInfo(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	teams := NewTeamStore()
	teams.Seed() // seeds the "keybase" demo team (alice owner, bob admin, carol writer)

	get := func(name string) (int, map[string]interface{}) {
		url := "/_/api/1.0/team/page_info.json"
		if name != "" {
			url += "?name=" + name
		}
		req := httptest.NewRequest(http.MethodGet, url, nil)
		w := httptest.NewRecorder()
		handleTeamPageInfo(w, req, store, sessions, teams)
		var out map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return envelopeCode(t, w), out
	}

	// Missing name → INPUT_ERROR.
	if code, _ := get(""); code != SCInputError {
		t.Fatalf("missing name: code %d, want INPUT_ERROR", code)
	}

	// Unknown team → exists:false (so the renderer 404s).
	if code, out := get("nope"); code != SCOk || out["exists"] != false {
		t.Fatalf("unknown team: code %d exists=%v", code, out["exists"])
	}

	// Seeded team → members ordered owner→admin→writer.
	code, out := get("keybase")
	if code != SCOk || out["exists"] != true {
		t.Fatalf("keybase team: code %d exists=%v", code, out["exists"])
	}
	if out["member_count"].(float64) != 3 {
		t.Fatalf("member_count = %v, want 3", out["member_count"])
	}
	members := out["members"].([]interface{})
	want := []struct{ user, role string }{{"alice", "owner"}, {"bob", "admin"}, {"carol", "writer"}}
	if len(members) != len(want) {
		t.Fatalf("got %d members, want %d", len(members), len(want))
	}
	for i, wm := range want {
		m := members[i].(map[string]interface{})
		if m["username"] != wm.user || m["role"] != wm.role {
			t.Fatalf("member[%d] = %v/%v, want %s/%s", i, m["username"], m["role"], wm.user, wm.role)
		}
	}
}
