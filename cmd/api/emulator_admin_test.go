// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestTeamMembersRoute: /__emulator/team_members reports the team's current
// roles from its chain, and a removed member drops out at once (kbfs relies
// on that to revoke team-folder access).
func TestTeamMembersRoute(t *testing.T) {
	f := newPlayerFixture(t)
	aKey, bKey := newTestSigKey(131), newTestSigKey(132)
	aliceU := newTeamTestUser(f.users, "ralice", aKey)
	bobU := newTeamTestUser(f.users, "rbob", bKey)
	alice, bob := aliceU.UID, bobU.UID
	teamID := rootTeamID("rteam")
	f.expect(SCOk, "root", aKey, aliceU, f.link(aKey, aliceU, "team.root", teamID, map[string]any{"name": "rteam",
		"members": map[string]any{"owner": []string{uv1(aliceU)}, "reader": []string{uv1(bobU)}}}))
	h := emulatorAdminMux(NewUserStore(), NewTeamStore())

	get := func(q string) (int, map[string]int) {
		r := httptest.NewRequest(http.MethodGet, "/team_members"+q, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var body struct {
			TeamID string         `json:"team_id"`
			Roles  map[string]int `json:"roles"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if strings.HasPrefix(q, "?tlf_id=") && body.TeamID != "" && body.TeamID != teamID {
			t.Fatalf("%s: resolved team %s, want %s", q, body.TeamID, teamID)
		}
		return w.Code, body.Roles
	}

	code, roles := get("?team_id=" + teamID)
	if code != http.StatusOK || roles[alice] != 4 || roles[bob] != 1 || len(roles) != 2 {
		t.Fatalf("got %d %v, want alice=4 bob=1", code, roles)
	}

	// The team's folder ID (team ID, epoch 0, single-team suffix 0x26)
	// resolves to the team.
	if _, roles = get("?tlf_id=" + teamID[:28] + "0026"); roles[bob] != 1 {
		t.Fatalf("tlf_id lookup got %v, want bob=1", roles)
	}
	if _, roles = get("?tlf_id=0123456789abcdef0123456789ab0016"); len(roles) != 0 {
		t.Fatalf("tlf_id of no team got %v, want none", roles)
	}

	f.expect(SCOk, "remove bob", aKey, aliceU, f.link(aKey, aliceU, "team.change_membership", teamID, members("none", bobU)))
	if _, roles = get("?team_id=" + teamID); len(roles) != 1 || roles[alice] != 4 {
		t.Fatalf("after removal got %v, want only alice", roles)
	}
	if _, roles = get("?team_id=dddddddddddddddddddddddddddddd24"); len(roles) != 0 {
		t.Fatalf("unknown team got %v, want none", roles)
	}
	if code, _ = get(""); code != http.StatusBadRequest {
		t.Fatalf("missing team_id: got %d, want 400", code)
	}
	if code, _ = get("?tlf_id=abc"); code != http.StatusBadRequest {
		t.Fatalf("short tlf_id: got %d, want 400", code)
	}
}
