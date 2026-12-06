// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	chat1 "github.com/keybase/client/go/protocol/chat1"
)

const (
	// Synthetic team_id for the test team — 32 hex chars, ending in 27 to
	// match the private-team type byte upstream uses. Bytes (and not the
	// suffix) are what get hashed into the conversation ID; the suffix is
	// irrelevant to the chat server side.
	testTeamIDHex = "e89df84d8f51336c95a7e4d2c1f64027"
	testTeamName  = "alicebobteam"

	aliceUIDHex = "2bd806c97f0e00af1a1fc3328fa76319"
	bobUIDHex   = "81b637d8fcd2c6da6359e6963113a119"
	carolUIDHex = "4c26d9074c27d89ede59270c0ac14b19"
)

// TestExplicitTeamAdminUpsert exercises the /__emulator/explicit_team
// endpoint:
//
//  1. POST with {team_id, name, uids} registers a fresh team.
//  2. GET ?team_id=… returns the same set (and the human name).
//  3. A second POST overwrites the membership list — change_membership
//     pushes that shrink the team must take effect.
//  4. Missing team_id → 400; wrong method → 405.
func TestExplicitTeamAdminUpsert(t *testing.T) {
	broker := NewBroker()
	store := NewStore()
	srv := httptest.NewServer(http.StripPrefix("/__emulator", emulatorAdminHandler(broker, store, NewGregorStore())))
	defer srv.Close()

	body := mustMarshal(t, map[string]interface{}{
		"team_id": testTeamIDHex,
		"name":    testTeamName,
		"uids":    []string{aliceUIDHex, bobUIDHex},
	})
	resp := mustPost(t, srv.URL+"/__emulator/explicit_team", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST: want 200, got %d", resp.StatusCode)
	}

	got := fetchExplicitTeam(t, srv.URL+"/__emulator/explicit_team?team_id="+testTeamIDHex)
	if got["name"].(string) != testTeamName {
		t.Fatalf("GET: want name=%s, got %v", testTeamName, got["name"])
	}
	gotUIDs := decodeUIDs(got)
	wantUIDs := []string{aliceUIDHex, bobUIDHex}
	if !equalUnordered(gotUIDs, wantUIDs) {
		t.Fatalf("GET: want uids=%v, got %v", wantUIDs, gotUIDs)
	}

	// Overwrite — drop bob, add carol.
	body2 := mustMarshal(t, map[string]interface{}{
		"team_id": testTeamIDHex,
		"name":    testTeamName,
		"uids":    []string{aliceUIDHex, carolUIDHex},
	})
	resp = mustPost(t, srv.URL+"/__emulator/explicit_team", body2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST overwrite: want 200, got %d", resp.StatusCode)
	}
	got = fetchExplicitTeam(t, srv.URL+"/__emulator/explicit_team?team_id="+testTeamIDHex)
	gotUIDs = decodeUIDs(got)
	wantUIDs = []string{aliceUIDHex, carolUIDHex}
	if !equalUnordered(gotUIDs, wantUIDs) {
		t.Fatalf("after overwrite: want uids=%v, got %v", wantUIDs, gotUIDs)
	}

	// Missing team_id.
	r, _ := http.Get(srv.URL + "/__emulator/explicit_team")
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing team_id: want 400, got %d", r.StatusCode)
	}
	_ = r.Body.Close()

	// Wrong method.
	rdel, err := http.NewRequest(http.MethodDelete, srv.URL+"/__emulator/explicit_team", nil)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := http.DefaultClient.Do(rdel)
	if err != nil {
		t.Fatal(err)
	}
	if r2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: want 405, got %d", r2.StatusCode)
	}
	_ = r2.Body.Close()
}

// TestNewConversationRemote2_ExplicitTeamMembers proves that when the
// chat server receives a NewConversationRemote2 call for a TEAM-typed
// conv whose IdTriple.Tlfid matches a registered explicit team, every
// registered UID is recorded as a member — so a subsequent
// BroadcastChatActivity scopes the OOBM to all of them, not just the
// sender.
//
// This is the regression net for the wall described in
// CONTINUATION_PROMPT: SeedMembersFromTLF couldn't resolve single-token
// explicit-team TLF names ("alicebobteam"), leaving cs.members empty and
// the broker silent to non-senders.
func TestNewConversationRemote2_ExplicitTeamMembers(t *testing.T) {
	store := NewStore()
	chat := newChatRemote(store)

	teamIDBytes, err := hex.DecodeString(testTeamIDHex)
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterExplicitTeam(testTeamIDHex, testTeamName, []string{aliceUIDHex, bobUIDHex})

	tripleID := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID(teamIDBytes),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte{0x01, 0x02, 0x03, 0x04}),
	}
	arg := chat1.NewConversationRemote2Arg{
		IdTriple:    tripleID,
		MembersType: chat1.ConversationMembersType_TEAM,
		TLFMessage: chat1.MessageBoxed{
			ClientHeader: chat1.MessageClientHeader{
				TlfName: testTeamName,
				Sender:  []byte{},
			},
		},
	}
	res, err := chat.NewConversationRemote2(asUser(aliceUIDHex), arg)
	if err != nil {
		t.Fatalf("NewConversationRemote2: %v", err)
	}
	members := store.ConvMembers(res.ConvID)
	if !containsAll(members, []string{aliceUIDHex, bobUIDHex}) {
		t.Fatalf("expected members to include alice+bob, got %v", members)
	}
}

// TestNewConversationRemote2_ImpteamFallback proves that the old
// SeedMembersFromTLF path still fires for impteam-typed convs (comma-
// separated TLF names). Catches regressions where the explicit-team
// dispatch swallows the impteam case.
func TestNewConversationRemote2_ImpteamFallback(t *testing.T) {
	store := NewStore()
	chat := newChatRemote(store)

	arg := chat1.NewConversationRemote2Arg{
		IdTriple: chat1.ConversationIDTriple{
			Tlfid:     chat1.TLFID([]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}),
			TopicType: chat1.TopicType_CHAT,
			TopicID:   chat1.TopicID([]byte{0xaa, 0xbb}),
		},
		MembersType: chat1.ConversationMembersType_IMPTEAMNATIVE,
		TLFMessage: chat1.MessageBoxed{
			ClientHeader: chat1.MessageClientHeader{
				TlfName: "alice,bob",
				Sender:  []byte{},
			},
		},
	}
	res, err := chat.NewConversationRemote2(asUser(aliceUIDHex), arg)
	if err != nil {
		t.Fatalf("NewConversationRemote2: %v", err)
	}
	members := store.ConvMembers(res.ConvID)
	if !containsAll(members, []string{aliceUIDHex, bobUIDHex}) {
		t.Fatalf("expected impteam fallback to seed alice+bob, got %v", members)
	}
}

// TestExplicitTeamSnapshotRoundtrip proves the persistence layer captures
// the new explicit-team registry, so a chat server restart doesn't drop
// the membership the api server pushed at team-create time.
func TestExplicitTeamSnapshotRoundtrip(t *testing.T) {
	a := NewStore()
	a.RegisterExplicitTeam(testTeamIDHex, testTeamName, []string{aliceUIDHex, bobUIDHex})

	blob, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := NewStore()
	if err := b.Restore(blob); err != nil {
		t.Fatal(err)
	}
	uids := b.ExplicitTeamMembers(testTeamIDHex)
	if !equalUnordered(uids, []string{aliceUIDHex, bobUIDHex}) {
		t.Fatalf("after roundtrip: want alice+bob, got %v", uids)
	}
	if name := b.ExplicitTeamName(testTeamIDHex); name != testTeamName {
		t.Fatalf("after roundtrip: want name=%s, got %s", testTeamName, name)
	}
}

// --- helpers ---

func mustMarshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustPost(t *testing.T, url string, body []byte) *http.Response {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

func fetchExplicitTeam(t *testing.T, url string) map[string]interface{} {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: %d: %s", url, resp.StatusCode, string(b))
	}
	var out map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeUIDs(envelope map[string]interface{}) []string {
	raw, _ := envelope["uids"].([]interface{})
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if s, ok := r.(string); ok {
			out = append(out, strings.ToLower(s))
		}
	}
	return out
}

func equalUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]string{}, a...)
	cb := append([]string{}, b...)
	sort.Strings(ca)
	sort.Strings(cb)
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

func containsAll(haystack []string, needles []string) bool {
	set := make(map[string]bool, len(haystack))
	for _, h := range haystack {
		set[strings.ToLower(h)] = true
	}
	for _, n := range needles {
		if !set[strings.ToLower(n)] {
			return false
		}
	}
	return true
}
