// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "testing"

func TestTeamStorePersistence(t *testing.T) {
	src := NewTeamStore()
	src.Seed()
	src.Add(&Team{
		Name:     "carol.work",
		Members:  map[string]string{"carol": "owner", "alice": "writer"},
		OpenJoin: true,
	})
	if _, err := src.PutKV(&TeamKVEntry{
		TeamID:    "00deadbeef0011223344556677889924",
		Namespace: "secrets", EntryKey: "api-key",
		Ciphertext: "AAAA...base64...", KeyGen: 1, Revision: 1,
	}); err != nil {
		t.Fatalf("put kv: %v", err)
	}
	src.Block("blocked-team.x")

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	dst := NewTeamStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}

	// Seeded + added = 3 teams
	if !dst.Exists("alice.dev_team") || !dst.Exists("bob.house") || !dst.Exists("carol.work") {
		t.Fatalf("missing teams after restore")
	}
	// KV entry survived
	got, ok := dst.GetKV("00deadbeef0011223344556677889924", "secrets", "api-key")
	if !ok || got.Ciphertext != "AAAA...base64..." || got.Revision != 1 {
		t.Fatalf("KV entry round-trip failed: %+v ok=%v", got, ok)
	}
	// Revision conflict on re-post at rev=1 still works
	if _, err := dst.PutKV(&TeamKVEntry{
		TeamID:    "00deadbeef0011223344556677889924",
		Namespace: "secrets", EntryKey: "api-key",
		Ciphertext: "BBBB", KeyGen: 1, Revision: 1,
	}); err != errRevisionConflict {
		t.Fatalf("expected REVISION_CONFLICT after restore, got %v", err)
	}
	// Block list survived
	found := false
	for _, b := range dst.Blocked() {
		if b == "blocked-team.x" {
			found = true
		}
	}
	if !found {
		t.Fatalf("blocked team list did not survive restore")
	}
}
