// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"slices"
	"testing"
)

func TestTLFMembers(t *testing.T) {
	for name, want := range map[string][]string{
		"alice,bob":                       {"alice", "bob"},
		"alice,Bob#carol":                 {"alice", "bob", "carol"},
		"alice,bob@twitter":               {"alice"},
		"alice,bob (conflicted copy 1)":   {"alice", "bob"},
		"alice,[x@example.com]@email,bob": {"alice", "bob"},
	} {
		if got := tlfMembers(name); !slices.Equal(got, want) {
			t.Errorf("tlfMembers(%q) = %v, want %v", name, got, want)
		}
	}
}

// A folder favorited by one member shows up as "new" for the others, and
// never overrides an entry a member already has.
func TestFavoriteAddListsNewForMembers(t *testing.T) {
	saved := favorites
	favorites = newFavoritesStore()
	defer func() { favorites = saved }()

	users := NewUserStore()
	for i, n := range []string{"fava", "favb", "favc"} {
		users.Add(&User{Username: n, UID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + string(rune('a'+i)) + "9"})
	}
	favorites.set("favc", &favoriteEntry{TLFName: "fava,favb,favc", FolderType: 1, Status: "ignored"})
	favorites.set("fava", &favoriteEntry{TLFName: "fava,favb,favc", FolderType: 1, Status: "favorite"})
	addNewForMembers(context.Background(), users, "fava", "fava,favb,favc", 1)

	if _, _, fresh := favorites.list("favb"); len(fresh) != 1 || fresh[0]["name"] != "fava,favb,favc" {
		t.Fatalf("favb new = %v", fresh)
	}
	if _, ignored, fresh := favorites.list("favc"); len(fresh) != 0 || len(ignored) != 1 {
		t.Fatalf("favc kept ignored? ignored=%v new=%v", ignored, fresh)
	}
	if favs, _, fresh := favorites.list("fava"); len(favs) != 1 || len(fresh) != 0 {
		t.Fatalf("fava favs=%v new=%v", favs, fresh)
	}

	// The public folder of the same name is a separate entry.
	addNewForMembers(context.Background(), users, "fava", "fava,favb,favc", 2)
	if _, _, fresh := favorites.list("favc"); len(fresh) != 1 || fresh[0]["private"] != false {
		t.Fatalf("favc public new = %v", fresh)
	}
	// A non-member opening a public folder, and conflict copies, announce nothing.
	addNewForMembers(context.Background(), users, "favc", "fava,favb", 2)
	addNewForMembers(context.Background(), users, "fava", "fava,favb (conflicted copy 2026-12-06 #1)", 1)
	if _, _, fresh := favorites.list("favb"); len(fresh) != 2 {
		t.Fatalf("favb new = %v", fresh)
	}
}

func TestFavoritesSnapshotRoundTrip(t *testing.T) {
	a := newFavoritesStore()
	a.set("u", &favoriteEntry{TLFName: "u,v", FolderType: 1, Status: "new"})
	data, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := newFavoritesStore()
	if err := b.Restore(data); err != nil {
		t.Fatal(err)
	}
	if _, _, fresh := b.list("u"); len(fresh) != 1 {
		t.Fatalf("restored new = %v", fresh)
	}
}
