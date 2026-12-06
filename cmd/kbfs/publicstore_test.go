// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"reflect"
	"testing"
)

func seedAlice(t *testing.T) *PublicStore {
	t.Helper()
	s := NewPublicStore()
	n := s.Seed("alice", []PublicFile{
		{Path: "index.html", Content: []byte("<h1>alice</h1>"), MTime: 100},
		{Path: "photos/cat.txt", Content: []byte("meow"), MTime: 200},
		{Path: "photos/dog.txt", Content: []byte("woof"), MTime: 210},
		{Path: ".hidden", Content: []byte("secret"), MTime: 100}, // kept in store, hidden in List
		{Path: "", Content: []byte("nope"), MTime: 0},            // dropped (empty)
	})
	if n != 4 {
		t.Fatalf("Seed stored %d files, want 4 (empty path dropped)", n)
	}
	return s
}

func TestPublicStoreStat(t *testing.T) {
	s := seedAlice(t)

	f, ok := s.Stat("alice", "photos/cat.txt")
	if !ok || f.IsDir || f.Name != "cat.txt" || f.Size != 4 || f.MTime != 200 {
		t.Fatalf("Stat file: %+v ok=%v", f, ok)
	}
	d, ok := s.Stat("alice", "photos")
	if !ok || !d.IsDir || d.Name != "photos" {
		t.Fatalf("Stat dir: %+v ok=%v", d, ok)
	}
	root, ok := s.Stat("alice", "")
	if !ok || !root.IsDir || root.Name != "alice" {
		t.Fatalf("Stat root: %+v ok=%v", root, ok)
	}
	if _, ok := s.Stat("alice", "nope"); ok {
		t.Fatal("Stat missing should be ok=false")
	}
	if _, ok := s.Stat("ghost", "x"); ok {
		t.Fatal("Stat unknown user should be ok=false")
	}
}

func TestPublicStoreList(t *testing.T) {
	s := seedAlice(t)

	ents, ok := s.List("alice", "")
	if !ok {
		t.Fatal("List root not ok")
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name)
	}
	// dirs first, then files, alpha; .hidden filtered.
	if !reflect.DeepEqual(names, []string{"photos", "index.html"}) {
		t.Fatalf("List root order = %v, want [photos index.html]", names)
	}
	if !ents[0].IsDir {
		t.Fatal("photos should be a dir")
	}

	sub, ok := s.List("alice", "photos")
	if !ok {
		t.Fatal("List photos not ok")
	}
	var subNames []string
	for _, e := range sub {
		subNames = append(subNames, e.Name)
	}
	if !reflect.DeepEqual(subNames, []string{"cat.txt", "dog.txt"}) {
		t.Fatalf("List photos = %v, want [cat.txt dog.txt]", subNames)
	}

	// List of a file → not a dir → found=false (handler maps to 404).
	if _, ok := s.List("alice", "index.html"); ok {
		t.Fatal("List of a file should be ok=false")
	}
}

func TestPublicStoreOpen(t *testing.T) {
	s := seedAlice(t)

	f, kind := s.Open("alice", "photos/cat.txt")
	if kind != kindFile || string(f.Content) != "meow" {
		t.Fatalf("Open file: kind=%v content=%q", kind, f.Content)
	}
	if _, kind := s.Open("alice", "photos"); kind != kindDir {
		t.Fatalf("Open dir: kind=%v, want kindDir", kind)
	}
	if _, kind := s.Open("alice", "nope"); kind != kindMissing {
		t.Fatalf("Open missing: kind=%v, want kindMissing", kind)
	}
}

func TestPublicStoreListUsersAndReseed(t *testing.T) {
	s := seedAlice(t)
	s.Seed("bob", []PublicFile{{Path: "readme.md", Content: []byte("# bob"), MTime: 1}})

	if got := s.ListUsers(); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
		t.Fatalf("ListUsers = %v, want [alice bob]", got)
	}

	// Re-seed replaces (not merges): alice now has a single different file.
	s.Seed("alice", []PublicFile{{Path: "only.txt", Content: []byte("x"), MTime: 5}})
	if _, ok := s.Stat("alice", "index.html"); ok {
		t.Fatal("re-seed should replace alice's tree, index.html should be gone")
	}
	if _, ok := s.Stat("alice", "only.txt"); !ok {
		t.Fatal("re-seeded only.txt should exist")
	}
}

func TestPublicStoreSnapshotRoundTrip(t *testing.T) {
	src := seedAlice(t)
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	dst := NewPublicStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	f, kind := dst.Open("alice", "photos/cat.txt")
	if kind != kindFile || string(f.Content) != "meow" || f.MTime != 200 {
		t.Fatalf("after restore: kind=%v content=%q mtime=%d", kind, f.Content, f.MTime)
	}
	if got := dst.ListUsers(); !reflect.DeepEqual(got, []string{"alice"}) {
		t.Fatalf("after restore ListUsers = %v, want [alice]", got)
	}
}

func TestSeedClampsTraversalToRoot(t *testing.T) {
	// ".." is normalized under a virtual root (clamp, not reject) — the same
	// safe behavior as the kbfs-public client. The file lands at its clamped
	// in-root path and can never escape the user's folder.
	s := NewPublicStore()
	n := s.Seed("alice", []PublicFile{
		{Path: "../../etc/passwd", Content: []byte("x"), MTime: 1},
		{Path: "a/../b.txt", Content: []byte("y"), MTime: 2},
	})
	if n != 2 {
		t.Fatalf("Seed stored %d, want 2", n)
	}
	if _, ok := s.Stat("alice", "etc/passwd"); !ok {
		t.Fatal("'../../etc/passwd' should clamp to in-root 'etc/passwd'")
	}
	if _, ok := s.Stat("alice", "b.txt"); !ok {
		t.Fatal("'a/../b.txt' should clamp to 'b.txt'")
	}
}

func TestSeedDirectoryWinsCollision(t *testing.T) {
	// A path seeded as both a file ("a") and a directory prefix ("a/b") must
	// collapse to the directory: List(root) shows exactly one navigable child
	// "a", and List("a") returns ["b"]. Also covers the clamp variant where a
	// "../" path silently cleans into the collision ("x/../a" -> "a").
	for _, files := range [][]PublicFile{
		{{Path: "a", Content: []byte("file"), MTime: 1}, {Path: "a/b", Content: []byte("leaf"), MTime: 2}},
		{{Path: "x/../a", Content: []byte("file"), MTime: 1}, {Path: "a/b", Content: []byte("leaf"), MTime: 2}},
	} {
		s := NewPublicStore()
		if n := s.Seed("alice", files); n != 1 {
			t.Fatalf("Seed %v stored %d, want 1 (file key dropped, dir wins)", files, n)
		}
		root, ok := s.List("alice", "")
		if !ok || len(root) != 1 || root[0].Name != "a" || !root[0].IsDir {
			t.Fatalf("List root = %v ok=%v, want exactly one dir 'a'", root, ok)
		}
		// The advertised dir must be navigable (not a dead link).
		sub, ok := s.List("alice", "a")
		if !ok || len(sub) != 1 || sub[0].Name != "b" {
			t.Fatalf("List 'a' = %v ok=%v, want ['b']", sub, ok)
		}
		if _, ok := s.Open("alice", "a/b"); ok != kindFile {
			t.Fatalf("Open 'a/b' kind = %v, want kindFile", ok)
		}
	}
}

func TestValidPublicUser(t *testing.T) {
	good := []string{"al", "alice", "bob_1", "a1234567890bcdef"}
	bad := []string{"", "a", "Alice", "a!b", "a-b", "thisusernameistoolong"}
	for _, u := range good {
		if !validPublicUser(u) {
			t.Errorf("validPublicUser(%q) = false, want true", u)
		}
	}
	for _, u := range bad {
		if validPublicUser(u) {
			t.Errorf("validPublicUser(%q) = true, want false", u)
		}
	}
}
