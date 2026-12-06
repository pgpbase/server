// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"

	"github.com/pgpbase/server/internal/blobstore"
)

func fsBlobs(t *testing.T) (blobstore.Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := blobstore.NewFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

// TestBlobBackedStore: payloads go to the blob store, the snapshot carries
// only metadata, and a restore reads them back from the same store.
func TestBlobBackedStore(t *testing.T) {
	blobs, dir := fsBlobs(t)
	s := NewStoreWithBlobs(blobs)
	bid := keybase1.BlockIdCombo{BlockHash: "aa01"}
	if err := s.Put("f1", bid, "key1", keybase1.BlockRefNonce{}, []byte("secret-payload")); err != nil {
		t.Fatal(err)
	}
	if countFiles(t, dir) != 1 {
		t.Fatalf("want 1 blob file, got %d", countFiles(t, dir))
	}
	snap, _ := s.Snapshot()
	if strings.Contains(string(snap), "buf") {
		t.Fatalf("snapshot still carries payloads: %s", snap)
	}
	res, ok, err := s.Get("f1", bid)
	if err != nil || !ok || string(res.Buf) != "secret-payload" || res.Size != 14 {
		t.Fatalf("Get: %+v %v %v", res, ok, err)
	}

	again := NewStoreWithBlobs(blobs)
	if err := again.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if res, ok, _ := again.Get("f1", bid); !ok || string(res.Buf) != "secret-payload" {
		t.Fatalf("after restore: %+v %v", res, ok)
	}
	if again.LiveBytes() != 14 {
		t.Fatalf("LiveBytes = %d", again.LiveBytes())
	}

	// Without the blob store the snapshot is refused rather than half-loaded.
	if err := NewStore().Restore(snap); err == nil {
		t.Fatal("restore without blob store accepted external payloads")
	}
}

// TestBlockDeletedWithLastRef: dropping every ref (zero nonce from the put,
// plus an added one) deletes the block and its payload; an archived ref
// alone keeps it.
func TestBlockDeletedWithLastRef(t *testing.T) {
	blobs, dir := fsBlobs(t)
	s := NewStoreWithBlobs(blobs)
	bid := keybase1.BlockIdCombo{BlockHash: "bb02"}
	ref := func(n byte) keybase1.BlockReference {
		var nonce keybase1.BlockRefNonce
		nonce[0] = n
		return keybase1.BlockReference{Bid: bid, Nonce: nonce}
	}
	if err := s.Put("f1", bid, "k", keybase1.BlockRefNonce{}, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddRef("f1", ref(7)); err != nil {
		t.Fatal(err)
	}
	if live := s.DelRef("f1", ref(0)); live != 1 {
		t.Fatalf("live after first DelRef = %d", live)
	}
	s.ArchiveRef("f1", ref(7))
	if s.Count() != 1 || countFiles(t, dir) != 1 {
		t.Fatal("archived block was deleted")
	}
	if live := s.DelRef("f1", ref(7)); live != 0 {
		t.Fatalf("live = %d", live)
	}
	if s.Count() != 0 || countFiles(t, dir) != 0 {
		t.Fatalf("block not deleted: count=%d files=%d", s.Count(), countFiles(t, dir))
	}
	if _, ok, _ := s.Get("f1", bid); ok {
		t.Fatal("deleted block still readable")
	}
}

// TestRestoreMovesInlineBlocks: an old snapshot (inline payloads, "" ref)
// restored with a blob store moves the payloads out and fixes the ref.
func TestRestoreMovesInlineBlocks(t *testing.T) {
	legacy, _ := json.Marshal([]map[string]any{{
		"folder": "f1", "bidHex": "cc03", "blockKey": "k",
		"buf": []byte("old-payload"), "refs": map[string]bool{"": true}, "archived": map[string]bool{},
	}})
	blobs, dir := fsBlobs(t)
	s := NewStoreWithBlobs(blobs)
	if err := s.Restore(legacy); err != nil {
		t.Fatal(err)
	}
	if countFiles(t, dir) != 1 {
		t.Fatal("payload not moved to the blob store")
	}
	snap, _ := s.Snapshot()
	if strings.Contains(string(snap), `"buf"`) || !strings.Contains(string(snap), zeroNonceHex) {
		t.Fatalf("snapshot after move: %s", snap)
	}
	bid := keybase1.BlockIdCombo{BlockHash: "\xcc\x03"}
	if res, ok, _ := s.Get("f1", bid); !ok || string(res.Buf) != "old-payload" {
		t.Fatalf("Get: %+v %v", res, ok)
	}
	// The migrated zero-nonce ref is the one a client deletes.
	if live := s.DelRef("f1", keybase1.BlockReference{Bid: bid}); live != 0 || countFiles(t, dir) != 0 {
		t.Fatalf("DelRef(zero) live=%d files=%d", live, countFiles(t, dir))
	}
}
