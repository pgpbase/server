// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"testing"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

func TestBlockStorePersistence(t *testing.T) {
	src := NewStore()
	bid := keybase1.BlockIdCombo{BlockHash: "00112233445566778899aabbccddeeff"}
	src.Put("folder-1", bid, "k1", keybase1.BlockRefNonce{}, []byte("payload-A"))
	src.Put("folder-2", bid, "k2", keybase1.BlockRefNonce{}, []byte("payload-B"))
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	dst := NewStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if dst.Count() != 2 {
		t.Fatalf("restored count = %d, want 2", dst.Count())
	}
	got, ok, _ := dst.Get("folder-1", bid)
	if !ok || string(got.Buf) != "payload-A" {
		t.Fatalf("folder-1 round-trip: ok=%v buf=%q", ok, string(got.Buf))
	}
	got2, ok, _ := dst.Get("folder-2", bid)
	if !ok || string(got2.Buf) != "payload-B" {
		t.Fatalf("folder-2 round-trip: ok=%v buf=%q", ok, string(got2.Buf))
	}
}

func TestMDStorePersistence(t *testing.T) {
	src := NewMDStore()
	src.Put("folder-X",
		keybase1.MDBlock{Version: 1, Timestamp: 100, Block: []byte("md-rev-1")},
		keybase1.KeyBundle{Version: 1, Bundle: []byte("wbundle")},
		keybase1.KeyBundle{Version: 1, Bundle: []byte("rbundle")})
	src.Put("folder-X",
		keybase1.MDBlock{Version: 1, Timestamp: 200, Block: []byte("md-rev-2")},
		keybase1.KeyBundle{}, keybase1.KeyBundle{})

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	dst := NewMDStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if dst.FolderCount() != 1 {
		t.Fatalf("restored folder count = %d, want 1", dst.FolderCount())
	}
	blocks := dst.Range("folder-X", 1, 0)
	if len(blocks) != 2 {
		t.Fatalf("restored revisions = %d, want 2", len(blocks))
	}
	if string(blocks[1].Block) != "md-rev-2" {
		t.Fatalf("rev 2 payload = %q", string(blocks[1].Block))
	}
	kb := dst.KeyBundle("folder-X")
	if string(kb.WriterBundle.Bundle) != "wbundle" {
		t.Fatalf("writer bundle = %q", string(kb.WriterBundle.Bundle))
	}
}
