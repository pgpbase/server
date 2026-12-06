// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"testing"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// TestGetReferenceCountReal verifies GetReferenceCount reports the store's
// actual live/archived reference counts (not the old fixed liveCount=1 stub):
// unknown blocks report 0, counts grow with AddRef, shrink with DelRef, and
// ArchiveRef moves a ref from the live bucket to the archived bucket (so the
// count returned tracks arg.Status).
func TestGetReferenceCountReal(t *testing.T) {
	store := NewStore()
	bs := newBlockServer(store)
	ctx := context.Background()

	const folder = "test-folder"
	bid := keybase1.BlockIdCombo{BlockHash: "deadbeef00000000000000000000000000000000000000000000000000000000"}
	unknown := keybase1.BlockIdCombo{BlockHash: "00000000000000000000000000000000000000000000000000000000deadbeef"}

	count := func(id keybase1.BlockIdCombo, status keybase1.BlockStatus) int {
		t.Helper()
		res, err := bs.GetReferenceCount(ctx, keybase1.GetReferenceCountArg{
			Folder: folder, Ids: []keybase1.BlockIdCombo{id}, Status: status,
		})
		if err != nil {
			t.Fatalf("GetReferenceCount: %v", err)
		}
		if len(res.Counts) != 1 {
			t.Fatalf("GetReferenceCount returned %d counts, want 1", len(res.Counts))
		}
		return res.Counts[0].LiveCount
	}

	ref := func(nonce byte) keybase1.BlockReference {
		var n keybase1.BlockRefNonce
		n[0] = nonce
		return keybase1.BlockReference{Bid: bid, Nonce: n}
	}

	// Unknown block → 0 (the stub used to report 1 here regardless).
	if got := count(unknown, keybase1.BlockStatus_LIVE); got != 0 {
		t.Fatalf("unknown block live count = %d, want 0", got)
	}

	// Fresh put → exactly one live ref.
	store.Put(folder, bid, "test-key", keybase1.BlockRefNonce{}, []byte("payload"))
	if got := count(bid, keybase1.BlockStatus_LIVE); got != 1 {
		t.Fatalf("after Put, live count = %d, want 1", got)
	}

	// Two AddRefs bump the live count to 3 (was still 1 under the stub).
	if err := store.AddRef(folder, ref(1)); err != nil {
		t.Fatalf("AddRef(1): %v", err)
	}
	if err := store.AddRef(folder, ref(2)); err != nil {
		t.Fatalf("AddRef(2): %v", err)
	}
	if got := count(bid, keybase1.BlockStatus_LIVE); got != 3 {
		t.Fatalf("after 2 AddRefs, live count = %d, want 3", got)
	}

	// DelRef shrinks it.
	store.DelRef(folder, ref(1))
	if got := count(bid, keybase1.BlockStatus_LIVE); got != 2 {
		t.Fatalf("after DelRef, live count = %d, want 2", got)
	}

	// ArchiveRef moves nonce(2) from live → archived: live drops to 1, an
	// ARCHIVED query reports 1.
	store.ArchiveRef(folder, ref(2))
	if got := count(bid, keybase1.BlockStatus_LIVE); got != 1 {
		t.Fatalf("after ArchiveRef, live count = %d, want 1", got)
	}
	if got := count(bid, keybase1.BlockStatus_ARCHIVED); got != 1 {
		t.Fatalf("after ArchiveRef, archived count = %d, want 1", got)
	}
}
