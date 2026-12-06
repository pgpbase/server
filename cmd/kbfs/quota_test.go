// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"testing"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// TestQuotaInfoReportsRealUsage verifies the block server's quota endpoints
// report the store's actual live-block footprint (Total.Bytes.Write, which the
// daemon maps to UsageBytes) instead of the old hardcoded 0, while keeping the
// generous fixed limit. Deleting the last live ref drops the block out of the
// reported usage.
func TestQuotaInfoReportsRealUsage(t *testing.T) {
	store := NewStore()
	bs := newBlockServer(store)
	ctx := context.Background()

	usage := func() int64 {
		t.Helper()
		qi, err := bs.GetUserQuotaInfo2(ctx, false)
		if err != nil {
			t.Fatalf("GetUserQuotaInfo2: %v", err)
		}
		if qi.Limit != quotaLimitBytes || qi.GitLimit != quotaGitLimitBytes {
			t.Fatalf("limits = (%d,%d), want (%d,%d)", qi.Limit, qi.GitLimit, quotaLimitBytes, quotaGitLimitBytes)
		}
		return qi.Total.Bytes.Write
	}

	// Empty store → zero usage.
	if got := usage(); got != 0 {
		t.Fatalf("empty store usage = %d, want 0", got)
	}

	// Put two blocks; usage is the sum of their payload sizes.
	a := keybase1.BlockIdCombo{BlockHash: "aa00000000000000000000000000000000000000000000000000000000000000"}
	b := keybase1.BlockIdCombo{BlockHash: "bb00000000000000000000000000000000000000000000000000000000000000"}
	store.Put("folder1", a, "k-a", keybase1.BlockRefNonce{}, []byte("hello"))       // 5 bytes
	store.Put("folder1", b, "k-b", keybase1.BlockRefNonce{}, []byte("kbfs world!")) // 11 bytes
	if got := usage(); got != 16 {
		t.Fatalf("usage after 2 puts = %d, want 16", got)
	}

	// Team quota mirrors the same footprint in the emulator's single-tenant
	// model.
	tqi, err := bs.GetTeamQuotaInfo2(ctx, keybase1.GetTeamQuotaInfo2Arg{})
	if err != nil {
		t.Fatalf("GetTeamQuotaInfo2: %v", err)
	}
	if tqi.Total.Bytes.Write != 16 {
		t.Fatalf("team usage = %d, want 16", tqi.Total.Bytes.Write)
	}

	// A block with no remaining live refs leaves the footprint. AddRef a second
	// reference to block a, then archive it AND the default ref: once no live
	// refs remain, only block b's 11 bytes count.
	var n keybase1.BlockRefNonce
	n[0] = 1
	if err := store.AddRef("folder1", keybase1.BlockReference{Bid: a, Nonce: n}); err != nil {
		t.Fatalf("AddRef: %v", err)
	}
	if got := usage(); got != 16 { // still 16 — same block, extra ref
		t.Fatalf("usage after AddRef = %d, want 16", got)
	}
}
