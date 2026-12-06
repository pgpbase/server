// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"testing"

	gregor1 "github.com/keybase/client/go/protocol/gregor1"
)

// TestGregorStateRoundTrip verifies the gregor in-band state machine: a
// ConsumeMessage item creation becomes visible via Sync + State, and a
// subsequent dismissal (by category range, the `keybase dismiss` shape) removes
// it. Was a no-op stub (Sync always empty, ConsumeMessage discarded).
func TestGregorStateRoundTrip(t *testing.T) {
	g := gregorIncoming{store: NewGregorStore()}
	ctx := context.Background()

	uid := gregor1.UID([]byte{0x2b, 0xd8, 0x06, 0xc9})
	creation := gregor1.Message{Ibm_: &gregor1.InBandMessage{
		StateUpdate_: &gregor1.StateUpdateMessage{
			Md_: gregor1.Metadata{Uid_: uid, MsgID_: gregor1.MsgID([]byte("msg-1")), Ctime_: 100},
			Creation_: &gregor1.Item{
				Category_: gregor1.Category("pgp-storage"),
				Body_:     gregor1.Body([]byte("reminder")),
			},
		},
	}}

	// Empty before any creation.
	if res, _ := g.Sync(ctx, gregor1.SyncArg{Uid: uid, Ctime: 0}); len(res.Msgs) != 0 {
		t.Fatalf("Sync on empty store = %d msgs, want 0", len(res.Msgs))
	}

	// Create -> visible in Sync and State.
	if err := g.ConsumeMessage(ctx, creation); err != nil {
		t.Fatalf("ConsumeMessage(create): %v", err)
	}
	res, _ := g.Sync(ctx, gregor1.SyncArg{Uid: uid, Ctime: 0})
	if len(res.Msgs) != 1 || res.Msgs[0].StateUpdate_ == nil || res.Msgs[0].StateUpdate_.Creation_ == nil {
		t.Fatalf("Sync after create = %+v, want 1 creation msg", res.Msgs)
	}
	if got := res.Msgs[0].StateUpdate_.Creation_.Category_; got != "pgp-storage" {
		t.Fatalf("synced item category = %q, want pgp-storage", got)
	}
	st, _ := g.State(ctx, gregor1.StateArg{Uid: uid})
	if len(st.Items_) != 1 {
		t.Fatalf("State after create = %d items, want 1", len(st.Items_))
	}

	// Sync with a ctime at/after the item's ctime returns nothing new.
	if res, _ := g.Sync(ctx, gregor1.SyncArg{Uid: uid, Ctime: 100}); len(res.Msgs) != 0 {
		t.Fatalf("Sync(since=100) = %d msgs, want 0 (item ctime=100)", len(res.Msgs))
	}

	// StateByCategoryPrefix filters.
	if sp, _ := g.StateByCategoryPrefix(ctx, gregor1.StateByCategoryPrefixArg{Uid: uid, CategoryPrefix: "pgp"}); len(sp.Items_) != 1 {
		t.Fatalf("StateByCategoryPrefix(pgp) = %d, want 1", len(sp.Items_))
	}
	if sp, _ := g.StateByCategoryPrefix(ctx, gregor1.StateByCategoryPrefixArg{Uid: uid, CategoryPrefix: "other"}); len(sp.Items_) != 0 {
		t.Fatalf("StateByCategoryPrefix(other) = %d, want 0", len(sp.Items_))
	}

	// Dismiss the category (the `keybase dismiss` shape) -> item removed.
	dismiss := gregor1.Message{Ibm_: &gregor1.InBandMessage{
		StateUpdate_: &gregor1.StateUpdateMessage{
			Md_:        gregor1.Metadata{Uid_: uid, MsgID_: gregor1.MsgID([]byte("msg-2")), Ctime_: 200},
			Dismissal_: &gregor1.Dismissal{Ranges_: []gregor1.MsgRange{{Category_: gregor1.Category("pgp-storage")}}},
		},
	}}
	if err := g.ConsumeMessage(ctx, dismiss); err != nil {
		t.Fatalf("ConsumeMessage(dismiss): %v", err)
	}
	if res, _ := g.Sync(ctx, gregor1.SyncArg{Uid: uid, Ctime: 0}); len(res.Msgs) != 0 {
		t.Fatalf("Sync after dismiss = %d msgs, want 0", len(res.Msgs))
	}
	if st, _ := g.State(ctx, gregor1.StateArg{Uid: uid}); len(st.Items_) != 0 {
		t.Fatalf("State after dismiss = %d items, want 0", len(st.Items_))
	}

	// Out-of-band / empty messages are accepted without error and persist nothing.
	if err := g.ConsumeMessage(ctx, gregor1.Message{Oobm_: &gregor1.OutOfBandMessage{}}); err != nil {
		t.Fatalf("ConsumeMessage(oobm): %v", err)
	}
}
