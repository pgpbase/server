// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"sync"
	"testing"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

type fakeMDUpdateClient struct {
	mu  sync.Mutex
	got []keybase1.MetadataUpdateArg
}

func (f *fakeMDUpdateClient) MetadataUpdate(_ context.Context, arg keybase1.MetadataUpdateArg) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, arg)
	return nil
}

func (f *fakeMDUpdateClient) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

// TestMDBrokerBroadcast verifies the broker fans a folder's revision out only to
// the connections registered for that folder, and stops after unregister.
func TestMDBrokerBroadcast(t *testing.T) {
	b := NewMDBroker()
	c1, c2 := &fakeMDUpdateClient{}, &fakeMDUpdateClient{}
	id1, id2 := b.Register(c1), b.Register(c2)
	b.Subscribe(id1, "tlfA")
	b.Subscribe(id2, "tlfB")

	b.Broadcast("tlfA", 5)
	if c1.count() != 1 || c1.got[0].FolderID != "tlfA" || c1.got[0].Revision != 5 {
		t.Fatalf("c1 got %+v, want one tlfA rev 5", c1.got)
	}
	if c2.count() != 0 {
		t.Fatalf("c2 got %+v, want none", c2.got)
	}

	b.Broadcast("tlfNobody", 1) // no subscribers → no-op
	if c1.count() != 1 || c2.count() != 0 {
		t.Fatalf("unsubscribed broadcast leaked: c1=%d c2=%d", c1.count(), c2.count())
	}

	b.Unregister(id1)
	b.Broadcast("tlfA", 6)
	if c1.count() != 1 {
		t.Fatalf("c1 received after unregister: %+v", c1.got)
	}
}

// TestPutMetadataBroadcasts verifies PutMetadata pushes a MetadataUpdate to a
// daemon registered for that folder — the end-to-end registerForUpdates path.
func TestPutMetadataBroadcasts(t *testing.T) {
	broker := NewMDBroker()
	fake := &fakeMDUpdateClient{}
	subID := broker.Register(fake)

	// Build a real signed MD block for a TLF and subscribe the fake to it.
	tlfID := tlf.FakeID(2, tlf.Private)
	uid := keybase1.MakeTestUID(2).AsUserOrTeam()
	handle, err := tlf.MakeHandle([]keybase1.UserOrTeamID{uid}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("MakeHandle: %v", err)
	}
	rmd, err := kbfsmd.MakeInitialRootMetadataV2(tlfID, handle)
	if err != nil {
		t.Fatalf("MakeInitialRootMetadataV2: %v", err)
	}
	buf, err := kbfscodec.NewMsgpack().Encode(&kbfsmd.RootMetadataSigned{MD: rmd})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	broker.Subscribe(subID, tlfID.String())

	// A PutMetadata from any connection wired to the broker fans out.
	m := newMDServerWithBroker(NewMDStore(), NewKeyHalfStore(), broker, 999 /*some other conn*/)
	if err := m.PutMetadata(context.Background(), keybase1.PutMetadataArg{
		MdBlock: keybase1.MDBlock{Version: int(rmd.Version()), Block: buf},
	}); err != nil {
		t.Fatalf("PutMetadata: %v", err)
	}
	if fake.count() != 1 {
		t.Fatalf("subscriber received %d updates, want 1", fake.count())
	}
	if fake.got[0].FolderID != tlfID.String() {
		t.Fatalf("update folder=%s, want %s", fake.got[0].FolderID, tlfID.String())
	}
}
