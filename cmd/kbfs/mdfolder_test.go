// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"testing"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// TestMDFolderIDFromBlock verifies mdFolderID decodes the real TLF ID out of a
// signed MD block (so PutMetadata coheres with GetMetadata), and falls back to
// the block-hash key for blocks that don't deserialize.
func TestMDFolderIDFromBlock(t *testing.T) {
	m := newMDServer(NewMDStore(), NewKeyHalfStore())

	// Fallback: a block that doesn't deserialize uses the hash key.
	garbage := keybase1.PutMetadataArg{MdBlock: keybase1.MDBlock{Version: 2, Block: []byte("not-a-real-md-block")}}
	if got, want := m.mdFolderID(garbage), folderIDFromArg(garbage); got != want {
		t.Fatalf("garbage block: mdFolderID=%q, want fallback %q", got, want)
	}

	// Decode path: a real signed MD block yields the real TlfID.
	tlfID := tlf.FakeID(1, tlf.Private)
	uid := keybase1.MakeTestUID(1).AsUserOrTeam()
	handle, err := tlf.MakeHandle([]keybase1.UserOrTeamID{uid}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("MakeHandle: %v", err)
	}
	rmd, err := kbfsmd.MakeInitialRootMetadataV2(tlfID, handle)
	if err != nil {
		t.Fatalf("MakeInitialRootMetadataV2: %v", err)
	}
	codec := kbfscodec.NewMsgpack()
	rmds := kbfsmd.RootMetadataSigned{MD: rmd}
	buf, err := codec.Encode(&rmds)
	if err != nil {
		t.Fatalf("encode RootMetadataSigned: %v", err)
	}
	arg := keybase1.PutMetadataArg{MdBlock: keybase1.MDBlock{Version: int(rmd.Version()), Block: buf}}
	if got := m.mdFolderID(arg); got != tlfID.String() {
		t.Fatalf("real block: mdFolderID=%q, want TlfID %q", got, tlfID.String())
	}
}
