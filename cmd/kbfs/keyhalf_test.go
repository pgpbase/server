// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// TestKeyHalfRoundTrip verifies the metadata key-server RPCs store and return a
// server half keyed by the SAME wire KeyHalfID the daemon computes. The test
// mirrors mdserver_remote.go: it encodes a TLFCryptKeyServerHalf into the
// KeyHalf the daemon would post, then computes the getKey KeyHalfID the daemon
// would send (codec-encoded MakeTLFCryptKeyServerHalfID) and asserts the put
// is retrievable under it, then deleted.
func TestKeyHalfRoundTrip(t *testing.T) {
	md := newMDServer(NewMDStore(), NewKeyHalfStore())
	ctx := context.Background()
	codec := kbfscodec.NewMsgpack()

	// A 32-byte server half, encoded as the daemon would post it.
	var raw [32]byte
	copy(raw[:], []byte("kbfs-server-half-0xCAFE"))
	serverHalf := kbfscrypto.MakeTLFCryptKeyServerHalf(raw)
	encHalf, err := codec.Encode(serverHalf)
	if err != nil {
		t.Fatalf("encode serverHalf: %v", err)
	}

	uid := keybase1.UID("2bd806c97f0e00af1a1fc3328fa76319")
	kid := keybase1.KID("0121" + strings.Repeat("ab", 32) + "0a")

	// PutKeys exactly as PutTLFCryptKeyServerHalves would.
	if err := md.PutKeys(ctx, keybase1.PutKeysArg{
		KeyHalves: []keybase1.KeyHalf{{User: uid, DeviceKID: kid, Key: encHalf}},
	}); err != nil {
		t.Fatalf("PutKeys: %v", err)
	}
	if n := md.keys.Count(); n != 1 {
		t.Fatalf("store count after PutKeys = %d, want 1", n)
	}

	// Compute the getKey KeyHalfID the daemon would send.
	id, err := kbfscrypto.MakeTLFCryptKeyServerHalfID(
		uid, kbfscrypto.MakeCryptPublicKey(kid), serverHalf)
	if err != nil {
		t.Fatalf("MakeTLFCryptKeyServerHalfID: %v", err)
	}
	idBytes, err := codec.Encode(id)
	if err != nil {
		t.Fatalf("encode id: %v", err)
	}

	// GetKey returns the stored half verbatim (daemon decodes it back).
	got, err := md.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: idBytes, DeviceKID: kid.String()})
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	if hex.EncodeToString(got) != hex.EncodeToString(encHalf) {
		t.Fatalf("GetKey returned %x, want %x", got, encHalf)
	}
	// And the returned bytes decode back to the original half.
	var roundTripped kbfscrypto.TLFCryptKeyServerHalf
	if err := codec.Decode(got, &roundTripped); err != nil {
		t.Fatalf("decode returned half: %v", err)
	}
	if roundTripped != serverHalf {
		t.Fatalf("round-tripped half != original")
	}

	// Unknown id falls back to the historical no-op (nil, nil), not an error.
	none, err := md.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: []byte("nope"), DeviceKID: kid.String()})
	if err != nil || none != nil {
		t.Fatalf("GetKey(unknown) = (%v, %v), want (nil, nil)", none, err)
	}

	// DeleteKey removes it; a subsequent GetKey falls back to (nil, nil).
	if err := md.DeleteKey(ctx, keybase1.DeleteKeyArg{Uid: uid, DeviceKID: kid, KeyHalfID: idBytes}); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if got, err := md.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: idBytes, DeviceKID: kid.String()}); err != nil || got != nil {
		t.Fatalf("GetKey after delete = (%v, %v), want (nil, nil)", got, err)
	}
}

// TestKeyHalfOwnerBinding: a half posted for alice's device is not released to
// another authenticated user, nor to alice asking for a different device.
func TestKeyHalfOwnerBinding(t *testing.T) {
	keys := NewKeyHalfStore()
	codec := kbfscodec.NewMsgpack()
	ctx := context.Background()
	var raw [32]byte
	copy(raw[:], []byte("owner-binding-half"))
	serverHalf := kbfscrypto.MakeTLFCryptKeyServerHalf(raw)
	encHalf, _ := codec.Encode(serverHalf)
	alice := keybase1.UID("2bd806c97f0e00af1a1fc3328fa76319")
	bob := keybase1.UID("3bd806c97f0e00af1a1fc3328fa76319")
	kid := keybase1.KID("0121" + strings.Repeat("ab", 32) + "0a")
	other := keybase1.KID("0121" + strings.Repeat("cd", 32) + "0a")

	writer := newMDServer(NewMDStore(), keys)
	writer.auth = &authSession{uid: bob} // a rekeying writer may post halves for others
	if err := writer.PutKeys(ctx, keybase1.PutKeysArg{
		KeyHalves: []keybase1.KeyHalf{{User: alice, DeviceKID: kid, Key: encHalf}},
	}); err != nil {
		t.Fatalf("PutKeys: %v", err)
	}
	id, _ := kbfscrypto.MakeTLFCryptKeyServerHalfID(alice, kbfscrypto.MakeCryptPublicKey(kid), serverHalf)
	idBytes, _ := codec.Encode(id)

	if got, err := writer.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: idBytes, DeviceKID: kid.String()}); err == nil || got != nil {
		t.Fatalf("bob fetched alice's half: got=%x err=%v", got, err)
	}
	owner := newMDServer(NewMDStore(), keys)
	owner.auth = &authSession{uid: alice}
	if got, err := owner.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: idBytes, DeviceKID: other.String()}); err == nil || got != nil {
		t.Fatalf("alice fetched the half for another device: got=%x err=%v", got, err)
	}
	if got, err := owner.GetKey(ctx, keybase1.GetKeyArg{KeyHalfID: idBytes, DeviceKID: kid.String()}); err != nil || string(got) != string(encHalf) {
		t.Fatalf("owner GetKey = %x, %v", got, err)
	}
}
