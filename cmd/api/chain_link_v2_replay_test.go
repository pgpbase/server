// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/keybase/client/go/kbcrypto"
	codec "github.com/keybase/go-codec/codec"
)

// TestReplayV2Link_TeamRootByteExact pins the on-wire msgpack output of
// ReplayV2Link byte-for-byte against a hand-derived expectation for a
// genesis (prev=nil) team.root link. It guards parity with upstream
// libkb.OuterLinkV2.EncodePartial(7) — if anyone retypes a field in
// outerLinkV2Partial2, the byte-level encoding shifts and link_id
// derived from sha256(outer) diverges from the daemon's recomputation.
//
// The 7-element fixarray layout for team.root, seqno=1, seq_type=3:
//
//	0x97                                 // fixarray, 7 fields
//	0x02                                 // Version = 2  (positive fixint)
//	0x01                                 // Seqno   = 1  (positive fixint)
//	0xc0                                 // Prev    = nil
//	0xc4 0x20 <sha256(sig_inner) 32B>    // Curr    = bin8 length 32
//	0x21                                 // LinkType = 33 (team.root, positive fixint)
//	0x03                                 // SeqType  = 3  (positive fixint)
//	0xc2                                 // IgnoreIfUnsupported = false
//
// Total: 41 bytes. sha256(those bytes) hex-encoded is the link_id.
func TestReplayV2Link_TeamRootByteExact(t *testing.T) {
	sigInner := `{"body":{"type":"team.root"},"prev":null,"seqno":1}`
	link := &SigchainLink{
		SigInner: sigInner,
		Type:     "team.root",
		Version:  2,
		SeqType:  3,
	}

	curr := sha256.Sum256([]byte(sigInner))

	expectedOuter := make([]byte, 0, 41)
	expectedOuter = append(expectedOuter, 0x97)       // fixarray 7
	expectedOuter = append(expectedOuter, 0x02)       // Version = 2
	expectedOuter = append(expectedOuter, 0x01)       // Seqno   = 1
	expectedOuter = append(expectedOuter, 0xc0)       // Prev    = nil
	expectedOuter = append(expectedOuter, 0xc4, 0x20) // Curr    = bin8 length 32
	expectedOuter = append(expectedOuter, curr[:]...) // 32 bytes
	expectedOuter = append(expectedOuter, 0x21)       // LinkType = 33
	expectedOuter = append(expectedOuter, 0x03)       // SeqType  = 3
	expectedOuter = append(expectedOuter, 0xc2)       // IgnoreIfUnsupported = false
	if len(expectedOuter) != 41 {
		t.Fatalf("hand-built outer wrong length: got %d want 41", len(expectedOuter))
	}
	expectedSum := sha256.Sum256(expectedOuter)
	expectedLinkID := hex.EncodeToString(expectedSum[:])

	si2, linkID, err := ReplayV2Link(link)
	if err != nil {
		t.Fatalf("ReplayV2Link: %v", err)
	}
	if linkID != expectedLinkID {
		t.Fatalf("link_id mismatch\n  got:  %s\n  want: %s", linkID, expectedLinkID)
	}

	// Decode si2 base64 and confirm the msgpack roundtrips back into our
	// sig2ImplodedPacket shape with NumFields == 7 and an outer whose
	// re-encoding matches the same 41-byte sequence.
	si2Bytes, err := base64.StdEncoding.DecodeString(si2)
	if err != nil {
		t.Fatalf("si2 base64 decode: %v", err)
	}
	var pkt sig2ImplodedPacket
	if err := codec.NewDecoderBytes(si2Bytes, codecHandle()).Decode(&pkt); err != nil {
		t.Fatalf("si2 msgpack decode: %v", err)
	}
	if pkt.NumFields != 7 {
		t.Fatalf("sig2Imploded NumFields = %d, want 7", pkt.NumFields)
	}
	roundtripOuter, err := msgpackEncode(pkt.OuterLink)
	if err != nil {
		t.Fatalf("re-encode decoded outer: %v", err)
	}
	if !bytes.Equal(roundtripOuter, expectedOuter) {
		t.Fatalf("decoded-then-re-encoded outer != expected\n  got:  %x\n  want: %x", roundtripOuter, expectedOuter)
	}
}

// TestReplayV2Link_TrackPropagatesRealSig validates the fix that unblocked
// Step 39 (`keybase follow`): the V2 user-chain replay must carry the real
// Ed25519 signature into its si2 packet, not a [64]byte placeholder. The
// daemon's libkb/chain_link_parse_2.go::importLinkFromServerV2Unstubbed
// re-assembles a NaclSigInfo from (kid, outerPayload, si2.Sig) and then
// ChainLink.VerifySigWithKeyFamily runs ed25519.Verify(pub, outerPayload,
// si2.Sig). A zero placeholder passes the linkID hash check (which only
// uses the outer-link bytes) but blows up sig verification with
// libkb.BadSigError — the exact wall Step 39 hit before commit "<this>".
//
// This test also pins the default seq_type for non-team user links to
// PUBLIC (1). Track is submitted by the daemon with keybase1.SeqType_PUBLIC
// at engine/track_token.go:249; emitting SEMIPRIVATE (3) would shift the
// outer-link bytes and the daemon's recomputed linkID would never match
// upak.SeqnoLinkIDs[seqno] — MerkleCheckPostedUserSig fails with "sigchain
// link not found at seqno N".
func TestReplayV2Link_TrackPropagatesRealSig(t *testing.T) {
	sigInner := `{"body":{"type":"track","version":2},"prev":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","seqno":5}`

	// Mint an ed25519 key + sig over a fixed payload (the bytes don't have
	// to match the outer-link; we only care that ReplayV2Link extracts the
	// 64-byte Sig from the NaclSigInfo packet and embeds it in si2.Sig).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	probe := []byte("probe-bytes-for-sig-extraction")
	rawSig := ed25519.Sign(priv, probe)
	var naclSig kbcrypto.NaclSignature
	copy(naclSig[:], rawSig)
	var naclPub kbcrypto.NaclSigningKeyPublic
	copy(naclPub[:], pub)

	sigInfo := kbcrypto.NaclSigInfo{
		Kid:      naclPub.GetBinaryKID(),
		Payload:  probe,
		Sig:      naclSig,
		SigType:  kbcrypto.SigKbEddsa,
		HashType: kbcrypto.HashPGPSha512,
		Detached: true,
		Version:  0,
	}
	encoded, err := kbcrypto.EncodePacketToBytes(&sigInfo)
	if err != nil {
		t.Fatalf("EncodePacketToBytes: %v", err)
	}
	encodedB64 := base64.StdEncoding.EncodeToString(encoded)

	link := &SigchainLink{
		SigInner: sigInner,
		Type:     "track",
		Version:  2,
		Sig:      encodedB64,
	}

	si2, linkID, err := ReplayV2Link(link)
	if err != nil {
		t.Fatalf("ReplayV2Link: %v", err)
	}
	if linkID == "" {
		t.Fatal("ReplayV2Link returned empty linkID")
	}

	si2Bytes, err := base64.StdEncoding.DecodeString(si2)
	if err != nil {
		t.Fatalf("si2 base64 decode: %v", err)
	}
	var pkt sig2ImplodedPacket
	if err := codec.NewDecoderBytes(si2Bytes, codecHandle()).Decode(&pkt); err != nil {
		t.Fatalf("si2 msgpack decode: %v", err)
	}
	if pkt.NumFields != 7 {
		t.Fatalf("sig2Imploded NumFields = %d, want 7", pkt.NumFields)
	}
	// Sig propagation: must equal the NaclSignature we put in the NaclSigInfo
	// packet (NOT the [64]byte zero placeholder).
	if !bytes.Equal(pkt.Sig[:], naclSig[:]) {
		t.Fatalf("si2.Sig mismatch — placeholder regression?\n  got:  %x\n  want: %x", pkt.Sig[:], naclSig[:])
	}
	// SeqType for a user-chain V2 link must be PUBLIC (1), not team's
	// SEMIPRIVATE (3). See engine/track_token.go:249, kbsig.go:1241,
	// chain_link_parse_2.go::fixupSeqType. SeqType is in the outer-link
	// bytes so wrong values cascade into linkID mismatches.
	if pkt.OuterLink.SeqType != 1 {
		t.Fatalf("user-chain V2 track SeqType = %d, want 1 (PUBLIC)", pkt.OuterLink.SeqType)
	}
}

// TestReplayV2Link_IgnoreIfUnsupportedFromInner pins that
// outer.IgnoreIfUnsupported is derived from sig_inner.ignore_if_unsupported
// rather than hardcoded false. wot.vouch / wot.react both pass
// libkb.SigIgnoreIfUnsupported(true) to MakeSig (see kbsig.go:705/738),
// and that same true flag is also embedded in the inner JSON at
// kbsig.go:479-484. IgnoreIfUnsupported is in the OuterLinkV2Partial2's
// msgpack encoding pre-sha256, so hardcoding false would produce wrong
// linkIDs for wot links — even though SeqType and link-type are right.
func TestReplayV2Link_IgnoreIfUnsupportedFromInner(t *testing.T) {
	cases := []struct {
		name     string
		sigInner string
		want     bool
	}{
		{
			name:     "absent (false default)",
			sigInner: `{"body":{"type":"track","version":2},"prev":null,"seqno":5}`,
			want:     false,
		},
		{
			name:     "explicit true",
			sigInner: `{"body":{"type":"wot.vouch","version":2},"ignore_if_unsupported":true,"prev":null,"seqno":5}`,
			want:     true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link := &SigchainLink{
				SigInner: tc.sigInner,
				Type:     "track",
				Version:  2,
			}
			si2, _, err := ReplayV2Link(link)
			if err != nil {
				t.Fatalf("ReplayV2Link: %v", err)
			}
			si2Bytes, err := base64.StdEncoding.DecodeString(si2)
			if err != nil {
				t.Fatalf("si2 base64 decode: %v", err)
			}
			var pkt sig2ImplodedPacket
			if err := codec.NewDecoderBytes(si2Bytes, codecHandle()).Decode(&pkt); err != nil {
				t.Fatalf("si2 msgpack decode: %v", err)
			}
			if pkt.OuterLink.IgnoreIfUnsupported != tc.want {
				t.Fatalf("IgnoreIfUnsupported = %v, want %v", pkt.OuterLink.IgnoreIfUnsupported, tc.want)
			}
		})
	}
}
