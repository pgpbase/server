// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

// TestSealTeamBox_RoundTrips builds a team box for a synthetic recipient,
// then decrypts it the same way teams/box.go::Open does (NaCl box.Open with
// the recipient's private key and the sender pubkey parsed from sender_kid).
// The plaintext must equal the deterministic PTK seed for the team.
func TestSealTeamBox_RoundTrips(t *testing.T) {
	const teamID = "5e1f0000000000000000000000000024"

	// Synthetic recipient with a known (priv, pub) pair so we can decrypt.
	var recipPriv [32]byte
	for i := range recipPriv {
		recipPriv[i] = byte(i + 1)
	}
	recipPriv[0] &= 248
	recipPriv[31] &= 127
	recipPriv[31] |= 64
	var recipPub [32]byte
	curve25519ScalarBaseMult(&recipPub, &recipPriv)

	boxJSON, err := sealTeamBox(teamID, recipPub, 3)
	if err != nil {
		t.Fatalf("sealTeamBox: %v", err)
	}

	nonceB64, _ := boxJSON["nonce"].(string)
	ctextB64, _ := boxJSON["ctext"].(string)
	senderKIDHex, _ := boxJSON["sender_kid"].(string)
	if boxJSON["generation"].(int) != 1 {
		t.Fatalf("generation = %v, want 1", boxJSON["generation"])
	}
	if boxJSON["per_user_key_seqno"].(int) != 3 {
		t.Fatalf("per_user_key_seqno = %v, want 3", boxJSON["per_user_key_seqno"])
	}

	nonceBytes, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil || len(nonceBytes) != 24 {
		t.Fatalf("nonce decode: err=%v len=%d", err, len(nonceBytes))
	}
	ctext, err := base64.StdEncoding.DecodeString(ctextB64)
	if err != nil {
		t.Fatalf("ctext decode: %v", err)
	}
	// 32B plaintext + 16B Poly1305 tag = 48B
	if len(ctext) != 48 {
		t.Fatalf("ctext length = %d, want 48", len(ctext))
	}

	// sender_kid is hex of [0x01 0x21 32B 0x0a]
	senderKIDBytes, err := hex.DecodeString(senderKIDHex)
	if err != nil || len(senderKIDBytes) != 35 {
		t.Fatalf("sender_kid hex: err=%v len=%d", err, len(senderKIDBytes))
	}
	if senderKIDBytes[0] != 0x01 || senderKIDBytes[1] != 0x21 || senderKIDBytes[34] != 0x0a {
		t.Fatalf("sender_kid prefix/suffix wrong: %x", senderKIDBytes)
	}
	var senderPub [32]byte
	copy(senderPub[:], senderKIDBytes[2:34])

	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, ok := box.Open(nil, ctext, &nonce, &senderPub, &recipPriv)
	if !ok {
		t.Fatalf("box.Open returned !ok")
	}
	wantSeed := teamPerTeamKeySeed(teamID)
	if !bytes.Equal(plaintext, wantSeed[:]) {
		t.Fatalf("plaintext mismatch\n  got:  %x\n  want: %x", plaintext, wantSeed[:])
	}
}

// TestTeamReaderKeyMasks_RequiredAppsCovered asserts every application that
// teams/loader2.go::checkReaderKeyMaskCoverage requires for a generation-1
// implicit team is present in the returned masks, and each mask is a 32-byte
// base64 payload.
func TestTeamReaderKeyMasks_RequiredAppsCovered(t *testing.T) {
	const teamID = "5e1f0000000000000000000000000024"
	masks := teamReaderKeyMasks(teamID, 1)

	required := map[int]bool{
		teamApplicationKBFS:              false,
		teamApplicationCHAT:              false,
		teamApplicationSALTPACK:          false,
		teamApplicationGITMetadata:       false,
		teamApplicationSeitanInviteToken: false,
	}
	for _, m := range masks {
		app := m["application"].(int)
		if _, ok := required[app]; ok {
			required[app] = true
		}
		if m["generation"].(int) != 1 {
			t.Fatalf("mask app=%d generation=%v, want 1", app, m["generation"])
		}
		mb64, _ := m["mask"].(string)
		mb, err := base64.StdEncoding.DecodeString(mb64)
		if err != nil || len(mb) != 32 {
			t.Fatalf("mask app=%d decode: err=%v len=%d", app, err, len(mb))
		}
	}
	for app, present := range required {
		if !present {
			t.Fatalf("required app %d missing from reader_key_masks", app)
		}
	}
}

// TestTeamReaderKeyMasks_CoversAllGensUpToMax asserts that asking for
// maxGen=N produces one mask per (app, gen) pair for gen ∈ [1, N], with
// distinct base64 mask payloads across generations (so the daemon doesn't
// short-circuit on duplicated key material). The PTK rotation flow during
// `team remove-member` lands a per_team_key with generation=2, and the
// daemon's loader2 then requires reader_key_masks at gen=2 for every
// required app — without this coverage the load fails with
// MissingReaderKeyMaskError.
func TestTeamReaderKeyMasks_CoversAllGensUpToMax(t *testing.T) {
	const teamID = "5e1f0000000000000000000000000024"
	masks := teamReaderKeyMasks(teamID, 3)
	requiredApps := []int{
		teamApplicationKBFS,
		teamApplicationCHAT,
		teamApplicationSALTPACK,
		teamApplicationGITMetadata,
		teamApplicationSeitanInviteToken,
	}
	seen := map[[2]int]string{}
	for _, m := range masks {
		key := [2]int{m["application"].(int), m["generation"].(int)}
		seen[key] = m["mask"].(string)
	}
	for _, app := range requiredApps {
		for gen := 1; gen <= 3; gen++ {
			if _, ok := seen[[2]int{app, gen}]; !ok {
				t.Fatalf("missing reader_key_mask for (app=%d, gen=%d)", app, gen)
			}
		}
	}
	for _, app := range requiredApps {
		m1 := seen[[2]int{app, 1}]
		m2 := seen[[2]int{app, 2}]
		m3 := seen[[2]int{app, 3}]
		if m1 == m2 || m2 == m3 || m1 == m3 {
			t.Fatalf("masks for app=%d should differ across generations: gen1=%s gen2=%s gen3=%s",
				app, m1, m2, m3)
		}
	}
}

// TestTeamReaderKeyMasks_MaxGenClampedToOne asserts that an unknown team
// (where MaxTeamPTKGeneration returns 0) still gets the seeded gen=1 row
// — `teamReaderKeyMasks(teamID, 0)` matches the legacy single-gen behavior
// for tests + the seeded-team smoke path.
func TestTeamReaderKeyMasks_MaxGenClampedToOne(t *testing.T) {
	const teamID = "5e1f0000000000000000000000000024"
	masks := teamReaderKeyMasks(teamID, 0)
	if len(masks) != 6 {
		t.Fatalf("expected 6 masks (one per required app) for maxGen=0; got %d", len(masks))
	}
	for _, m := range masks {
		if m["generation"].(int) != 1 {
			t.Fatalf("mask should be at gen=1 when maxGen clamped; got gen=%v", m["generation"])
		}
	}
}
