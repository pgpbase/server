// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// Team-key plumbing for the team/get response. Two things land on the wire:
//
//  1. `box` — a `TeamBox` (libkb/teams/box.go), which is a NaCl box of the
//     team's 32-byte per-team-key (PTK) seed encrypted under the requesting
//     user's per-user-key (PUK) encryption pubkey, signed by an emulator-side
//     "team box sender" curve25519 keypair we mint deterministically.
//
//  2. `reader_key_masks` — one 32-byte mask per (application, generation) the
//     daemon's `checkReaderKeyMaskCoverage` requires. Implicit teams must
//     cover KBFS(1), CHAT(2), SALTPACK(3), GIT_METADATA(4), and
//     SEITAN_INVITE_TOKEN(5). STELLAR_RELAY(6) and KVSTORE(7) are explicitly
//     skipped by the upstream coverage check.
//
// Everything is deterministic from the team_id (PTK seed, sender keypair,
// masks). The receiver PUK varies per session, so the box is built fresh per
// team/get response. Generation is hardcoded to 1 — we only seed gen-1 teams.

const teamPTKGeneration = 1

// teamPerTeamKeySeed returns the deterministic 32-byte PTK seed for a team.
// Real Keybase derives subkeys (signing, encryption, app masks) from this
// seed; the daemon walks the same derivation locally after Open.
func teamPerTeamKeySeed(teamID string) [32]byte {
	return sha256.Sum256([]byte("keybase-server emulator team ptk v1:" + teamID))
}

// teamBoxSenderKeyPair returns the deterministic curve25519 keypair the
// emulator uses to sign team boxes. The KID layout is the NaclDH form:
//
//	[0x01 = KeybaseKIDV1, 0x21 = KIDNaclDH, 32-byte pub, 0x0a = IDSuffixKID]
//
// On the daemon side, kbcrypto.ImportKeypairFromKID parses this back into a
// NaclDHKeyPair and uses the embedded pub for the NaCl box.Open shared
// secret.
func teamBoxSenderKeyPair(teamID string) (priv, pub [32]byte, kidHex string) {
	seed := sha256.Sum256([]byte("keybase-server emulator team box sender v1:" + teamID))
	priv = seed
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	curve25519ScalarBaseMult(&pub, &priv)
	kid := []byte{0x01, 0x21}
	kid = append(kid, pub[:]...)
	kid = append(kid, 0x0a)
	kidHex = hex.EncodeToString(kid)
	return priv, pub, kidHex
}

// sealTeamBox builds the TeamBox JSON for the recipient user. recipientPub is
// the recipient's PUK encryption pubkey (curve25519, 32 bytes); pukSeqno is
// the seqno of the recipient's per_user_key link in their sigchain (1-based
// link position — the daemon maps that to a PUK generation via UPAK).
//
// Wire shape mirrors libkb/teams/box.go::TeamBox:
//
//	{nonce: base64 24B, sender_kid: hex35, generation: 1,
//	 ctext: base64 48B (32-byte plaintext + 16-byte Poly1305 tag),
//	 per_user_key_seqno: <int>}
func sealTeamBox(teamID string, recipientPub [32]byte, pukSeqno int) (map[string]interface{}, error) {
	seed := teamPerTeamKeySeed(teamID)
	senderPriv, _, senderKIDHex := teamBoxSenderKeyPair(teamID)

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}

	ctext := box.Seal(nil, seed[:], &nonce, &recipientPub, &senderPriv)
	return map[string]interface{}{
		"nonce":              base64.StdEncoding.EncodeToString(nonce[:]),
		"sender_kid":         senderKIDHex,
		"generation":         teamPTKGeneration,
		"ctext":              base64.StdEncoding.EncodeToString(ctext),
		"per_user_key_seqno": pukSeqno,
	}, nil
}

// teamApplication enum values mirror keybase1.TeamApplication (protocol/
// keybase1/teams.go:57). Listed here so the imports above stay self-contained
// — we don't depend on the upstream protocol package in the emulator.
const (
	teamApplicationKBFS              = 1
	teamApplicationCHAT              = 2
	teamApplicationSALTPACK          = 3
	teamApplicationGITMetadata       = 4
	teamApplicationSeitanInviteToken = 5
	teamApplicationKVStore           = 7
)

// teamReaderKeyMasks returns one 32-byte mask per (app, generation) pair
// the daemon's coverage check requires, for every generation from 1 to maxGen
// inclusive. Masks are deterministic from (team_id, app, gen) so
// snapshot/restore is trivially consistent. The daemon only verifies masks
// are present at this point in the load path — they don't get used for any
// signing/auth until later chat traffic; if a future wall needs
// cryptographically meaningful masks, swap the derivation here.
//
// maxGen is clamped to 1 so callers that don't know the gen yet still get
// the seeded gen-1 row. Callers with a live SigchainStore should pass
// sigchain.MaxTeamPTKGeneration(teamID) so post-rotation gens are covered
// (remove-member forces a rotation; loader2 then bails with
// "missing reader key mask for gen:N app:KBFS" if we only ship gen=1).
func teamReaderKeyMasks(teamID string, maxGen int) []map[string]interface{} {
	if maxGen < 1 {
		maxGen = 1
	}
	apps := []int{
		teamApplicationKBFS,
		teamApplicationCHAT,
		teamApplicationSALTPACK,
		teamApplicationGITMetadata,
		teamApplicationSeitanInviteToken,
		teamApplicationKVStore,
	}
	out := make([]map[string]interface{}, 0, len(apps)*maxGen)
	for gen := 1; gen <= maxGen; gen++ {
		for _, app := range apps {
			mask := sha256.Sum256([]byte(fmt.Sprintf(
				"keybase-server emulator rkm v1:%s:app=%d:gen=%d", teamID, app, gen)))
			out = append(out, map[string]interface{}{
				"application": app,
				"generation":  gen,
				"mask":        base64.StdEncoding.EncodeToString(mask[:]),
			})
		}
	}
	return out
}

// userPerUserKeyLinkSeqno is the 1-based seqno of the user's per_user_key
// link in their sigchain — which the daemon maps to PUK generation via the
// UPAK PerUserKeys slice. Our seeded users post (eldest=1, sibkey=2,
// per_user_key=3), so this is a stable 3 for now; if the seeding shape
// changes, walk SigchainStore.UserLinks(uid) and find the per_user_key one.
const userPerUserKeyLinkSeqno = 3
