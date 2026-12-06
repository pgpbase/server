// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/keybase/client/go/kbcrypto"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/scrypt"
)

// curve25519ScalarBaseMult wraps the public-key derivation; ScalarBaseMult
// is the modern stand-in for the deprecated curve25519.ScalarBaseMult API.
func curve25519ScalarBaseMult(dst, scalar *[32]byte) {
	pub, _ := curve25519.X25519(scalar[:], curve25519.Basepoint)
	copy(dst[:], pub)
}

// Upstream paper-key derivation constants (libkb/constants.go:569-572).
// Matches what engine/paperkey_gen.go:104 does on the daemon side.
const (
	paperKeyScryptCost   = 32768
	paperKeyScryptR      = 8
	paperKeyScryptP      = 1
	paperKeyScryptKeylen = 128
	// PassphraseStream layout (libkb/passphrase_stream.go):
	//   pwhIndex=0   pwhLen=32   → bytes[0:32]   PWHash
	//   eddsaIndex=32 eddsaLen=32 → bytes[32:64]  EdDSASeed   ← what we want
	//   dhIndex=64   dhLen=32    → bytes[64:96]  DHSeed
	//   lksIndex=96  lksLen=32   → bytes[96:128] LksClientHalf
	paperKeyStreamEddsaStart = 32
	paperKeyStreamEddsaEnd   = 64
	paperKeyStreamDHStart    = 64
	paperKeyStreamDHEnd      = 96
)

// PaperKeyPrivateAndKID derives a paper-key device's ed25519 signing private
// key and KID from a paper-key phrase, following the same recipe the upstream
// daemon uses in engine/paperkey_gen.go::Run + PassphraseStream::EdDSASeed.
//
// This must match the daemon's derivation bit-for-bit: the integration test's
// dummy phrase produces a specific KID, the emulator must publish a sibkey
// link delegating that exact KID, and the daemon's loadKey then finds it via
// FindDeviceKey(kid).
func PaperKeyPrivateAndKID(phrase string) (ed25519.PrivateKey, string, error) {
	stream, err := paperKeyStream(phrase)
	if err != nil {
		return nil, "", err
	}
	seed := stream[paperKeyStreamEddsaStart:paperKeyStreamEddsaEnd]
	priv := ed25519.NewKeyFromSeed(seed)
	var pub kbcrypto.NaclSigningKeyPublic
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return priv, pub.GetKID().String(), nil
}

// PaperKeyDHPrivateAndKID derives a paper-key device's curve25519 (X25519)
// encryption private key + KID hex. The DH half lives at stream[64:96];
// upstream's libkb.MakeNaclDHKeyPairFromSecret feeds those 32 bytes into
// box.GenerateKey, which RFC-7748-clamps before scalarBaseMult.
//
// The KID layout is the NaclDH form: 0x01 0x21 || 32-byte pub || 0x0a.
// Receiver KID of any PUK box sealed for the paper key device.
func PaperKeyDHPrivateAndKID(phrase string) (priv, pub [32]byte, kidHex string, err error) {
	stream, sErr := paperKeyStream(phrase)
	if sErr != nil {
		err = sErr
		return
	}
	copy(priv[:], stream[paperKeyStreamDHStart:paperKeyStreamDHEnd])
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	curve25519ScalarBaseMult(&pub, &priv)
	kid := []byte{0x01, 0x21}
	kid = append(kid, pub[:]...)
	kid = append(kid, 0x0a)
	kidHex = hex.EncodeToString(kid)
	return
}

// paperKeyStream returns the 128-byte scrypt stream for a paper-key phrase.
func paperKeyStream(phrase string) ([]byte, error) {
	stream, err := scrypt.Key([]byte(phrase), nil,
		paperKeyScryptCost, paperKeyScryptR, paperKeyScryptP, paperKeyScryptKeylen)
	if err != nil {
		return nil, err
	}
	if len(stream) != paperKeyScryptKeylen {
		return nil, fmt.Errorf("scrypt returned %d bytes, expected %d", len(stream), paperKeyScryptKeylen)
	}
	return stream, nil
}

// EldestLinkV1 returns a signed V1-NaCl "eldest" sigchain link for the given
// user. The link unlocks `verifySubchain` → `InsertEldestLink` (libkb/
// sig_chain.go:939) instead of the PGP-only `InsertServerEldestKey` branch,
// so the daemon accepts a NaCl eldest_kid.
//
// V1 NaCl format (per libkb/chain_link_parse_2.go::importLinkFromServerV1NaCl):
//
//	{
//	  "payload_json": "<inner link JSON, escaped>",
//	  "si1":          "<base64 of the 64-byte ed25519 signature>",
//	  "sig_version":  1
//	}
//
// The inner payload carries body.key.{eldest_kid,host,kid,uid,username},
// body.type="eldest", body.version=1, seqno=1, prev=null, plus client + ctime
// + expire_in + tag. The daemon's getPayloadJSONFromServerLink pulls
// payload_json, parses fields, hashes it (sha512) to derive linkID, and
// verifies the signature against the kid embedded in body.key.kid.
//
// We deliberately do NOT use V2 here because V2 requires an outer-link
// imploded packet (decodeSig2Imploded + OuterLink construction). V1 NaCl is
// equivalent in trust value for our purposes (the daemon re-verifies the
// signature either way) and far simpler to synthesize.
type sigchainLinkResponse struct {
	PayloadJSON string `json:"payload_json"`
	SI1         string `json:"si1"`
	SigVersion  int    `json:"sig_version"`
}

// EldestLinkV1 builds + signs alice's (or any seeded user's) eldest link.
// Returns the link as a map suitable for inclusion in sig/get's `sigs` array.
// The second return value is the link ID (sha512 of payload, 64-byte hex)
// which subsequent links reference as `prev`.
func EldestLinkV1WithID(username, uid string, ctime int64) (map[string]interface{}, string, error) {
	link, err := EldestLinkV1(username, uid, ctime)
	if err != nil {
		return nil, "", err
	}
	linkID, _ := link["link_id"].(string)
	return link, linkID, nil
}

// SibkeyLinkV1 builds + signs a V1 NaCl sibkey link that delegates a paper-key
// (or device-like) signing KID from the user's eldest. The daemon's
// `loadKey` in engine/login_oneshot.go calls FindDeviceKey(paperKeyKID) on
// the loaded UPAK; without a sibkey link publishing this KID into
// UserPlusKeysV2.DeviceKeys, that lookup returns nil and oneshot fails with
// "No device found for paper key".
//
// The reverse_sig cycle (libkb/id_table.go::VerifyReverseSig at line 1883):
//  1. Build the link payload with body.sibkey.reverse_sig = null.
//  2. Sign the canonical-json'd payload with the NEW key (paper-key); base64
//     the resulting NaclSigInfo packet → reverse_sig string.
//  3. Patch body.sibkey.reverse_sig with that string.
//  4. The OUTER `si1` is the raw 64-byte ed25519 sig over the patched
//     payload, signed by the eldest key (since body.key.kid is the eldest).
//
// Daemon verification of step 2 then:
//
//	a. Verifies reverse_sig with the paper-key, extracting its inner payload.
//	b. Deep-copies the link's payload and sets body.sibkey.reverse_sig=null.
//	c. Canonicalizes (json unmarshal+marshal — sorts map keys alphabetically).
//	d. Asserts the bytes from (a) equal the bytes from (c).
//
// Critical detail: Go's encoding/json already sorts map keys alphabetically,
// so building the payload with map[string]interface{} (not a struct) yields
// canonical bytes that match what the daemon will produce on its side.
func SibkeyLinkV1(username, uid, paperKeyPhrase, eldestLinkID string, ctime int64) (map[string]interface{}, error) {
	eldestKID := UserEldestKID(username)
	paperPriv, paperKID, err := PaperKeyPrivateAndKID(paperKeyPhrase)
	if err != nil {
		return nil, fmt.Errorf("paper key derivation: %w", err)
	}
	// Synthesize a device record for the paper-key. id is 32-hex with the
	// "16" suffix (per Keybase: 16 = backup, 18 = regular device).
	devSeed := sha256.Sum256([]byte("paper-device-id:" + username))
	deviceID := hex.EncodeToString(devSeed[:15]) + "16"

	// Step 1: payload with reverse_sig = nil.
	payload := func(reverseSig interface{}) map[string]interface{} {
		return map[string]interface{}{
			"body": map[string]interface{}{
				"device": map[string]interface{}{
					"id":     deviceID,
					"kid":    paperKID,
					"name":   "paper key (emulator)",
					"status": 0,
					"type":   "backup",
				},
				"key": map[string]interface{}{
					"eldest_kid": eldestKID,
					"host":       "keybase.io",
					"kid":        eldestKID, // OUTER sig is by eldest
					"uid":        uid,
					"username":   username,
				},
				"sibkey": map[string]interface{}{
					"kid":         paperKID,
					"reverse_sig": reverseSig,
				},
				"type":    "sibkey",
				"version": 1,
			},
			"client": map[string]interface{}{
				"name":    "keybase-server emulator",
				"version": "0.1",
			},
			"ctime":     ctime,
			"expire_in": 504576000,
			"prev":      eldestLinkID,
			"seqno":     2,
			"tag":       "signature",
		}
	}

	innerBytes, err := json.Marshal(payload(nil))
	if err != nil {
		return nil, fmt.Errorf("sibkey inner payload marshal: %w", err)
	}

	// Step 2: paper-key signs the inner payload as a NaclSigInfo V0 (the
	// daemon expects to VerifyStringAndExtract, which decodes the same packet
	// format SignToStringV0 produces).
	var paperPubKp kbcrypto.NaclSigningKeyPublic
	copy(paperPubKp[:], paperPriv.Public().(ed25519.PublicKey))
	var paperPrivKp kbcrypto.NaclSigningKeyPrivate
	copy(paperPrivKp[:], paperPriv)
	reverseSig, _, err := paperPrivKp.SignToStringV0(innerBytes, paperPubKp)
	if err != nil {
		return nil, fmt.Errorf("paper-key reverse-sign: %w", err)
	}

	// Step 3: patch reverse_sig into the payload.
	outerBytes, err := json.Marshal(payload(reverseSig))
	if err != nil {
		return nil, fmt.Errorf("sibkey outer payload marshal: %w", err)
	}

	// Step 4: eldest signs the outer payload (raw ed25519, base64 — this is
	// the si1 imploded format).
	eldestSeed := userEldestSeed(username)
	eldestPriv := ed25519.NewKeyFromSeed(eldestSeed[:])
	rawSig := ed25519.Sign(eldestPriv, outerBytes)
	si1 := base64.StdEncoding.EncodeToString(rawSig)

	// LinkID is sha256 of the payload bytes (libkb/chain_link.go::ComputeLinkID).
	linkID := sha256.Sum256(outerBytes)

	return map[string]interface{}{
		"payload_json": string(outerBytes),
		"si1":          si1,
		"sig_version":  1,
		"kid":          eldestKID,
		"type":         "sibkey",
		"seqno":        2,
		"link_id":      hex.EncodeToString(linkID[:]),
	}, nil
}

// IntegrationPaperKeyPhrase is the dummy paper-key phrase the integration
// test passes to `oneshot --paperkey ...`. Exposed as a const so the emulator
// can pre-compute the paper-key KID and synthesize the matching sibkey link.
const IntegrationPaperKeyPhrase = "fragile breeze across silent meadow gather ember dancing whisper above hidden river twelve"

// userPUKMasterSeed returns the 32-byte PerUserKeySeed used as plaintext in
// the user's PerUserKeyBox. Deterministic per username. The daemon decrypts
// the box, recovers this seed, and runs libkb.expandPerUserKey to derive
// the per-user signing and encryption sub-keys. Our advertised PUK KIDs
// must agree with that derivation (perUserKeyChecker.checkPublic).
//
// Upstream references:
//
//	libkb/per_user_key.go:785  expandPerUserKey(seed) → sigKey, encKey
//	libkb/per_user_key.go:25-41 DeriveSigningKey / DeriveDHKey
func userPUKMasterSeed(username string) [32]byte {
	return sha256.Sum256([]byte("keybase-server emulator puk master v1:" + username))
}

// PUK sub-key derivation reasons — verbatim from libkb/constants.go:646-647.
// HMAC-SHA256(key=seed, data=reason) → 32-byte sub-key seed.
const (
	pukDeriveReasonSigning    = "Derived-User-NaCl-EdDSA-1"
	pukDeriveReasonEncryption = "Derived-User-NaCl-DH-1"
)

// deriveFromSecret mirrors libkb.DeriveFromSecret: HMAC-SHA256(seed, reason).
// Note hmac inputs are (key=seed, data=reason); DeriveSymmetricKey swaps them.
func deriveFromSecret(seed [32]byte, reason string) [32]byte {
	mac := hmac.New(sha256.New, seed[:])
	_, _ = mac.Write([]byte(reason))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// userPUKSigningPrivate derives the ed25519 signing private key from the
// user's master PUK seed via upstream's PUKSigning reason. Matches
// PerUserKeySeed.DeriveSigningKey → MakeNaclSigningKeyPairFromSecret →
// ed25519.NewKeyFromSeed.
func userPUKSigningPrivate(username string) ed25519.PrivateKey {
	seed := userPUKMasterSeed(username)
	sub := deriveFromSecret(seed, pukDeriveReasonSigning)
	return ed25519.NewKeyFromSeed(sub[:])
}

// userPUKEncryptionPrivate derives the curve25519 (X25519) private key from
// the user's master PUK seed via upstream's PUKEncryption reason. Matches
// PerUserKeySeed.DeriveDHKey → MakeNaclDHKeyPairFromSecret → box.GenerateKey
// (which RFC-7748-clamps the seed before scalarBaseMult).
func userPUKEncryptionPrivate(username string) [32]byte {
	seed := userPUKMasterSeed(username)
	sub := deriveFromSecret(seed, pukDeriveReasonEncryption)
	sub[0] &= 248
	sub[31] &= 127
	sub[31] |= 64
	return sub
}

// UserPerUserSigningKID returns the per-user signing KID (NaCl ed25519) for
// the user's per_user_key generation 1. Deterministic from the username.
func UserPerUserSigningKID(username string) string {
	priv := userPUKSigningPrivate(username)
	var pub kbcrypto.NaclSigningKeyPublic
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return pub.GetKID().String()
}

// UserPerUserEncKID returns the per-user encryption KID (NaCl curve25519) for
// the user's per_user_key generation 1.
func UserPerUserEncKID(username string) string {
	pub := perUserEncPublic(username)
	// NaclDH KID layout: 01 21 || 32-byte pub || 0a
	out := []byte{0x01, 0x21}
	out = append(out, pub[:]...)
	out = append(out, 0x0a)
	return hex.EncodeToString(out)
}

// perUserEncPublic returns the curve25519 public key for the user's PUK
// encryption keypair, deterministic from the username.
func perUserEncPublic(username string) [32]byte {
	priv := userPUKEncryptionPrivate(username)
	var pub [32]byte
	curve25519ScalarBaseMult(&pub, &priv)
	return pub
}

// SubkeyLinkV1 builds a V1 NaCl `subkey` chain link delegating a device's
// encryption (curve25519) half as a subkey of its signing half. Required
// so the daemon's KeyFamily treats the encryption KID as a device key
// with IsSibkey=false — which puts it in
// perUserKeyChecker.allowedEncryptingKIDs and lets the daemon accept a
// PerUserKeyBox sealed by that KID.
//
// Outer sig is signed by the PARENT signing key (the paper-key signing
// key for our use case), NOT by the eldest. Subkey links have NO
// reverse_sig — encryption keys can't sign. See libkb/id_table.go:868
// (SubkeyChainLink) and the default no-op libkb/id_table.go:85
// (GenericChainLink.VerifyReverseSig).
func SubkeyLinkV1(username, uid, paperKeyPhrase, prevLinkID string, seqno int, ctime int64) (map[string]interface{}, error) {
	eldestKID := UserEldestKID(username)
	paperSigPriv, paperSigKID, err := PaperKeyPrivateAndKID(paperKeyPhrase)
	if err != nil {
		return nil, fmt.Errorf("paper sig: %w", err)
	}
	_, _, paperDHKIDHex, err := PaperKeyDHPrivateAndKID(paperKeyPhrase)
	if err != nil {
		return nil, fmt.Errorf("paper DH: %w", err)
	}

	payload := map[string]interface{}{
		"body": map[string]interface{}{
			"key": map[string]interface{}{
				"eldest_kid": eldestKID,
				"host":       "keybase.io",
				"kid":        paperSigKID, // OUTER sig is by the parent signing key
				"uid":        uid,
				"username":   username,
			},
			"subkey": map[string]interface{}{
				"kid":        paperDHKIDHex,
				"parent_kid": paperSigKID,
			},
			"type":    "subkey",
			"version": 1,
		},
		"client": map[string]interface{}{
			"name":    "keybase-server emulator",
			"version": "0.1",
		},
		"ctime":     ctime,
		"expire_in": 504576000,
		"prev":      prevLinkID,
		"seqno":     seqno,
		"tag":       "signature",
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	rawSig := ed25519.Sign(paperSigPriv, payloadBytes)
	si1 := base64.StdEncoding.EncodeToString(rawSig)
	linkID := sha256.Sum256(payloadBytes)
	return map[string]interface{}{
		"payload_json": string(payloadBytes),
		"si1":          si1,
		"sig_version":  1,
		"kid":          paperSigKID,
		"type":         "subkey",
		"seqno":        seqno,
		"link_id":      hex.EncodeToString(linkID[:]),
	}, nil
}

// PerUserKeyLinkV1 builds + signs a V1 NaCl per_user_key sigchain link.
// Without this, alice has no Per User Key (PUK), and `teams/create.go`
// adds her as an INVITE instead of an OWNER when creating an implicit
// team — leading to the "team has no owners" precheck failure.
//
// Outer sig (si1) signed by the eldest (since body.key.kid = eldest_kid).
// Inner reverse_sig signed by the per-user signing key over the payload
// with body.per_user_key.reverse_sig = null. Same reverse-sig cycle as
// SibkeyLinkV1.
func PerUserKeyLinkV1(username, uid, prevLinkID string, ctime int64) (map[string]interface{}, error) {
	eldestKID := UserEldestKID(username)
	pukSigningKID := UserPerUserSigningKID(username)
	pukEncKID := UserPerUserEncKID(username)

	pukPriv := userPUKSigningPrivate(username)

	payload := func(reverseSig interface{}) map[string]interface{} {
		return map[string]interface{}{
			"body": map[string]interface{}{
				"key": map[string]interface{}{
					"eldest_kid": eldestKID,
					"host":       "keybase.io",
					"kid":        eldestKID, // outer signed by eldest
					"uid":        uid,
					"username":   username,
				},
				"per_user_key": map[string]interface{}{
					"encryption_kid": pukEncKID,
					"generation":     1,
					"reverse_sig":    reverseSig,
					"signing_kid":    pukSigningKID,
				},
				"type":    "per_user_key",
				"version": 1,
			},
			"client": map[string]interface{}{
				"name":    "keybase-server emulator",
				"version": "0.1",
			},
			"ctime":     ctime,
			"expire_in": 504576000,
			"prev":      prevLinkID,
			"seqno":     3,
			"tag":       "signature",
		}
	}

	innerBytes, err := json.Marshal(payload(nil))
	if err != nil {
		return nil, err
	}

	// reverse_sig: per-user signing key signs the inner payload.
	var pukPubKp kbcrypto.NaclSigningKeyPublic
	copy(pukPubKp[:], pukPriv.Public().(ed25519.PublicKey))
	var pukPrivKp kbcrypto.NaclSigningKeyPrivate
	copy(pukPrivKp[:], pukPriv)
	reverseSig, _, err := pukPrivKp.SignToStringV0(innerBytes, pukPubKp)
	if err != nil {
		return nil, err
	}

	outerBytes, err := json.Marshal(payload(reverseSig))
	if err != nil {
		return nil, err
	}

	eldestSeed := userEldestSeed(username)
	eldestPriv := ed25519.NewKeyFromSeed(eldestSeed[:])
	rawSig := ed25519.Sign(eldestPriv, outerBytes)
	si1 := base64.StdEncoding.EncodeToString(rawSig)

	linkID := sha256.Sum256(outerBytes)
	return map[string]interface{}{
		"payload_json": string(outerBytes),
		"si1":          si1,
		"sig_version":  1,
		"kid":          eldestKID,
		"type":         "per_user_key",
		"seqno":        3,
		"link_id":      hex.EncodeToString(linkID[:]),
	}, nil
}

// EldestLinkV1 builds + signs alice's (or any seeded user's) eldest link.
// Returns the link as a map suitable for inclusion in sig/get's `sigs` array.
func EldestLinkV1(username, uid string, ctime int64) (map[string]interface{}, error) {
	eldestKID := UserEldestKID(username)

	payload := map[string]interface{}{
		"body": map[string]interface{}{
			"key": map[string]interface{}{
				"eldest_kid": eldestKID,
				"host":       "keybase.io",
				"kid":        eldestKID,
				"uid":        uid,
				"username":   username,
			},
			"type":    "eldest",
			"version": 1,
		},
		"client": map[string]interface{}{
			"name":    "keybase-server emulator",
			"version": "0.1",
		},
		"ctime":     ctime,
		"expire_in": 504576000, // ~16 years; matches the production team.root capture
		"prev":      nil,
		"seqno":     1,
		"tag":       "signature",
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("eldest payload marshal: %w", err)
	}

	// Sign the payload bytes with the user's eldest private key (deterministic
	// from username, same derivation as UserEldestKID).
	seed := userEldestSeed(username)
	priv := ed25519.NewKeyFromSeed(seed[:])
	rawSig := ed25519.Sign(priv, payloadBytes)
	if len(rawSig) != 64 {
		return nil, fmt.Errorf("unexpected ed25519 sig length: %d", len(rawSig))
	}
	si1 := base64.StdEncoding.EncodeToString(rawSig)

	// linkID = sha512(payload_json) (sigChainPayloadJSON.Hash() — used as the
	// canonical link identifier in the chain).
	// LinkID is sha256 of the payload bytes (libkb/chain_link.go::ComputeLinkID).
	linkID := sha256.Sum256(payloadBytes)

	// The server link object the daemon reads. payload_json is the
	// JSON-encoded inner payload (a STRING, not a nested object); the daemon
	// pulls it via jsonparser.Get(packed, "payload_json"). The sig_version
	// field drives the ImportLinkFromServer dispatch.
	return map[string]interface{}{
		"payload_json": string(payloadBytes),
		"si1":          si1,
		"sig_version":  1,
		// Pass-through metadata daemons sometimes log; not consumed by the
		// V1 NaCl path but cheap to include.
		"kid":     eldestKID,
		"type":    "eldest",
		"seqno":   1,
		"link_id": hex.EncodeToString(linkID[:]),
	}, nil
}
