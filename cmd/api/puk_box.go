// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	codec "github.com/keybase/go-codec/codec"
	"golang.org/x/crypto/nacl/box"
)

// Server side of `key/fetch_per_user_key_secrets`. The daemon's
// PerUserKeyring#sync calls this endpoint with `generation=N&device_id=…`
// and decodes the response as `perUserKeySyncResp{Box, Prevs, Status}`
// (libkb/per_user_key.go:529). For our seeded users we only have
// generation 1 and no prevs, so the response is a single Box plus an
// empty Prevs.
//
// `Box` is a `keybase1.PerUserKeyBox` (protocol/keybase1/kex2provisionee2.go:26):
//
//	{
//	  "generation":   <PerUserKeyGeneration, int>,
//	  "box":          "<base64 armored kbcrypto encryption packet>",
//	  "receiver_kid": "<KID hex of the device DH key the daemon decrypts with>"
//	}
//
// The "armored kbcrypto encryption packet" is upstream's standard wire
// format for an asymmetrically-encrypted blob: a msgpack-encoded
// `keybasePacket{Body, Hash, Tag, Version}` with Body =
// `NaclEncryptionInfo{Ciphertext, EncryptionType, Nonce, Receiver, Sender}`,
// then base64-StdEncoded. See kbcrypto/kbpackets.go:174 and
// libkb/naclwrap.go:21.

// kbPacketHash mirrors kbcrypto.keybasePacketHash. Field order matches
// upstream so codec's struct→map iteration produces the same msgpack bytes
// the daemon's FishyMsgpackError check expects when it re-encodes after
// decode (kbcrypto/kbpackets.go:143-146).
type kbPacketHash struct {
	Type  int    `codec:"type"`
	Value []byte `codec:"value"`
}

// kbPacket mirrors kbcrypto.keybasePacket. Field order matches upstream.
type kbPacket struct {
	Body    interface{}   `codec:"body"`
	Hash    *kbPacketHash `codec:"hash,omitempty"`
	Tag     uint          `codec:"tag"`
	Version int           `codec:"version"`
}

// naclEncryptionInfo mirrors libkb.NaclEncryptionInfo. The 5 field tags and
// their order are load-bearing (see FishyMsgpackError check above).
type naclEncryptionInfo struct {
	Ciphertext     []byte `codec:"ciphertext"`
	EncryptionType int    `codec:"enc_type"` // kbcrypto.AlgoType (int); KIDNaclDH = 0x21
	Nonce          []byte `codec:"nonce"`
	Receiver       []byte `codec:"receiver_key"` // raw KID bytes (35-byte NaclDH KID)
	Sender         []byte `codec:"sender_key"`
}

const (
	kbCryptoAlgoKIDNaclDH = 0x21 // kbcrypto/algotype.go:17
	kbCryptoPacketV1      = 1    // kbcrypto/kbpackets.go:21
	kbCryptoTagEncryption = 515  // kbcrypto/kbpackets.go:32
	kbCryptoSHA256Code    = 8    // kbcrypto/kbpackets.go:167
)

// encodeArmoredPacket emits the base64-StdEncoded msgpack `keybasePacket`
// wrapping a NaclEncryptionInfo body. Matches kbcrypto.EncodePacketToArmoredString
// (kbpackets.go:76) → newKeybasePacket(body, doHash=true) → armoredEncode.
//
// The hash is sha256 of the packet bytes computed with hash.Value cleared
// to []byte{} (kbcrypto/kbpackets.go:207-217). We do that here by encoding
// twice: first with an empty hash to derive the digest, then with the
// digest set.
func encodeArmoredPacket(body naclEncryptionInfo) (string, error) {
	mh := codecHandle()

	// Pass 1: encode with hash.Value = empty so we can sha256 it.
	pkt := kbPacket{
		Body:    &body,
		Hash:    &kbPacketHash{Type: kbCryptoSHA256Code, Value: []byte{}},
		Tag:     kbCryptoTagEncryption,
		Version: kbCryptoPacketV1,
	}
	var emptyHashEncoded []byte
	if err := codec.NewEncoderBytes(&emptyHashEncoded, mh).Encode(&pkt); err != nil {
		return "", fmt.Errorf("encode for hash: %w", err)
	}
	digest := sha256.Sum256(emptyHashEncoded)
	pkt.Hash.Value = digest[:]

	// Pass 2: re-encode with the real hash.
	var final []byte
	if err := codec.NewEncoderBytes(&final, mh).Encode(&pkt); err != nil {
		return "", fmt.Errorf("encode final: %w", err)
	}
	return base64.StdEncoding.EncodeToString(final), nil
}

// sealPerUserKeyBox builds the `box` field of a `PerUserKeyBox` JSON object:
// the user's 32-byte PUK master seed sealed under (recipientPub,
// senderPriv) and wrapped in an armored kbcrypto encryption packet.
//
// sender_kid MUST be a KID the daemon trusts as a device encryption key
// (perUserKeyChecker.allowedEncryptingKIDs), or importPerUserKeyBox fails
// with "unexpected encrypting kid". For oneshot-mode logins we use the
// paper-key DH KID for BOTH sender and receiver — NaCl box.Seal works
// fine with sender_priv == receiver_priv (shared secret degenerates to
// scalarMult(priv, scalarBaseMult(priv)), still a valid X25519 point),
// and the paper-key DH is the only device encryption KID the daemon
// recognizes for our seeded users (delegated via the SubkeyLinkV1 at
// seqno=4).
func sealPerUserKeyBox(seed [32]byte, senderPriv [32]byte, senderKIDHex string, recipientPub [32]byte, recipientKIDHex string) (string, error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	ctext := box.Seal(nil, seed[:], &nonce, &recipientPub, &senderPriv)

	recipientKIDBytes, err := hex.DecodeString(recipientKIDHex)
	if err != nil {
		return "", fmt.Errorf("recipient KID hex: %w", err)
	}
	senderKIDBytes, err := hex.DecodeString(senderKIDHex)
	if err != nil {
		return "", fmt.Errorf("sender KID hex: %w", err)
	}

	return encodeArmoredPacket(naclEncryptionInfo{
		Ciphertext:     ctext,
		EncryptionType: kbCryptoAlgoKIDNaclDH,
		Nonce:          nonce[:],
		Receiver:       recipientKIDBytes,
		Sender:         senderKIDBytes,
	})
}

// buildPerUserKeyBoxResponse builds the JSON payload for `key/
// fetch_per_user_key_secrets`. Targets the requesting user's paper-key
// DH KID as both the receiver and sender of the box (the only device
// encryption KID our seeded chain delegates), and ships their PUK
// master seed as plaintext.
func buildPerUserKeyBoxResponse(username, paperKeyPhrase string) (map[string]interface{}, error) {
	paperDHPriv, paperDHPub, paperDHKIDHex, err := PaperKeyDHPrivateAndKID(paperKeyPhrase)
	if err != nil {
		return nil, fmt.Errorf("paper key DH: %w", err)
	}
	seed := userPUKMasterSeed(username)
	armored, err := sealPerUserKeyBox(seed, paperDHPriv, paperDHKIDHex, paperDHPub, paperDHKIDHex)
	if err != nil {
		return nil, fmt.Errorf("seal PUK box: %w", err)
	}
	return map[string]interface{}{
		"box": map[string]interface{}{
			"generation":   1,
			"box":          armored,
			"receiver_kid": paperDHKIDHex,
		},
		"prevs": []interface{}{},
	}, nil
}
