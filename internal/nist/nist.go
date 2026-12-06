// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package nist parses Keybase Non-Interactive Session Tokens (NISTs) — the
// base64-msgpack blob the daemon attaches to X-Keybase-Session for oneshot-
// mode authentication. Both the api server and the chat server need to
// recover the caller's UID from the same wire format, so this lives in a
// shared package.
//
// Wire format (from keybase.io/docs/api/1.0/nist and libkb/nist.go:233-262):
//
//	long_token = base64.StdEncoding ( msgpack( [
//	  34,                  // sessionVersion: nistVersion
//	  1,                   // nistMode: signature (mode 2 = short hash form)
//	  sig,                 // ed25519 signature over the full 9-elem payload
//	  payload_short = [    // toarray, 6 elements:
//	    uid, device_id, generated, lifetime, session_id, old_nist_hash
//	  ],
//	] ) )
//
// The full signature payload is reconstructed server-side from
// payload_short + (host, kid) imputed by the server; Verify does that.
// ParseUID only extracts the UID and must not be used to authenticate.
//
// Short-form NISTs (mode = 2) ship only `SHA256(long_token)[0:19]`. They
// only kick in after the server replies with X-Keybase-Auth-NIST: ack —
// which our emulators do not. We deliberately don't parse the short form
// here; if you see a mode=2 token in the wild, the bug is on the server
// side (sending an unsolicited ack), not the parser.
package nist

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/keybase/client/go/kbcrypto"
	codec "github.com/keybase/go-codec/codec"
)

// sig mirrors libkb/nist.go::nistSig (4-element toarray msgpack).
type sig struct {
	_struct bool `codec:",toarray"` //nolint
	Version int
	Mode    int
	Sig     []byte
	Payload payloadShort
}

// payloadShort mirrors libkb/nist.go::nistPayloadShort (6-element toarray).
type payloadShort struct {
	_struct     bool `codec:",toarray"` //nolint
	UID         []byte
	DeviceID    []byte
	Generated   int64
	Lifetime    int64
	SessionID   []byte
	OldNISTHash []byte
}

// codecHandle returns the same msgpack handle upstream (kbcrypto.CodecHandle)
// and our internal emulators use. NIST blobs are msgpacked with WriteExt=true.
func codecHandle() *codec.MsgpackHandle {
	mh := &codec.MsgpackHandle{}
	mh.WriteExt = true
	return mh
}

// ParseUID base64-decodes the X-Keybase-Session blob and msgpack-decodes
// the long-form nistSig, returning the 16-byte UID hex-encoded per Keybase
// canonical UID format (32 chars + "19" suffix already in the binary).
//
// Returns an error if the blob is empty, not base64, not msgpack, doesn't
// match the long-form shape, or has an empty UID.
func ParseUID(headerValue string) (string, error) {
	if headerValue == "" {
		return "", fmt.Errorf("empty X-Keybase-Session")
	}
	raw, err := base64.StdEncoding.DecodeString(headerValue)
	if err != nil {
		return "", fmt.Errorf("base64 decode: %w", err)
	}
	var s sig
	if err := codec.NewDecoderBytes(raw, codecHandle()).Decode(&s); err != nil {
		return "", fmt.Errorf("msgpack decode: %w", err)
	}
	if len(s.Payload.UID) == 0 {
		return "", fmt.Errorf("NIST payload missing UID")
	}
	return hex.EncodeToString(s.Payload.UID), nil
}

// payload mirrors libkb/nist.go::nistPayload, the 9-element array the
// daemon signs. The token carries only payloadShort; the server supplies the
// hostname and the signing KID.
type payload struct {
	_struct   bool `codec:",toarray"` //nolint
	Version   int
	Mode      int
	Hostname  string
	UID       []byte
	DeviceID  []byte
	KID       []byte
	Generated int64
	Lifetime  int64
	SessionID []byte
}

const (
	nistVersion       = 34
	nistModeSignature = 1
	canonicalHost     = "keybase.io" // libkb.CanonicalHost, fixed in every build
)

// Verify checks a long-form NIST: its signature by one of kidsFor(uid) (hex
// KIDs of the claimed user's keys) and its validity window. It returns the
// uid hex the token was issued for.
func Verify(headerValue string, kidsFor func(uidHex string) []string, now time.Time) (string, error) {
	uid, _, err := VerifyDevice(headerValue, kidsFor, now)
	return uid, err
}

// VerifyDevice is Verify that also returns the hex device ID the signed
// token names.
func VerifyDevice(headerValue string, kidsFor func(uidHex string) []string, now time.Time) (uidHex, deviceIDHex string, err error) {
	raw, err := base64.StdEncoding.DecodeString(headerValue)
	if err != nil {
		return "", "", fmt.Errorf("base64 decode: %w", err)
	}
	var s sig
	if err := codec.NewDecoderBytes(raw, codecHandle()).Decode(&s); err != nil {
		return "", "", fmt.Errorf("msgpack decode: %w", err)
	}
	if s.Version != nistVersion || s.Mode != nistModeSignature || len(s.Payload.UID) == 0 {
		return "", "", fmt.Errorf("not a long-form client NIST (version %d mode %d)", s.Version, s.Mode)
	}
	if len(s.Sig) != len(kbcrypto.NaclSignature{}) {
		return "", "", fmt.Errorf("bad NIST signature length %d", len(s.Sig))
	}
	gen := time.Unix(s.Payload.Generated, 0)
	if now.Before(gen.Add(-5*time.Minute)) || now.After(gen.Add(time.Duration(s.Payload.Lifetime)*time.Second)) {
		return "", "", fmt.Errorf("NIST outside its validity window")
	}
	uidHex = hex.EncodeToString(s.Payload.UID)
	var nsig kbcrypto.NaclSignature
	copy(nsig[:], s.Sig)
	for _, k := range kidsFor(uidHex) {
		kid, err := hex.DecodeString(k)
		if err != nil {
			continue
		}
		p := payload{
			Version: s.Version, Mode: s.Mode, Hostname: canonicalHost,
			UID: s.Payload.UID, DeviceID: s.Payload.DeviceID, KID: kid,
			Generated: s.Payload.Generated, Lifetime: s.Payload.Lifetime, SessionID: s.Payload.SessionID,
		}
		var packed []byte
		if err := codec.NewEncoderBytes(&packed, kbcrypto.CodecHandle()).Encode(p); err != nil {
			return "", "", err
		}
		info := kbcrypto.NaclSigInfo{Kid: kid, Sig: nsig, Payload: packed, Version: 2, Prefix: kbcrypto.SignaturePrefixNIST}
		if _, err := info.Verify(); err == nil {
			return uidHex, hex.EncodeToString(s.Payload.DeviceID), nil
		}
	}
	return "", "", fmt.Errorf("NIST signature not by a key of uid %s", uidHex)
}
