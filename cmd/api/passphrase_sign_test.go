// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keybase/client/go/kbcrypto"
)

// TestPassphraseSignNeedsDeviceProof: the forced passphrase update
// (passphrase/sign) changes the passphrase only with an
// update_passphrase_hash statement signed by an active device key of the
// caller, naming the posted pwh/pdpka5_kid and a newer generation.
func TestPassphraseSignNeedsDeviceProof(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 11)
	}
	priv, pub := pdpkaKeyFromSeed(seed)
	kid := pub.GetKID().String()
	other := make([]byte, 32)
	otherPriv, otherPub := pdpkaKeyFromSeed(other)
	u := &User{
		Username: "forgetful", UID: deriveUID("forgetful"), PWHash: "oldpwh", PDPKA5KID: "oldkid",
		Salt: []byte("0123456789abcdef"), PPGeneration: 3, SelfChain: true,
		Devices: []*Device{{DeviceID: "dev1", Name: "test", Type: "desktop", SigningKID: kid}},
	}
	store.Add(u)
	tok := sessions.Mint(u).Token

	statement := func(uid, pwh, pdpka5 string, gen int) []byte {
		b, _ := json.Marshal(map[string]any{"body": map[string]any{
			"type": "update_passphrase_hash", "key": map[string]any{"uid": uid, "kid": kid},
			"update_passphrase_hash": map[string]any{"hash": pwh, "pdpka5_kid": pdpka5, "version": 3, "passphrase_generation": gen},
		}})
		return b
	}
	sign := func(p kbcrypto.NaclSigningKeyPrivate, pb kbcrypto.NaclSigningKeyPublic, msg []byte) string {
		s, _, err := p.SignToStringV0(msg, pb)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	post := func(token string, body map[string]any) int {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/passphrase/sign.json", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-Keybase-Session", token)
		}
		w := httptest.NewRecorder()
		handlePassphraseSign(w, req, store, sessions)
		return envelopeCode(t, w)
	}
	args := func(sig, signingKID string) map[string]any {
		return map[string]any{"pwh": "newpwh", "pdpka5_kid": "newkid", "sig": sig, "signing_kid": signingKID}
	}
	unchanged := func(what string) {
		t.Helper()
		if u.PWHash != "oldpwh" || u.PDPKA5KID != "oldkid" || u.PPGeneration != 3 {
			t.Fatalf("%s changed the passphrase: %q %q gen %d", what, u.PWHash, u.PDPKA5KID, u.PPGeneration)
		}
	}

	if code := post("", args(sign(priv, pub, statement(u.UID, "newpwh", "newkid", 4)), kid)); code != SCBadSession {
		t.Fatalf("no session: code %d", code)
	}
	cases := []struct {
		name string
		body map[string]any
	}{
		{"no proof", map[string]any{"pwh": "newpwh", "pdpka5_kid": "newkid"}},
		{"key not on the account", args(sign(otherPriv, otherPub, statement(u.UID, "newpwh", "newkid", 4)), otherPub.GetKID().String())},
		{"signed by another key than signing_kid", args(sign(otherPriv, otherPub, statement(u.UID, "newpwh", "newkid", 4)), kid)},
		{"other user's statement", args(sign(priv, pub, statement(deriveUID("someone"), "newpwh", "newkid", 4)), kid)},
		{"statement for another pwh", args(sign(priv, pub, statement(u.UID, "evilpwh", "newkid", 4)), kid)},
		{"old generation", args(sign(priv, pub, statement(u.UID, "newpwh", "newkid", 3)), kid)},
	}
	for _, c := range cases {
		if code := post(tok, c.body); code != SCKeyBadSig {
			t.Fatalf("%s: code %d, want %d", c.name, code, SCKeyBadSig)
		}
		unchanged(c.name)
	}

	good := args(sign(priv, pub, statement(u.UID, "newpwh", "newkid", 4)), kid)
	if code := post(tok, good); code != SCOk {
		t.Fatalf("valid proof: code %d", code)
	}
	if u.PWHash != "newpwh" || u.PDPKA5KID != "newkid" || u.PPGeneration != 4 {
		t.Fatalf("after valid proof: %q %q gen %d", u.PWHash, u.PDPKA5KID, u.PPGeneration)
	}
	// The same proof again is a replay of an old generation.
	if code := post(tok, good); code != SCKeyBadSig {
		t.Fatalf("replayed proof: code %d", code)
	}
}
