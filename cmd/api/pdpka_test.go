// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/keybase/client/go/kbcrypto"
)

func pdpkaFormLogin(t *testing.T, store *UserStore, sessions *Sessions, username, field, sig string) int {
	t.Helper()
	form := url.Values{"email_or_username": {username}, field: {sig}}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/login.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleLogin(w, req, store, sessions)
	return envelopeCode(t, w)
}

func checkPwh(t *testing.T, store *UserStore, sessions *Sessions, sessToken, field, sig string) int {
	t.Helper()
	form := url.Values{field: {sig}}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/check_pwh.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Keybase-Session", sessToken)
	w := httptest.NewRecorder()
	handleCheckPwh(w, req, store, sessions)
	return envelopeCode(t, w)
}

// TestSigPostAuthVerification covers sig/post_auth: a session is minted only
// for an auth statement over an issued login_session, signed by one of the
// user's active signing keys. An unknown signing_kid, a key that is not the
// signer, a replayed statement, a revoked device and a deleted account all
// mint nothing (the endpoint used to mint a session for any uid whose
// signing_kid was not a device key).
func TestSigPostAuthVerification(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	priv, pub := pdpkaKeyFromSeed(seed)
	kid := pub.GetKID().String()
	u := &User{
		Username: "postauthuser", UID: deriveUID("postauthuser"),
		Salt: []byte("0123456789abcdef"), PPGeneration: 1, SelfChain: true,
		Devices: []*Device{{DeviceID: "dev1", Name: "test", Type: "desktop", SigningKID: kid}},
	}
	store.Add(u)

	postAuth := func(sig, signingKID string) int {
		form := url.Values{"uid": {u.UID}, "sig": {sig}, "signing_kid": {signingKID}}
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/sig/post_auth.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handleSigPostAuth(w, req, store, sessions)
		return envelopeCode(t, w)
	}
	issue := func() string {
		ls, err := sessions.IssueLoginSession()
		if err != nil {
			t.Fatal(err)
		}
		return ls
	}

	// Valid signature by the registered device key over an issued session.
	good := signPDPKA5(t, issue(), kid, priv, pub)
	if code := postAuth(good, kid); code != SCOk {
		t.Fatalf("valid sig/post_auth: code %d, want %d", code, SCOk)
	}
	// Replaying the same statement: the login_session was consumed.
	if code := postAuth(good, kid); code != SCBadSession {
		t.Fatalf("replayed sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	// Over a session the server never issued.
	if code := postAuth(signPDPKA5(t, "c2Vzcw==", kid, priv, pub), kid); code != SCBadSession {
		t.Fatalf("unissued-session sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	// Signature by a different key but claiming the device KID → reject.
	seedX := make([]byte, 32)
	for i := range seedX {
		seedX[i] = byte(i + 50)
	}
	privX, pubX := pdpkaKeyFromSeed(seedX)
	wrong := signPDPKA5(t, issue(), pubX.GetKID().String(), privX, pubX)
	if code := postAuth(wrong, kid); code != SCBadSession {
		t.Fatalf("wrong-key sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	// Valid signature by a key the user does not hold, naming that key.
	if code := postAuth(wrong, pubX.GetKID().String()); code != SCBadSession {
		t.Fatalf("foreign-key sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	// The old permissive path: unknown signing_kid, junk sig → reject.
	if code := postAuth("emulator-no-validation", strings.Repeat("00", 35)); code != SCBadSession {
		t.Fatalf("unknown-kid sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	// A revoked device key no longer mints sessions.
	u.Devices[0].Status = 1
	if code := postAuth(signPDPKA5(t, issue(), kid, priv, pub), kid); code != SCBadSession {
		t.Fatalf("revoked-key sig/post_auth: code %d, want %d", code, SCBadSession)
	}
	u.Devices[0].Status = 0
	// A deleted account is refused like an unknown uid.
	store.MarkDeleted(u.UID)
	if code := postAuth(signPDPKA5(t, issue(), kid, priv, pub), kid); code != SCNotFound {
		t.Fatalf("deleted-user sig/post_auth: code %d, want %d", code, SCNotFound)
	}
}

// TestPDPKA4AndCheckPwh covers the pdpka4 (PWHash-derived) login path and
// check_pwh verification. pdpka4's signing key is seeded by the 32-byte PWHash,
// so the server derives the expected KID from the stored PWHash hex. check_pwh
// verifies the supplied pdpka against the user's credential, and stays
// permissive for a user that carries none.
func TestPDPKA4AndCheckPwh(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()

	// --- pdpka4 login: user whose PWHash hex IS the Ed25519 seed ---
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	priv, pub := pdpkaKeyFromSeed(seed)
	store.Add(&User{
		Username: "pdpka4user", UID: deriveUID("pdpka4user"),
		Salt: []byte("0123456789abcdef"), PWHash: hex.EncodeToString(seed), PPGeneration: 1,
	})
	ls := getSaltLoginSession(t, store, sessions, "pdpka4user")
	good4 := signPDPKA5(t, ls, pub.GetKID().String(), priv, pub)
	if code := pdpkaFormLogin(t, store, sessions, "pdpka4user", "pdpka4", good4); code != SCOk {
		t.Fatalf("valid pdpka4 login: code %d, want %d", code, SCOk)
	}
	// Wrong key (seed mismatch) → reject.
	seedX := make([]byte, 32)
	for i := range seedX {
		seedX[i] = byte(i + 200)
	}
	privX, pubX := pdpkaKeyFromSeed(seedX)
	lsX := getSaltLoginSession(t, store, sessions, "pdpka4user")
	bad4 := signPDPKA5(t, lsX, pubX.GetKID().String(), privX, pubX)
	if code := pdpkaFormLogin(t, store, sessions, "pdpka4user", "pdpka4", bad4); code != SCBadLoginPassword {
		t.Fatalf("wrong-key pdpka4 login: code %d, want %d", code, SCBadLoginPassword)
	}

	// --- check_pwh with a pdpka5-credentialed user ---
	seed5 := make([]byte, 32)
	for i := range seed5 {
		seed5[i] = byte(i + 1)
	}
	priv5, pub5 := pdpkaKeyFromSeed(seed5)
	u5 := &User{Username: "cpwuser", UID: deriveUID("cpwuser"), Salt: []byte("fedcba9876543210"), PDPKA5KID: pub5.GetKID().String(), PPGeneration: 1}
	store.Add(u5)
	sess5 := sessions.Mint(u5)

	ls5 := getSaltLoginSession(t, store, sessions, "cpwuser")
	if code := checkPwh(t, store, sessions, sess5.Token, "pdpka5", signPDPKA5(t, ls5, pub5.GetKID().String(), priv5, pub5)); code != SCOk {
		t.Fatalf("valid check_pwh: code %d, want %d", code, SCOk)
	}
	// Unknown session in the payload → reject.
	bad5 := signPDPKA5(t, "bm90LWlzc3VlZC1zZXNz", pub5.GetKID().String(), priv5, pub5)
	if code := checkPwh(t, store, sessions, sess5.Token, "pdpka5", bad5); code != SCBadLoginPassword {
		t.Fatalf("bad-session check_pwh: code %d, want %d", code, SCBadLoginPassword)
	}

	// --- check_pwh for a user with no passphrase credential stays permissive ---
	uNo := &User{Username: "nocred", UID: deriveUID("nocred"), Salt: []byte("0011223344556677"), PPGeneration: 1}
	store.Add(uNo)
	sessNo := sessions.Mint(uNo)
	if code := checkPwh(t, store, sessions, sessNo.Token, "pdpka5", "junk-ignored"); code != SCOk {
		t.Fatalf("no-credential check_pwh: code %d, want %d (permissive)", code, SCOk)
	}
}

// signPDPKA5 builds the daemon's authPayload JSON (libkb/pdpka.go::computePDPKA)
// over the given login_session and signs it with the Ed25519 key — exactly the
// SignToString output the daemon posts as the `pdpka5` form value.
func signPDPKA5(t *testing.T, session, kid string, priv kbcrypto.NaclSigningKeyPrivate, pub kbcrypto.NaclSigningKeyPublic) string {
	t.Helper()
	ap := map[string]any{
		"body": map[string]any{
			"auth": map[string]any{"nonce": "00112233445566778899aabbccddeeff", "session": session},
			"key":  map[string]any{"host": "keybase.io", "kid": kid},
			"type": "auth", "version": 1,
		},
		"ctime": 1700000000, "expire_in": 86400, "tag": "signature",
	}
	raw, err := json.Marshal(ap)
	if err != nil {
		t.Fatalf("marshal authPayload: %v", err)
	}
	sig, _, err := priv.SignToStringV0(raw, pub)
	if err != nil {
		t.Fatalf("SignToStringV0: %v", err)
	}
	return sig
}

// pdpkaKeyFromSeed builds an Ed25519 signing keypair (as kbcrypto types) from a
// 32-byte seed — standing in for the daemon's seedToPDPKAKey(EdDSASeed).
func pdpkaKeyFromSeed(seed []byte) (kbcrypto.NaclSigningKeyPrivate, kbcrypto.NaclSigningKeyPublic) {
	pub, priv, _ := ed25519.GenerateKey(bytes.NewReader(seed))
	var pubArr kbcrypto.NaclSigningKeyPublic
	var privArr kbcrypto.NaclSigningKeyPrivate
	copy(pubArr[:], pub)
	copy(privArr[:], priv)
	return privArr, pubArr
}

func getSaltLoginSession(t *testing.T, store *UserStore, sessions *Sessions, username string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/_/api/1.0/getsalt.json?email_or_username="+username, nil)
	w := httptest.NewRecorder()
	handleGetSalt(w, req, store, sessions)
	var out struct {
		LoginSession string `json:"login_session"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode getsalt: %v; body=%s", err, w.Body.String())
	}
	if out.LoginSession == "" {
		t.Fatalf("getsalt returned no login_session: %s", w.Body.String())
	}
	return out.LoginSession
}

func pdpkaLogin(t *testing.T, store *UserStore, sessions *Sessions, username, pdpka5 string) int {
	t.Helper()
	form := url.Values{"email_or_username": {username}, "pdpka5": {pdpka5}}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/login.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleLogin(w, req, store, sessions)
	return envelopeCode(t, w)
}

// TestPDPKALoginVerification drives real passphrase-login (PDPKA5) verification
// end to end through getsalt + login: a valid Ed25519 signature over an issued
// login_session is accepted, and replay / unknown-session / wrong-key are all
// rejected with SCBadLoginPassword. The server never sees a passphrase — it only
// verifies the signature against the registered PDPKA5KID, exactly as it would
// against a real daemon (whose scrypt/triplesec derivation is reproduced here by
// signing with an Ed25519 key whose KID is registered as the user's PDPKA5KID).
func TestPDPKALoginVerification(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv, pub := pdpkaKeyFromSeed(seed)
	kid := pub.GetKID().String()

	store.Add(&User{
		Username:     "pdpkauser",
		UID:          deriveUID("pdpkauser"),
		Salt:         []byte("0123456789abcdef"),
		PDPKA5KID:    kid,
		PPGeneration: 1,
	})

	// 1. Valid signature over a freshly-issued session -> accept.
	ls := getSaltLoginSession(t, store, sessions, "pdpkauser")
	good := signPDPKA5(t, ls, kid, priv, pub)
	if code := pdpkaLogin(t, store, sessions, "pdpkauser", good); code != SCOk {
		t.Fatalf("valid pdpka5: got code %d, want %d (OK)", code, SCOk)
	}

	// 2. Replay the same signature -> the session was consumed -> reject.
	if code := pdpkaLogin(t, store, sessions, "pdpkauser", good); code != SCBadLoginPassword {
		t.Fatalf("replayed pdpka5: got code %d, want %d (BAD_LOGIN_PASSWORD)", code, SCBadLoginPassword)
	}

	// 3. Valid key + valid sig but a session this server never issued -> reject.
	bogus := signPDPKA5(t, "bm90LWFuLWlzc3VlZC1zZXNzaW9u", kid, priv, pub)
	if code := pdpkaLogin(t, store, sessions, "pdpkauser", bogus); code != SCBadLoginPassword {
		t.Fatalf("unknown-session pdpka5: got code %d, want %d", code, SCBadLoginPassword)
	}

	// 4. Signature by a different key (KID != registered) -> reject, even though
	//    the payload's claimed kid is self-consistent (server trusts the
	//    cryptographically-recovered signer, not the claimed kid).
	seed2 := make([]byte, 32)
	for i := range seed2 {
		seed2[i] = byte(i + 100)
	}
	priv2, pub2 := pdpkaKeyFromSeed(seed2)
	ls2 := getSaltLoginSession(t, store, sessions, "pdpkauser")
	wrongKey := signPDPKA5(t, ls2, pub2.GetKID().String(), priv2, pub2)
	if code := pdpkaLogin(t, store, sessions, "pdpkauser", wrongKey); code != SCBadLoginPassword {
		t.Fatalf("wrong-key pdpka5: got code %d, want %d", code, SCBadLoginPassword)
	}

	// 5. A user WITHOUT a registered PDPKA5KID stays permissive (paperkey/seeded
	//    flow): login succeeds even with a junk pdpka5, since enforcement is
	//    gated on PDPKA5KID being set.
	store.Add(&User{Username: "paperonly", UID: deriveUID("paperonly"), Salt: []byte("fedcba9876543210"), PPGeneration: 1})
	if code := pdpkaLogin(t, store, sessions, "paperonly", "junk-ignored"); code != SCOk {
		t.Fatalf("paperkey user (no PDPKA5KID) login: got code %d, want %d (permissive)", code, SCOk)
	}
}
