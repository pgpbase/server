// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// replacePassphrase drives POST passphrase/replace.json with a JSON body,
// authenticated by the given session token, and returns the status code.
func replacePassphrase(t *testing.T, store *UserStore, sessions *Sessions, sessToken string, body map[string]any) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/passphrase/replace.json", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Keybase-Session", sessToken)
	w := httptest.NewRecorder()
	handlePassphraseReplace(w, req, store, sessions)
	return envelopeCode(t, w)
}

// TestPassphraseReplaceVerifiesOldPassphrase covers the in-place passphrase
// change: passphrase/replace proves the OLD passphrase via old_pdpka4/5 (gated
// exactly like check_pwh) before setting the new pwh. A wrong old passphrase is
// the real BAD_LOGIN_PASSWORD; a credential-less user stays permissive.
func TestPassphraseReplaceVerifiesOldPassphrase(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()

	// PDPKA5-credentialed user.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 11)
	}
	priv, pub := pdpkaKeyFromSeed(seed)
	u := &User{Username: "ppuser", UID: deriveUID("ppuser"),
		Salt: []byte("0123456789abcdef"), PDPKA5KID: pub.GetKID().String(), PPGeneration: 2}
	store.Add(u)
	sess := sessions.Mint(u)

	// Correct old passphrase (valid old_pdpka5 over a fresh login_session) → OK,
	// and the new pwh is stored + PPGeneration bumped.
	ls := getSaltLoginSession(t, store, sessions, "ppuser")
	good := signPDPKA5(t, ls, pub.GetKID().String(), priv, pub)
	if code := replacePassphrase(t, store, sessions, sess.Token, map[string]any{
		"old_pdpka5": good, "pwh": "abcd1234", "pwh_version": 3,
	}); code != SCOk {
		t.Fatalf("valid passphrase/replace: code %d, want %d", code, SCOk)
	}
	if got, _ := store.ByUsername("ppuser"); got.PWHash != "abcd1234" || got.PPGeneration != 3 {
		t.Fatalf("pwh not updated: pwh=%q ppgen=%d", got.PWHash, got.PPGeneration)
	}

	// Wrong old passphrase (sig over a stale/other session) → BAD_LOGIN_PASSWORD.
	bad := signPDPKA5(t, "bm90LWlzc3VlZC1zZXNz", pub.GetKID().String(), priv, pub)
	if code := replacePassphrase(t, store, sessions, sess.Token, map[string]any{
		"old_pdpka5": bad, "pwh": "zzzz9999",
	}); code != SCBadLoginPassword {
		t.Fatalf("bad old passphrase: code %d, want %d", code, SCBadLoginPassword)
	}
	// The failed attempt must NOT have changed the stored pwh.
	if got, _ := store.ByUsername("ppuser"); got.PWHash != "abcd1234" {
		t.Fatalf("pwh changed on a rejected replace: %q", got.PWHash)
	}

	// Credential-less user → permissive (no old proof required).
	uNo := &User{Username: "ppnocred", UID: deriveUID("ppnocred"), Salt: []byte("0011223344556677"), PPGeneration: 1}
	store.Add(uNo)
	sessNo := sessions.Mint(uNo)
	if code := replacePassphrase(t, store, sessions, sessNo.Token, map[string]any{
		"pwh": "newhash01",
	}); code != SCOk {
		t.Fatalf("credential-less passphrase/replace: code %d, want %d (permissive)", code, SCOk)
	}
}

// TestMeMakeLoginSession covers the web account-page fetch: GET
// me.json?make_login_session=1 returns the enriched basics (salt, pwh_version,
// pdpka_keys) AND mints a login_session the passphrase change signs over.
func TestMeMakeLoginSession(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 5)
	}
	_, pub := pdpkaKeyFromSeed(seed)
	u := &User{Username: "meuser", UID: deriveUID("meuser"),
		Salt: []byte("0123456789abcdef"), PDPKA5KID: pub.GetKID().String(), PPGeneration: 2}
	store.Add(u)
	sess := sessions.Mint(u)

	req := httptest.NewRequest(http.MethodGet, "/_/api/1.0/me.json?make_login_session=1", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w := httptest.NewRecorder()
	handleMe(w, req, store, sessions)

	var out struct {
		Status       struct{ Code int } `json:"status"`
		LoginSession string             `json:"login_session"`
		PWHVersion   int                `json:"pwh_version"`
		Me           struct {
			Basics struct {
				Salt     string `json:"salt"`
				PWHVer   int    `json:"pwh_version"`
				RandomPw bool   `json:"random_pw"`
			} `json:"basics"`
			PDPKAKeys map[string]string `json:"pdpka_keys"`
		} `json:"me"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode me: %v; body=%s", err, w.Body.String())
	}
	if out.Status.Code != SCOk {
		t.Fatalf("me status: %d", out.Status.Code)
	}
	if out.LoginSession == "" {
		t.Fatalf("make_login_session=1 returned no login_session: %s", w.Body.String())
	}
	if out.PWHVersion != 3 {
		t.Fatalf("top-level pwh_version=%d, want 3", out.PWHVersion)
	}
	if out.Me.Basics.Salt != hex.EncodeToString(u.Salt) {
		t.Fatalf("basics.salt=%q, want %q", out.Me.Basics.Salt, hex.EncodeToString(u.Salt))
	}
	if out.Me.Basics.PWHVer != 3 {
		t.Fatalf("basics.pwh_version=%d, want 3", out.Me.Basics.PWHVer)
	}
	if out.Me.PDPKAKeys["5"] != pub.GetKID().String() {
		t.Fatalf("pdpka_keys[5]=%q, want %q", out.Me.PDPKAKeys["5"], pub.GetKID().String())
	}
}

// TestPassphraseReplaceWebsiteAccount: a website account (server-side
// verifier) changes its passphrase with old_passphrase + new_passphrase; the
// new passphrase becomes its verifier and the old one stops matching.
func TestPassphraseReplaceWebsiteAccount(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()
	v, err := newPassphraseVerifier("oldpassphrase")
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Username: "webby", UID: deriveUID("webby"), Salt: []byte("0123456789abcdef"),
		PPGeneration: 1, SelfChain: true, PassphraseVerifier: v}
	store.Add(u)
	tok := sessions.Mint(u).Token

	if code := replacePassphrase(t, store, sessions, tok, map[string]any{"old_passphrase": "wrong-guess", "new_passphrase": "newpassphrase"}); code != SCBadLoginPassword {
		t.Fatalf("wrong old passphrase: code %d", code)
	}
	if code := replacePassphrase(t, store, sessions, tok, map[string]any{"old_passphrase": "oldpassphrase", "new_passphrase": "short"}); code != SCInputError {
		t.Fatalf("short new passphrase: code %d", code)
	}
	if code := replacePassphrase(t, store, sessions, tok, map[string]any{"old_passphrase": "oldpassphrase", "new_passphrase": "newpassphrase"}); code != SCOk {
		t.Fatalf("change: code %d", code)
	}
	if !checkPassphraseVerifier(u.PassphraseVerifier, "newpassphrase") || checkPassphraseVerifier(u.PassphraseVerifier, "oldpassphrase") {
		t.Fatalf("verifier not replaced")
	}
	if u.PPGeneration != 2 || u.PWHash != "" || u.PDPKA5KID != "" {
		t.Fatalf("after change: gen %d pwh %q pdpka5 %q", u.PPGeneration, u.PWHash, u.PDPKA5KID)
	}
}

// TestCheckPwhNeedsProof: check_pwh (the website's "confirm passphrase"
// before account deletion) needs a real proof from an account that has a
// passphrase: the right passphrase against a verifier passes; a wrong one,
// or a made-up pdpka the account has no key for, is refused.
func TestCheckPwhNeedsProof(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()
	v, err := newPassphraseVerifier("rightpassphrase")
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Username: "confirmer", UID: deriveUID("confirmer"), Salt: []byte("0123456789abcdef"),
		PPGeneration: 1, SelfChain: true, PassphraseVerifier: v}
	store.Add(u)
	tok := sessions.Mint(u).Token
	check := func(form url.Values) int {
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/check_pwh.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Keybase-Session", tok)
		w := httptest.NewRecorder()
		handleCheckPwh(w, req, store, sessions)
		return envelopeCode(t, w)
	}
	if code := check(url.Values{"pdpka4": {"made-up"}, "pdpka5": {"made-up"}}); code != SCBadLoginPassword {
		t.Fatalf("made-up pdpka: code %d", code)
	}
	if code := check(url.Values{"passphrase": {"wrongpassphrase"}}); code != SCBadLoginPassword {
		t.Fatalf("wrong passphrase: code %d", code)
	}
	if code := check(url.Values{"passphrase": {"rightpassphrase"}}); code != SCOk {
		t.Fatalf("right passphrase: code %d", code)
	}
}
