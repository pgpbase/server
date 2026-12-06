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

// envelopeField decodes a single string field from the response envelope.
func envelopeField(t *testing.T, w *httptest.ResponseRecorder, field string) string {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode envelope: %v; body=%s", err, w.Body.String())
	}
	s, _ := out[field].(string)
	return s
}

func TestPrivateKeyStoreSetGet(t *testing.T) {
	s := newPrivateKeyStore()

	if _, ok := s.Get("uid1"); ok {
		t.Fatal("empty store returned a key")
	}

	// Empty uid or empty private block is a no-op.
	s.Set("", "PRIV", "PUB")
	s.Set("uid1", "", "PUB")
	if _, ok := s.Get("uid1"); ok {
		t.Fatal("no-op Set still stored a key")
	}

	s.Set("uid1", "PRIVBLOCK", "PUBBLOCK")
	got, ok := s.Get("uid1")
	if !ok || got.armored != "PRIVBLOCK" || got.publicKey != "PUBBLOCK" {
		t.Fatalf("Get after Set = %+v, ok=%v", got, ok)
	}

	// DeletePrivate keeps the public key, drops the private block.
	s.DeletePrivate("uid1")
	got, ok = s.Get("uid1")
	if !ok || got.armored != "" || got.publicKey != "PUBBLOCK" {
		t.Fatalf("after DeletePrivate = %+v, ok=%v (want armored empty, public kept)", got, ok)
	}

	// Delete drops the whole entry.
	s.Set("uid1", "PRIVBLOCK", "PUBBLOCK")
	s.Delete("uid1")
	if _, ok := s.Get("uid1"); ok {
		t.Fatal("Delete left the entry behind")
	}

	// Reset wiring clears it (same pattern resetAuxiliaryStores uses).
	privateKeys = newPrivateKeyStore()
	if _, ok := privateKeys.Get("uid1"); ok {
		t.Fatal("reset did not clear the singleton")
	}
}

// TestKeyAddStoresPrivateKeyForFetch drives the keygen → proof/revoke handoff:
// key/add captures the armored private key, and key/fetch_private_pgp serves it
// back to the same authenticated caller. A user who never ran keygen gets
// has_key=false.
func TestKeyAddStoresPrivateKeyForFetch(t *testing.T) {
	privateKeys = newPrivateKeyStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	sigchain := NewSigchainStore()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	const priv = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nencrypted\n-----END PGP PRIVATE KEY BLOCK-----"
	const pub = "-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic\n-----END PGP PUBLIC KEY BLOCK-----"

	// Before keygen: no PGP key for this user.
	req := httptest.NewRequest(http.MethodGet, "/_/api/1.0/key/fetch_private_pgp.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w := httptest.NewRecorder()
	handleKeyFetchPrivatePGP(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("fetch (no key): code %d, want OK", code)
	}
	var pre struct {
		HasKey bool `json:"has_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &pre)
	if pre.HasKey {
		t.Fatal("has_key true before any keygen")
	}

	// key/add with a private_key stores it (no sig: nothing is added to
	// the chain, as for upstream's pushSecretOnly).
	form := url.Values{}
	form.Set("public_key", pub)
	form.Set("private_key", priv)
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/key/add.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleKeyAdd(w, req, store, sessions, sigchain)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("key/add: code %d, want OK; body=%s", code, w.Body.String())
	}

	// fetch returns the stored pair.
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/key/fetch_private_pgp.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleKeyFetchPrivatePGP(w, req, store, sessions)
	var post struct {
		HasKey     bool   `json:"has_key"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &post); err != nil {
		t.Fatalf("decode fetch: %v", err)
	}
	if !post.HasKey || post.PrivateKey != priv || post.PublicKey != pub {
		t.Fatalf("fetch after key/add = %+v", post)
	}

	// Unauthenticated fetch is refused.
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/key/fetch_private_pgp.json", nil)
	w = httptest.NewRecorder()
	handleKeyFetchPrivatePGP(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth fetch: code %d, want BAD_SESSION", code)
	}
}

// TestSigPostProofText asserts a web_service_binding link gets a hosted-proof
// token, while a revoke (or any non-binding) link does not.
func TestSigPostProofText(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	sigchain := NewSigchainStore()
	useGlobalStores(t, store, sigchain)
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)
	k := newTestSigKey(121)
	_ = store.AddDevice("alice", &Device{DeviceID: "12121212121212121212121212121218", Name: "pt", Type: "desktop", SigningKID: k.kid})
	prev, _ := hex.DecodeString(userChainTailHex(alice.Username, alice.UID))
	seqno := 5

	post := func(linkType string) string {
		body := at(map[string]any{"body": map[string]any{"type": linkType, "version": 1,
			"key": map[string]any{"uid": alice.UID, "kid": k.kid}}}, seqno, prev)
		sig := k.signV1(t, body)
		form := url.Values{}
		form.Set("sig", sig)
		form.Set("signing_kid", k.kid)
		form.Set("type", linkType)
		form.Set("sig_id_base", strings.Repeat("b", 64))
		form.Set("sig_id_short", "SHORTID")
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/sig/post.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Keybase-Session", sess.Token)
		w := httptest.NewRecorder()
		handleSigPost(w, req, store, sessions, sigchain)
		if code := envelopeCode(t, w); code != SCOk {
			t.Fatalf("sig/post %s: code %d, want OK; body=%s", linkType, code, w.Body.String())
		}
		seqno, prev = seqno+1, linkIDOf(t, map[string]any{"sig": sig})
		return envelopeField(t, w, "proof_text")
	}

	if pt := post("web_service_binding.dns"); pt != "keybase-site-verification=SHORTID" {
		t.Fatalf("dns proof_text = %q, want keybase-site-verification=SHORTID", pt)
	}
	if pt := post("revoke"); pt != "" {
		t.Fatalf("revoke proof_text = %q, want empty", pt)
	}
}

// TestKeyDeleteHandlers drives key/delete_private (drops the private block,
// keeps the public key) and key/delete_public (drops the whole pair).
func TestKeyDeleteHandlers(t *testing.T) {
	privateKeys = newPrivateKeyStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)
	privateKeys.Set(alice.UID, "PRIV", "PUB")

	deleteCall := func(handler func(http.ResponseWriter, *http.Request, *UserStore, *Sessions), auth bool) int {
		req := httptest.NewRequest(http.MethodPost, "/x.json", strings.NewReader("kid=0101aa0a"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth {
			req.Header.Set("X-Keybase-Session", sess.Token)
		}
		w := httptest.NewRecorder()
		handler(w, req, store, sessions)
		return envelopeCode(t, w)
	}
	fetchHasKey := func() bool {
		req := httptest.NewRequest(http.MethodGet, "/x.json", nil)
		req.Header.Set("X-Keybase-Session", sess.Token)
		w := httptest.NewRecorder()
		handleKeyFetchPrivatePGP(w, req, store, sessions)
		var out struct {
			HasKey bool `json:"has_key"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.HasKey
	}

	// Both require auth.
	if code := deleteCall(handleKeyDeletePrivate, false); code != SCBadSession {
		t.Fatalf("unauth delete_private: code %d, want BAD_SESSION", code)
	}
	if code := deleteCall(handleKeyDeletePublic, false); code != SCBadSession {
		t.Fatalf("unauth delete_public: code %d, want BAD_SESSION", code)
	}

	// delete_private drops the signable block; public stays (entry persists).
	if code := deleteCall(handleKeyDeletePrivate, true); code != SCOk {
		t.Fatalf("delete_private: code %d, want OK", code)
	}
	if fetchHasKey() {
		t.Fatal("has_key still true after delete_private")
	}
	if pk, ok := privateKeys.Get(alice.UID); !ok || pk.publicKey != "PUB" {
		t.Fatalf("delete_private dropped the public key too: %+v ok=%v", pk, ok)
	}

	// delete_public drops the whole pair.
	if code := deleteCall(handleKeyDeletePublic, true); code != SCOk {
		t.Fatalf("delete_public: code %d, want OK", code)
	}
	if _, ok := privateKeys.Get(alice.UID); ok {
		t.Fatal("entry survived delete_public")
	}
}

// TestSetPGPAndPublic covers the kid/fingerprint metadata SetPGP records (for the
// profile "view public key" affordance) and the Public accessor publicKeysFor +
// /<user>/pgp_keys.asc consume — including the public-only import path (no private
// block) and the "no PGP key" case.
func TestSetPGPAndPublic(t *testing.T) {
	s := newPrivateKeyStore()

	if _, _, _, ok := s.Public("uid1"); ok {
		t.Fatal("empty store reported a public key")
	}

	// Public-only import (enter_public): no private block, but the key + fingerprint
	// should still be recorded and surfaced.
	s.SetPGP("uid1", "", "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----", "0101abc0a", "fbc07d6a97016cb3")
	bundle, kid, fp, ok := s.Public("uid1")
	if !ok || kid != "0101abc0a" || fp != "fbc07d6a97016cb3" || !strings.Contains(bundle, "PGP PUBLIC KEY") {
		t.Fatalf("Public after public-only SetPGP = %q/%q/%q ok=%v", bundle, kid, fp, ok)
	}
	// Public-only import must not fabricate a hosted private block.
	if k, _ := s.Get("uid1"); k.armored != "" {
		t.Fatalf("public-only import left a private block: %q", k.armored)
	}

	// A later Set (keygen re-upload with a private block) must preserve the
	// kid/fingerprint SetPGP recorded.
	s.Set("uid1", "PRIV", "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub2\n-----END PGP PUBLIC KEY BLOCK-----")
	if _, kid, fp, ok := s.Public("uid1"); !ok || kid != "0101abc0a" || fp != "fbc07d6a97016cb3" {
		t.Fatalf("Set clobbered kid/fingerprint: kid=%q fp=%q", kid, fp)
	}
}

// TestKeyAddSurfacesPGPPrimaryInLookup drives key/add with a PGP public block +
// fingerprint and asserts publicKeysFor now surfaces public_keys.primary
// {kid, key_fingerprint, bundle} — the shape the website's pgp.primary_fingerprint
// / primary_kid and the /<user>/pgp_keys.asc route read.
func TestKeyAddSurfacesPGPPrimaryInLookup(t *testing.T) {
	privateKeys = newPrivateKeyStore()
	defer func() { privateKeys = newPrivateKeyStore() }()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	sigchain := NewSigchainStore()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	// Before keygen: no PGP primary.
	if _, ok := publicKeysFor(alice)["primary"]; ok {
		t.Fatal("primary present before any PGP key was added")
	}

	const pub = "-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic\n-----END PGP PUBLIC KEY BLOCK-----"
	form := url.Values{}
	form.Set("signing_kid", "0101d49265e97c636dbffa62070f29e07bdee44aca90b0eaa1645cc29fe5320f8a6f0a")
	form.Set("type", "eldest")
	form.Set("eldest_kid", "0101d49265e97c636dbffa62070f29e07bdee44aca90b0eaa1645cc29fe5320f8a6f0a")
	form.Set("public_key", pub)
	form.Set("fingerprint", "FBC0 7D6A 9701 6CB3 0000  0000 0000 0000 0000 0000") // spaced, as openpgp emits
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/key/add.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Keybase-Session", sess.Token)
	w := httptest.NewRecorder()
	handleKeyAdd(w, req, store, sessions, sigchain)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("key/add: code %d, want OK; body=%s", code, w.Body.String())
	}

	primary, ok := publicKeysFor(alice)["primary"].(map[string]interface{})
	if !ok {
		t.Fatal("public_keys.primary missing after key/add")
	}
	if primary["kid"] != "0101d49265e97c636dbffa62070f29e07bdee44aca90b0eaa1645cc29fe5320f8a6f0a" {
		t.Fatalf("primary.kid = %v", primary["kid"])
	}
	if primary["key_fingerprint"] != "FBC07D6A97016CB3000000000000000000000000" {
		t.Fatalf("primary.key_fingerprint = %v (want normalized 40-hex)", primary["key_fingerprint"])
	}
	if b, _ := primary["bundle"].(string); !strings.Contains(b, "PGP PUBLIC KEY") {
		t.Fatalf("primary.bundle = %q", b)
	}
}
