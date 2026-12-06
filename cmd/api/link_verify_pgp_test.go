// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/keybase/client/go/kbcrypto"
	"github.com/keybase/go-crypto/openpgp"
	"github.com/keybase/go-crypto/openpgp/armor"
)

// ---- PGP test keys --------------------------------------------------------

type testPGPKey struct {
	e   *openpgp.Entity
	pub string // armored public key block
	kid string
}

func newTestPGPKey(t *testing.T, name string) testPGPKey {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", name+"@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	// SerializePrivate self-signs the identities and subkeys, which
	// Serialize needs.
	if err := e.SerializePrivate(io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, "PGP PUBLIC KEY BLOCK", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return testPGPKey{e: e, pub: buf.String(), kid: pgpKID(e)}
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// sign makes an armored attached signature of payload, as
// libkb/sign.go::SimpleSign does.
func (k testPGPKey) sign(t *testing.T, payload []byte) string {
	t.Helper()
	var buf bytes.Buffer
	aw, err := armor.Encode(nopCloser{&buf}, "PGP MESSAGE", nil)
	if err != nil {
		t.Fatal(err)
	}
	in, err := openpgp.AttachedSign(aw, *k.e, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	_ = aw.Close()
	return buf.String()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sha(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// ---- request helpers ------------------------------------------------------

type formHandler func(http.ResponseWriter, *http.Request, *UserStore, *Sessions, *SigchainStore)

func postForm(t *testing.T, h formHandler, users *UserStore, sessions *Sessions, sc *SigchainStore, auth string, form url.Values) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/x.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if auth != "" {
		req.Header.Set("X-Keybase-Session", auth)
	}
	w := httptest.NewRecorder()
	h(w, req, users, sessions, sc)
	return envelopeCode(t, w)
}

// v1Body is a V1 user link body at (seqno, prev) for uid, signed by kid.
func v1Body(typ, uid, kid string, extra map[string]any, seqno int, prev []byte) map[string]any {
	body := map[string]any{"type": typ, "version": 1, "key": map[string]any{"uid": uid, "kid": kid}}
	for k, v := range extra {
		body[k] = v
	}
	return at(map[string]any{"body": body, "tag": "signature", "ctime": 1700000000}, seqno, prev)
}

// ---- NaCl links on the single-link endpoints ------------------------------

// TestSingleLinkEndpointsVerifyNaclSigs: sig/post, follow and key/add used
// to store whatever was posted. Now an unsigned or forged link, a link
// signed by another user's key and a link naming another user are refused;
// a valid link is accepted and ordered.
func TestSingleLinkEndpointsVerifyNaclSigs(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	alice, _ := users.ByUsername("alice")
	bob, _ := users.ByUsername("bob")
	aKey, bKey, stranger := newTestSigKey(91), newTestSigKey(92), newTestSigKey(93)
	_ = users.AddDevice("alice", &Device{DeviceID: "91919191919191919191919191919118", Name: "a", Type: "desktop", SigningKID: aKey.kid})
	_ = users.AddDevice("bob", &Device{DeviceID: "92929292929292929292929292929218", Name: "b", Type: "desktop", SigningKID: bKey.kid})
	aSess := sessions.Mint(alice).Token
	tail, _ := hex.DecodeString(userChainTailHex(alice.Username, alice.UID))

	trackBody := func(k testSigKey, uid string, seqno int, prev []byte) map[string]any {
		return v1Body("track", uid, k.kid, map[string]any{"track": map[string]any{"id": bob.UID}}, seqno, prev)
	}
	follow := func(sig, kid string) int {
		return postForm(t, handleFollow, users, sessions, sc, aSess, url.Values{
			"sig": {sig}, "signing_kid": {kid}, "type": {"track"}, "uid": {bob.UID}})
	}
	sigPost := func(sig, kid string) int {
		return postForm(t, handleSigPost, users, sessions, sc, aSess, url.Values{
			"sig": {sig}, "signing_kid": {kid}, "type": {"web_service_binding.github"}})
	}
	keyAdd := func(sig, kid string) int {
		return postForm(t, handleKeyAdd, users, sessions, sc, aSess, url.Values{
			"sig": {sig}, "signing_kid": {kid}, "type": {"subkey"}, "public_key": {stranger.kid}})
	}
	proofBody := func(k testSigKey, uid string, seqno int, prev []byte) map[string]any {
		return v1Body("web_service_binding", uid, k.kid, map[string]any{"service": map[string]any{"name": "github", "username": "a"}}, seqno, prev)
	}
	subkeyBody := func(k testSigKey, uid string, seqno int, prev []byte) map[string]any {
		return v1Body("subkey", uid, k.kid, map[string]any{"subkey": map[string]any{"kid": stranger.kid, "parent_kid": k.kid}}, seqno, prev)
	}
	forge := func(sig string) string {
		pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(sig)
		if err != nil {
			t.Fatal(err)
		}
		pkt.Payload = bytes.Replace(pkt.Payload, []byte(`"tag":"signature"`), []byte(`"tag":"signaturE"`), 1)
		out, err := pkt.ArmoredEncode()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	endpoints := []struct {
		name string
		post func(sig, kid string) int
		body func(k testSigKey, uid string, seqno int, prev []byte) map[string]any
	}{
		{"follow", follow, trackBody},
		{"sig/post", sigPost, proofBody},
		{"key/add", keyAdd, subkeyBody},
	}
	seqno, prev := 5, tail
	for _, ep := range endpoints {
		good := aKey.signV1(t, ep.body(aKey, alice.UID, seqno, prev))
		cases := []struct {
			what string
			code int
			sig  string
			kid  string
		}{
			{"unsigned", SCKeyBadSig, "not-a-signature", aKey.kid},
			{"forged payload", SCKeyBadSig, forge(good), aKey.kid},
			{"signed by bob's key", SCSigWrongKey, bKey.signV1(t, ep.body(bKey, alice.UID, seqno, prev)), bKey.kid},
			{"signed by an unknown key", SCSigWrongKey, stranger.signV1(t, ep.body(stranger, alice.UID, seqno, prev)), stranger.kid},
			{"signing_kid lies", SCSigWrongKey, stranger.signV1(t, ep.body(stranger, alice.UID, seqno, prev)), aKey.kid},
			{"names bob", SCSigWrongKey, aKey.signV1(t, ep.body(aKey, bob.UID, seqno, prev)), aKey.kid},
			{"wrong prev", SCSigOldSeqno, aKey.signV1(t, ep.body(aKey, alice.UID, seqno, make([]byte, 32))), aKey.kid},
		}
		for _, c := range cases {
			if code := ep.post(c.sig, c.kid); code != c.code {
				t.Fatalf("%s %s: code %d, want %d", ep.name, c.what, code, c.code)
			}
		}
		n := len(sc.UserLinks(alice.UID))
		if code := ep.post(good, aKey.kid); code != SCOk || len(sc.UserLinks(alice.UID)) != n+1 {
			t.Fatalf("%s valid link: code %d, %d links (had %d)", ep.name, code, len(sc.UserLinks(alice.UID)), n)
		}
		stored := sc.UserLinks(alice.UID)[n]
		if stored.SigningKID != aKey.kid || stored.SigInner == "" || stored.Version != 1 {
			t.Fatalf("%s stored link %+v", ep.name, stored)
		}
		// A retried post of the same link is acknowledged, not stored again.
		if code := ep.post(good, aKey.kid); code != SCOk || len(sc.UserLinks(alice.UID)) != n+1 {
			t.Fatalf("%s retry: code %d, %d links", ep.name, code, len(sc.UserLinks(alice.UID)))
		}
		pkt, _ := kbcrypto.DecodeArmoredNaclSigInfoPacket(good)
		seqno, prev = seqno+1, sha(pkt.Payload)
	}

	// follow: the link must be the track statement of the posted uid.
	wrongTarget := aKey.signV1(t, v1Body("track", alice.UID, aKey.kid, map[string]any{"track": map[string]any{"id": alice.UID}}, seqno, prev))
	if code := follow(wrongTarget, aKey.kid); code != SCInputError {
		t.Fatalf("follow of another uid's track link: code %d, want %d", code, SCInputError)
	}
	// Unauthenticated posts are refused.
	if code := postForm(t, handleSigPost, users, sessions, sc, "", url.Values{"sig": {"x"}}); code != SCBadSession {
		t.Fatalf("unauthenticated sig/post: code %d", code)
	}
}

// ---- PGP links ------------------------------------------------------------

// TestPGPSignedLinks: a PGP key delegated with key/add (signed by the
// user's NaCl device key, reverse-signed by the PGP key) can sign later
// links, which are verified against the stored public key and ordered (their
// link ID is sha256 of the signed payload). A link signed by a PGP key the
// user does not hold is refused.
func TestPGPSignedLinks(t *testing.T) {
	privateKeys = newPrivateKeyStore()
	defer func() { privateKeys = newPrivateKeyStore() }()
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	dKey := newTestSigKey(101)
	u := newSelfChainUser(users, "pgpuser", &dKey)
	other := newSelfChainUser(users, "pgpother", nil)
	sess := sessions.Mint(u).Token
	pk, foreign := newTestPGPKey(t, "pgpuser"), newTestPGPKey(t, "mallory")

	keyAdd := func(auth, sig, typ, pub string) int {
		return postForm(t, handleKeyAdd, users, sessions, sc, auth, url.Values{
			"sig": {sig}, "type": {typ}, "public_key": {pub}})
	}
	sigPost := func(auth, sig, inner string) int {
		return postForm(t, handleSigPost, users, sessions, sc, auth, url.Values{
			"sig": {sig}, "sig_inner": {inner}, "type": {"cryptocurrency"}})
	}

	// libkb/delegatekey.go: the new key signs the KeyProof with
	// reverse_sig null, then the device key signs it with reverse_sig set.
	sibkey := func(newKey testPGPKey, revSigner testPGPKey, seqno int, prev []byte) map[string]any {
		body := v1Body("sibkey", u.UID, dKey.kid, map[string]any{"sibkey": map[string]any{"kid": newKey.kid, "reverse_sig": nil}}, seqno, prev)
		rs := revSigner.sign(t, mustJSON(t, body))
		body["body"].(map[string]any)["sibkey"].(map[string]any)["reverse_sig"] = rs
		return body
	}
	if code := keyAdd(sess, dKey.signV1(t, sibkey(pk, foreign, 1, nil)), "sibkey", pk.pub); code != SCKeyBadSig {
		t.Fatalf("sibkey with a reverse_sig by another key: code %d, want %d", code, SCKeyBadSig)
	}
	noRev := v1Body("sibkey", u.UID, dKey.kid, map[string]any{"sibkey": map[string]any{"kid": pk.kid, "reverse_sig": nil}}, 1, nil)
	if code := keyAdd(sess, dKey.signV1(t, noRev), "sibkey", pk.pub); code != SCKeyBadSig {
		t.Fatalf("sibkey without reverse_sig: code %d, want %d", code, SCKeyBadSig)
	}
	if code := keyAdd(sess, dKey.signV1(t, sibkey(pk, pk, 1, nil)), "sibkey", foreign.pub); code != SCSigWrongKey {
		t.Fatalf("sibkey whose public_key is not the delegated key: code %d, want %d", code, SCSigWrongKey)
	}
	del := dKey.signV1(t, sibkey(pk, pk, 1, nil))
	if code := keyAdd(sess, del, "sibkey", pk.pub); code != SCOk {
		t.Fatalf("PGP sibkey delegation: code %d", code)
	}
	if l := sc.UserLinks(u.UID); len(l) != 1 || l[0].PGPPublicKey != pk.pub {
		t.Fatalf("delegation not stored with its public key: %+v", l)
	}
	if !contains(activeKIDs(u, true), pk.kid) {
		t.Fatalf("PGP key %s not active after delegation", pk.kid)
	}
	delPkt, _ := kbcrypto.DecodeArmoredNaclSigInfoPacket(del)
	tail := sha(delPkt.Payload)

	// A V1 link signed by the PGP key.
	v1 := mustJSON(t, v1Body("cryptocurrency", u.UID, pk.kid, map[string]any{"cryptocurrency": map[string]any{"type": "bitcoin"}}, 2, tail))
	if code := sigPost(sess, foreign.sign(t, v1), ""); code != SCKeyBadSig {
		t.Fatalf("link signed by a PGP key the user does not hold: code %d, want %d", code, SCKeyBadSig)
	}
	if code := sigPost(sess, pk.sign(t, mustJSON(t, v1Body("cryptocurrency", u.UID, pk.kid, nil, 2, make([]byte, 32)))), ""); code != SCSigOldSeqno {
		t.Fatalf("PGP link with a wrong prev: code %d, want %d", code, SCSigOldSeqno)
	}
	pgpV1 := pk.sign(t, v1)
	if code := sigPost(sess, pgpV1, ""); code != SCOk {
		t.Fatalf("PGP-signed V1 link: code %d", code)
	}
	l := sc.UserLinks(u.UID)
	if len(l) != 2 || l[1].SigningKID != pk.kid || l[1].SigInner != string(v1) {
		t.Fatalf("PGP link stored as %+v", l[len(l)-1])
	}
	if got := storedLinkID(l[1]); !bytes.Equal(got, sha(v1)) {
		t.Fatalf("PGP link ID %x, want sha256(payload) %x", got, sha(v1))
	}

	// A V2 link: the PGP key signs the msgpack outer link.
	inner := string(mustJSON(t, at(map[string]any{"body": map[string]any{"type": "cryptocurrency", "version": 2,
		"key": map[string]any{"uid": u.UID, "kid": pk.kid}}}, 3, sha(v1))))
	outer, err := msgpackEncode(outerLinkV2Partial2{Version: 2, Seqno: 3, Prev: sha(v1), Curr: sha([]byte(inner)), LinkType: v2TypeCryptocurrency, SeqType: 1})
	if err != nil {
		t.Fatal(err)
	}
	if code := sigPost(sess, pk.sign(t, outer), strings.Replace(inner, `"version":2`, `"version":2,"x":1`, 1)); code != SCKeyBadSig {
		t.Fatalf("V2 PGP link with a tampered sig_inner: code %d, want %d", code, SCKeyBadSig)
	}
	if code := sigPost(sess, pk.sign(t, outer), inner); code != SCOk {
		t.Fatalf("PGP-signed V2 link: code %d", code)
	}

	// A NaCl link chains on top of the PGP one.
	if code := postForm(t, handleFollow, users, sessions, sc, sess, url.Values{"type": {"track"}, "uid": {other.UID},
		"sig": {dKey.signV1(t, v1Body("track", u.UID, dKey.kid, map[string]any{"track": map[string]any{"id": other.UID}}, 4, sha(outer)))}}); code != SCOk {
		t.Fatalf("NaCl link after the PGP link: code %d", code)
	}

	// Another user cannot sign with u's PGP key, even naming themselves.
	oSess := sessions.Mint(other).Token
	if code := sigPost(oSess, pk.sign(t, mustJSON(t, v1Body("cryptocurrency", other.UID, pk.kid, nil, 1, nil))), ""); code != SCKeyBadSig {
		t.Fatalf("other user posting with u's PGP key: code %d, want %d", code, SCKeyBadSig)
	}

	// A self-signed PGP eldest (a PGP-only account) for a user with no
	// eldest yet: the posted public_key is the signer.
	el := newTestPGPKey(t, "pgpother")
	elBody := mustJSON(t, v1Body("eldest", other.UID, el.kid, nil, 1, nil))
	if code := keyAdd(oSess, el.sign(t, elBody), "eldest", foreign.pub); code != SCKeyBadSig {
		t.Fatalf("PGP eldest without its public key: code %d, want %d", code, SCKeyBadSig)
	}
	if code := keyAdd(oSess, el.sign(t, elBody), "eldest", el.pub); code != SCOk {
		t.Fatalf("PGP eldest: code %d", code)
	}
	if code := keyAdd(oSess, foreign.sign(t, mustJSON(t, v1Body("eldest", other.UID, foreign.kid, nil, 2, sha(elBody)))), "eldest", foreign.pub); code != SCSigWrongKey {
		t.Fatalf("second eldest: code %d, want %d", code, SCSigWrongKey)
	}
	if code := sigPost(oSess, el.sign(t, mustJSON(t, v1Body("cryptocurrency", other.UID, el.kid, nil, 2, sha(elBody)))), ""); code != SCOk {
		t.Fatalf("link signed by the PGP eldest: code %d", code)
	}
}

// TestKeyAddPushSecretOnly: upstream's pgp import --push-secret path posts
// only the encrypted private key; it stores it and adds no chain link.
func TestKeyAddPushSecretOnly(t *testing.T) {
	privateKeys = newPrivateKeyStore()
	defer func() { privateKeys = newPrivateKeyStore() }()
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	dKey := newTestSigKey(111)
	u := newSelfChainUser(users, "pushsecret", &dKey)
	if code := postForm(t, handleKeyAdd, users, sessions, sc, dKey.nist(t, u.UID), url.Values{"private_key": {"P3SKB-BLOB"}}); code != SCOk {
		t.Fatalf("push secret only: code %d", code)
	}
	if k, ok := privateKeys.Get(u.UID); !ok || k.armored != "P3SKB-BLOB" || len(sc.UserLinks(u.UID)) != 0 {
		t.Fatalf("stored %+v ok=%v, %d links", k, ok, len(sc.UserLinks(u.UID)))
	}
	if code := postForm(t, handleKeyAdd, users, sessions, sc, dKey.nist(t, u.UID), url.Values{}); code != SCInputError {
		t.Fatalf("empty key/add: code %d, want %d", code, SCInputError)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestKeylessUserEldestThenFollow mirrors the integration harness's
// chainSigner: a website-signup user (no keys) posts a self-signed NaCl
// eldest with key/add on a session token, then signed track/untrack links.
func TestKeylessUserEldestThenFollow(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	u := newSelfChainUser(users, "keyless", nil)
	target := newSelfChainUser(users, "keylesstarget", nil)
	sess := sessions.Mint(u).Token
	k := newTestSigKey(131)
	unsignedFollow := url.Values{"uid": {target.UID}, "type": {"track"}}
	if code := postForm(t, handleFollow, users, sessions, sc, sess, unsignedFollow); code != SCKeyBadSig {
		t.Fatalf("unsigned follow: code %d, want %d", code, SCKeyBadSig)
	}
	el := v1Body("eldest", u.UID, k.kid, nil, 1, nil)
	if code := postForm(t, handleKeyAdd, users, sessions, sc, sess, url.Values{"sig": {k.signV1(t, el)}, "type": {"eldest"}, "public_key": {k.kid}}); code != SCOk {
		t.Fatalf("eldest: code %d", code)
	}
	prev := sha(mustJSON(t, el))
	for i, typ := range []string{"track", "untrack", "track"} {
		body := v1Body(typ, u.UID, k.kid, map[string]any{typ: map[string]any{"id": target.UID}}, i+2, prev)
		if code := postForm(t, handleFollow, users, sessions, sc, sess, url.Values{"sig": {k.signV1(t, body)}, "signing_kid": {k.kid}, "type": {typ}, "uid": {target.UID}}); code != SCOk {
			t.Fatalf("%s %d: code %d", typ, i, code)
		}
		prev = sha(mustJSON(t, body))
	}
	if n := len(sc.UserLinks(u.UID)); n != 4 {
		t.Fatalf("%d links, want 4", n)
	}
}
