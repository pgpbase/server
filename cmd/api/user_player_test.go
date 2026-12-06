// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/keybase/client/go/kbcrypto"
)

// userChainFixture builds realistic V1 user links for a self-chain user, the
// way libkb/kbsig.go signs them, and posts them.
type userChainFixture struct {
	t        *testing.T
	users    *UserStore
	sessions *Sessions
	sc       *SigchainStore
	u        *User
	seqno    int
	prev     []byte
}

func newUserChainFixture(t *testing.T, name string) *userChainFixture {
	users := NewUserStore()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	return &userChainFixture{t: t, users: users, sessions: NewSessions(), sc: sc,
		u: newSelfChainUser(users, name, nil), seqno: 1}
}

// link builds the next link of type typ signed by k, with section added to
// its body, without posting it.
func (f *userChainFixture) link(k testSigKey, typ string, sections map[string]any) map[string]any {
	body := map[string]any{"type": typ, "version": 1, "key": map[string]any{"uid": f.u.UID, "kid": k.kid}}
	for name, v := range sections {
		body[name] = v
	}
	return at(map[string]any{"body": body, "tag": "signature"}, f.seqno, f.prev)
}

// sign signs body with k and returns the posted form.
func (f *userChainFixture) sign(k testSigKey, body map[string]any) map[string]any {
	typ := body["body"].(map[string]any)["type"].(string)
	return map[string]any{"sig": k.signV1(f.t, body), "signing_kid": k.kid, "type": typ}
}

// post posts link with key/multi authenticated by auth and, if it is
// accepted, advances the fixture's tail.
func (f *userChainFixture) post(auth string, link map[string]any) int {
	code := postLinks(f.t, handleKeyMulti, f.users, f.sessions, f.sc, auth, map[string]any{"sigs": []any{link}})
	if code == SCOk {
		f.seqno++
		f.prev = linkIDOf(f.t, link)
	}
	return code
}

// appendDirect stores link through AppendOrdered (the ordering and replay
// step) without the endpoint's authorization, to show what the replay alone
// refuses.
func (f *userChainFixture) appendDirect(link map[string]any) *linkAuthError {
	pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(link["sig"].(string))
	if err != nil {
		f.t.Fatal(err)
	}
	pos, err := linkPositionFromPayload(pkt.Payload, string(pkt.Payload))
	if err != nil {
		f.t.Fatal(err)
	}
	l := &SigchainLink{Type: link["type"].(string), Sig: link["sig"].(string), SigningKID: link["signing_kid"].(string),
		SigInner: string(pkt.Payload), UID: f.u.UID, Version: 1}
	_, aerr := f.sc.AppendOrdered([]orderedLink{{Link: l, Pos: pos}}, userChainBase(f.u, f.sc))
	if aerr == nil {
		f.seqno++
		f.prev = pos.ID
	}
	return aerr
}

func (f *userChainFixture) eldest(k testSigKey, devID string) map[string]any {
	return f.sign(k, f.link(k, "eldest", map[string]any{
		"device": map[string]any{"id": devID, "kid": k.kid, "type": "desktop", "name": "first", "status": 1}}))
}

// sibkey is a sibkey link delegating newKey, signed by signer, with
// newKey's reverse signature (libkb/delegatekey.go).
func (f *userChainFixture) sibkey(signer, newKey testSigKey, devID string) map[string]any {
	body := f.link(signer, "sibkey", map[string]any{
		"sibkey": map[string]any{"kid": newKey.kid, "reverse_sig": nil},
		"device": map[string]any{"id": devID, "kid": newKey.kid, "type": "desktop", "name": devID[:6], "status": 1}})
	body["body"].(map[string]any)["sibkey"].(map[string]any)["reverse_sig"] = newKey.signV1(f.t, body)
	return f.sign(signer, body)
}

func (f *userChainFixture) subkey(signer testSigKey, kid, parent string) map[string]any {
	return f.sign(signer, f.link(signer, "subkey", map[string]any{
		"subkey": map[string]any{"kid": kid, "parent_kid": parent}}))
}

func (f *userChainFixture) revoke(signer testSigKey, kids ...string) map[string]any {
	return f.sign(signer, f.link(signer, "revoke", map[string]any{"revoke": map[string]any{"kids": kids}}))
}

func (f *userChainFixture) authenticates(k testSigKey) bool {
	return callerFor(f.users, f.sessions, k.nist(f.t, f.u.UID)) == f.u.Username
}

func encKID(b byte) string {
	return "0121" + strings.Repeat(string("0123456789abcdef"[b%16])+"1", 32) + "0a"
}

func TestNewComputedKeyFamily(t *testing.T) {
	ckf, err := newComputedKeyFamily(userPlayerG(), nil)
	if err != nil || ckf == nil {
		t.Fatalf("libkb.ComputedKeyFamily layout changed: %v", err)
	}
}

// TestUserPlayerKeyFamilyRules: links are replayed with libkb's key family
// rules on top of the endpoint's own checks.
func TestUserPlayerKeyFamilyRules(t *testing.T) {
	f := newUserChainFixture(t, "kfuser")
	e, d, x := newTestSigKey(141), newTestSigKey(142), newTestSigKey(143)
	sess := f.sessions.Mint(f.u).Token

	if code := f.post(sess, f.eldest(e, "a1414141414141414141414141414118")); code != SCOk {
		t.Fatalf("eldest: code %d", code)
	}
	// A sibkey without a valid reverse signature does not replay.
	bad := f.link(e, "sibkey", map[string]any{"sibkey": map[string]any{"kid": d.kid, "reverse_sig": x.signV1(t, map[string]any{"x": 1})}})
	if code := f.post(e.nist(t, f.u.UID), f.sign(e, bad)); code != SCKeyBadSig {
		t.Fatalf("sibkey with a bad reverse_sig: code %d, want %d", code, SCKeyBadSig)
	}
	if code := f.post(e.nist(t, f.u.UID), f.sibkey(e, d, "b1424242424242424242424242424218")); code != SCOk {
		t.Fatalf("sibkey: code %d", code)
	}
	if !f.authenticates(d) || !slices.Contains(activeKIDs(f.u, false), d.kid) {
		t.Fatalf("delegated sibkey not active: %v", activeKIDs(f.u, false))
	}

	// Subkeys hang off an active sibkey.
	sub1, sub2 := encKID(1), encKID(2)
	if code := f.post(d.nist(t, f.u.UID), f.subkey(d, sub1, d.kid)); code != SCOk {
		t.Fatalf("subkey under a sibkey: code %d", code)
	}
	if code := f.post(d.nist(t, f.u.UID), f.subkey(d, sub2, sub1)); code != SCInputError {
		t.Fatalf("subkey under a subkey: code %d, want %d", code, SCInputError)
	}
	if code := f.post(d.nist(t, f.u.UID), f.subkey(d, sub2, x.kid)); code != SCInputError {
		t.Fatalf("subkey under an unknown key: code %d, want %d", code, SCInputError)
	}

	// Revoking d: it stops authenticating, and its subkey goes with it
	// only if revoked too.
	if code := f.post(e.nist(t, f.u.UID), f.revoke(e, d.kid, sub1)); code != SCOk {
		t.Fatalf("revoke: code %d", code)
	}
	if f.authenticates(d) {
		t.Fatalf("revoked sibkey still authenticates")
	}
	if act := activeKIDs(f.u, false); slices.Contains(act, d.kid) || slices.Contains(act, sub1) || !slices.Contains(act, e.kid) {
		t.Fatalf("active keys after revoke: %v", act)
	}

	// A sibkey delegated by the revoked key: the endpoint refuses the
	// signer, and so does libkb's replay on its own.
	if code := f.post(sess, f.sibkey(d, x, "c1434343434343434343434343434318")); code != SCSigWrongKey {
		t.Fatalf("sibkey signed by a revoked key: code %d, want %d", code, SCSigWrongKey)
	}
	if aerr := f.appendDirect(f.sibkey(d, x, "c1434343434343434343434343434318")); aerr == nil || aerr.code != SCSigWrongKey {
		t.Fatalf("replay of a sibkey signed by a revoked key: %+v, want SIG_WRONG_KEY", aerr)
	}

	// libkb does not refuse revoking a revoked or an unknown key (RevokeKid
	// is a no-op for them), so neither does the server.
	if code := f.post(e.nist(t, f.u.UID), f.revoke(e, d.kid)); code != SCOk {
		t.Fatalf("revoking a revoked key: code %d", code)
	}
	if code := f.post(e.nist(t, f.u.UID), f.revoke(e, x.kid)); code != SCOk {
		t.Fatalf("revoking an unknown key: code %d", code)
	}
	if !f.authenticates(e) || f.authenticates(d) || f.authenticates(x) {
		t.Fatalf("key set after no-op revokes: %v", activeKIDs(f.u, true))
	}
	if n := len(f.sc.UserLinks(f.u.UID)); n != f.seqno-1 {
		t.Fatalf("%d links stored, fixture at seqno %d", n, f.seqno)
	}
}

// TestUserPlayerReset: an eldest link after the first starts a new subchain;
// only its keys are active. (The endpoints do not accept a reset eldest, as
// account resets are not modeled; the replay does.)
func TestUserPlayerReset(t *testing.T) {
	f := newUserChainFixture(t, "resetuser")
	e1, d, e2 := newTestSigKey(151), newTestSigKey(152), newTestSigKey(153)
	if aerr := f.appendDirect(f.eldest(e1, "a1515151515151515151515151515118")); aerr != nil {
		t.Fatalf("eldest: %+v", aerr)
	}
	if aerr := f.appendDirect(f.sibkey(e1, d, "b1525252525252525252525252525218")); aerr != nil {
		t.Fatalf("sibkey: %+v", aerr)
	}
	if !f.authenticates(d) {
		t.Fatalf("sibkey not active before the reset")
	}
	if aerr := f.appendDirect(f.eldest(e2, "c1535353535353535353535353535318")); aerr != nil {
		t.Fatalf("re-key eldest: %+v", aerr)
	}
	if f.authenticates(e1) || f.authenticates(d) || !f.authenticates(e2) {
		t.Fatalf("active keys after the reset: %v", activeKIDs(f.u, true))
	}
	if eldest, seqno := selfChainEldest(f.sc.UserLinks(f.u.UID)); eldest != e2.kid || seqno != 3 {
		t.Fatalf("eldest %s@%d", eldest, seqno)
	}
	// The old subchain's keys cannot sign on the new one.
	if aerr := f.appendDirect(f.sibkey(d, newTestSigKey(154), "d1545454545454545454545454545418")); aerr == nil || aerr.code != SCSigWrongKey {
		t.Fatalf("old-subchain key signing after the reset: %+v", aerr)
	}
	// A link of the new subchain naming the old eldest does not replay.
	stale := f.link(e2, "sibkey", map[string]any{"sibkey": map[string]any{"kid": d.kid, "reverse_sig": nil}})
	stale["body"].(map[string]any)["key"].(map[string]any)["eldest_kid"] = e1.kid
	stale["body"].(map[string]any)["sibkey"].(map[string]any)["reverse_sig"] = d.signV1(t, stale)
	if aerr := f.appendDirect(f.sign(e2, stale)); aerr == nil {
		t.Fatalf("link naming the replaced eldest accepted")
	}
}

// TestUserPlayerRestart: the key state is rebuilt from the stored links
// after a restart, and a stored chain that does not replay blocks appends.
func TestUserPlayerRestart(t *testing.T) {
	f := newUserChainFixture(t, "restartuser")
	e, d := newTestSigKey(161), newTestSigKey(162)
	if code := f.post(f.sessions.Mint(f.u).Token, f.eldest(e, "a1616161616161616161616161616118")); code != SCOk {
		t.Fatalf("eldest: code %d", code)
	}
	if code := f.post(e.nist(t, f.u.UID), f.sibkey(e, d, "b1626262626262626262626262626218")); code != SCOk {
		t.Fatalf("sibkey: code %d", code)
	}
	if code := f.post(e.nist(t, f.u.UID), f.revoke(e, d.kid)); code != SCOk {
		t.Fatalf("revoke: code %d", code)
	}
	want := activeKIDs(f.u, false)

	snap, err := f.sc.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sc2 := NewSigchainStore()
	if err := sc2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	useGlobalStores(t, f.users, sc2)
	f.sc = sc2
	if len(sc2.userKeys) != 0 {
		t.Fatalf("key state persisted")
	}
	if got := activeKIDs(f.u, false); !slices.Equal(got, want) || slices.Contains(got, d.kid) {
		t.Fatalf("after restart: %v, want %v", got, want)
	}
	if st := sc2.userKeys[f.u.UID]; st == nil || !st.verified || st.links != 3 {
		t.Fatalf("key state not rebuilt: %+v", st)
	}
	if code := f.post(e.nist(t, f.u.UID), f.subkey(e, encKID(3), e.kid)); code != SCOk {
		t.Fatalf("append after restart: code %d", code)
	}

	// A link stored without the checks (Accept) that breaks the chain.
	junk := f.link(e, "track", map[string]any{"track": map[string]any{"id": f.u.UID}})
	junk["body"].(map[string]any)["key"].(map[string]any)["username"] = "someoneelse"
	j := f.sign(e, junk)
	pkt, _ := kbcrypto.DecodeArmoredNaclSigInfoPacket(j["sig"].(string))
	sc2.Accept(&SigchainLink{Type: "track", Sig: j["sig"].(string), SigningKID: e.kid, SigInner: string(pkt.Payload), UID: f.u.UID, Version: 1})
	f.seqno++
	f.prev = sha(pkt.Payload)
	if code := f.post(e.nist(t, f.u.UID), f.subkey(e, encKID(4), e.kid)); code != SCGeneric {
		t.Fatalf("append on a chain that does not replay: code %d, want %d", code, SCGeneric)
	}
	// Authentication falls back to the links' revoke sections.
	if !f.authenticates(e) || f.authenticates(d) {
		t.Fatalf("fallback key set: %v", activeKIDs(f.u, true))
	}
}
