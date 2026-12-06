// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// pukLink is a per_user_key link at (seqno, prev) signed by k for uid; gen
// makes otherwise identical links distinct.
func pukLink(t *testing.T, k testSigKey, uid string, gen, seqno int, prev []byte) map[string]any {
	body := at(map[string]any{"body": map[string]any{
		"type": "per_user_key", "version": 1, "key": map[string]any{"uid": uid, "kid": k.kid},
		"per_user_key": map[string]any{"generation": gen},
	}}, seqno, prev)
	return map[string]any{"sig": k.signV1(t, body), "signing_kid": k.kid, "type": "per_user_key"}
}

func sigsOf(links ...map[string]any) map[string]any {
	sigs := make([]any, len(links))
	for i := range links {
		sigs[i] = links[i]
	}
	return map[string]any{"sigs": sigs}
}

// TestUserChainOrdering: a user link must sit at the chain's tail seqno + 1
// and name the tail's link ID as prev; a batch must chain internally and is
// stored all-or-nothing.
func TestUserChainOrdering(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	u := newSelfChainUser(users, "orduser", nil)
	sess := sessions.Mint(u).Token
	k := newTestSigKey(51)
	post := func(links ...map[string]any) int {
		return postLinks(t, handleKeyMulti, users, sessions, sc, sess, sigsOf(links...))
	}

	// A first link may not carry a prev.
	elBody := func(seqno int, prev []byte) map[string]any {
		body := at(map[string]any{"body": map[string]any{
			"type": "eldest", "version": 1, "key": map[string]any{"uid": u.UID, "kid": k.kid},
		}}, seqno, prev)
		return map[string]any{"sig": k.signV1(t, body), "signing_kid": k.kid, "type": "eldest"}
	}
	if code := post(elBody(1, make([]byte, 32))); code != SCSigBadTotalOrder {
		t.Fatalf("first link with a prev: code %d, want %d", code, SCSigBadTotalOrder)
	}
	if code := post(elBody(2, nil)); code != SCSigBadTotalOrder {
		t.Fatalf("first link at seqno 2: code %d, want %d", code, SCSigBadTotalOrder)
	}
	el := elBody(1, nil)
	if code := post(el); code != SCOk {
		t.Fatalf("eldest: code %d", code)
	}
	a := pukLink(t, k, u.UID, 1, 2, linkIDOf(t, el))
	if code := post(a); code != SCOk {
		t.Fatalf("link 2: code %d", code)
	}
	// Fork: another link at seqno 2 on top of the eldest.
	if code := post(pukLink(t, k, u.UID, 9, 2, linkIDOf(t, el))); code != SCSigOldSeqno {
		t.Fatalf("fork at seqno 2: code %d, want %d", code, SCSigOldSeqno)
	}
	// Right seqno, wrong prev.
	if code := post(pukLink(t, k, u.UID, 9, 3, linkIDOf(t, el))); code != SCSigOldSeqno {
		t.Fatalf("wrong prev: code %d, want %d", code, SCSigOldSeqno)
	}
	// Seqno gap.
	if code := post(pukLink(t, k, u.UID, 9, 5, linkIDOf(t, a))); code != SCSigBadTotalOrder {
		t.Fatalf("seqno gap: code %d, want %d", code, SCSigBadTotalOrder)
	}
	// A retried post of an accepted link is still acknowledged.
	if code := post(a); code != SCOk || len(sc.UserLinks(u.UID)) != 2 {
		t.Fatalf("retry: code %d, %d links", code, len(sc.UserLinks(u.UID)))
	}
	// A proper multi-link batch.
	b := pukLink(t, k, u.UID, 2, 3, linkIDOf(t, a))
	c := pukLink(t, k, u.UID, 3, 4, linkIDOf(t, b))
	if code := post(b, c); code != SCOk || len(sc.UserLinks(u.UID)) != 4 {
		t.Fatalf("chained batch: code %d, %d links", code, len(sc.UserLinks(u.UID)))
	}
	// A batch whose second link does not chain to the first is refused as a
	// whole: the valid first link is not stored either.
	d := pukLink(t, k, u.UID, 4, 5, linkIDOf(t, c))
	e := pukLink(t, k, u.UID, 5, 6, linkIDOf(t, c))
	if code := post(d, e); code != SCSigOldSeqno || len(sc.UserLinks(u.UID)) != 4 {
		t.Fatalf("broken batch: code %d, %d links", code, len(sc.UserLinks(u.UID)))
	}
	// The tail the server serves is what the next link chains to.
	if got := storedLinkID(sc.UserLinks(u.UID)[3]); hex.EncodeToString(got) != hex.EncodeToString(linkIDOf(t, c)) {
		t.Fatalf("stored tail id %x, want %x", got, linkIDOf(t, c))
	}
}

// TestTeamChainOrdering: team links extend their team chain; two admins
// racing from the same tail cannot both land (the loser gets SCSigOldSeqno,
// which teams.RetryIfPossible retries); a batch spanning a parent and a new
// subteam chains each chain separately; a V2 link whose inner seqno/prev
// disagree with its signed outer link is refused.
func TestTeamChainOrdering(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	aKey, bKey := newTestSigKey(61), newTestSigKey(62)
	alice := newTeamTestUser(users, "oalice", aKey)
	bob := newTeamTestUser(users, "obob", bKey)
	T, S := rootTeamID("ordteam"), "dddddddddddddddddddddddddddddd25"
	post := func(auth string, links ...map[string]any) int {
		return postLinks(t, handleSigMulti, users, sessions, sc, auth, sigsOf(links...))
	}
	aNIST := func() string { return aKey.nist(t, alice.UID) }

	if code := post(aNIST(), teamLink(t, aKey, alice.UID, "team.root", T, map[string]any{"name": "ordteam",
		"members": map[string]any{"owner": []string{alice.UID + "%1"}}}, 2, nil)); code != SCSigBadTotalOrder {
		t.Fatalf("team.root at seqno 2: code %d, want %d", code, SCSigBadTotalOrder)
	}
	root := teamLink(t, aKey, alice.UID, "team.root", T, map[string]any{"name": "ordteam",
		"members": map[string]any{"owner": []string{alice.UID + "%1"}}}, 1, nil)
	if code := post(aNIST(), root); code != SCOk {
		t.Fatalf("team.root: code %d", code)
	}
	addBob := teamLink(t, aKey, alice.UID, "team.change_membership", T, map[string]any{
		"members": map[string]any{"admin": []string{bob.UID + "%1"}}}, 2, linkIDOf(t, root))
	if code := post(aNIST(), addBob); code != SCOk {
		t.Fatalf("add bob: code %d", code)
	}
	// Bob builds on a stale view (tail = root): refused.
	stale := teamLink(t, bKey, bob.UID, "team.settings", T, map[string]any{"settings": map[string]any{"open": map[string]any{"enabled": true}}}, 2, linkIDOf(t, root))
	if code := post(bKey.nist(t, bob.UID), stale); code != SCSigOldSeqno {
		t.Fatalf("stale team link: code %d, want %d", code, SCSigOldSeqno)
	}
	// V2 inner seqno/prev must match the signed outer link.
	good := teamLink(t, bKey, bob.UID, "team.settings", T, map[string]any{"settings": map[string]any{}}, 3, linkIDOf(t, addBob))
	var inner map[string]any
	_ = json.Unmarshal([]byte(good["sig_inner"].(string)), &inner)
	inner["seqno"] = 7
	raw, _ := json.Marshal(inner)
	lying := map[string]any{}
	for k, v := range good {
		lying[k] = v
	}
	lying["sig_inner"] = string(raw)
	lying["sig"] = bKey.signV2(t, string(raw), v2TypeTeamSettings, 3, linkIDOf(t, addBob))
	if code := post(bKey.nist(t, bob.UID), lying); code != SCKeyBadSig {
		t.Fatalf("inner/outer seqno mismatch: code %d, want %d", code, SCKeyBadSig)
	}
	if code := post(bKey.nist(t, bob.UID), good); code != SCOk {
		t.Fatalf("bob's fresh link: code %d", code)
	}
	// Subteam creation posts the parent's new_subteam and the child's
	// subteam_head in one batch: two chains, each ordered on its own.
	newSub := teamLink(t, aKey, alice.UID, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "ordteam.sub"}}, 4, linkIDOf(t, good))
	head := teamLink(t, aKey, alice.UID, "team.subteam_head", S, map[string]any{"name": "ordteam.sub",
		"parent": map[string]any{"id": T, "seqno": 4, "seq_type": 3}, "members": map[string]any{}}, 1, nil)
	if code := post(aNIST(), newSub, head); code != SCOk {
		t.Fatalf("subteam batch: code %d", code)
	}
	if len(sc.TeamLinks(T)) != 4 || len(sc.TeamLinks(S)) != 1 {
		t.Fatalf("chains: parent %d child %d", len(sc.TeamLinks(T)), len(sc.TeamLinks(S)))
	}
	// The merkle tail the server publishes is the last posted link's ID.
	ids, tails := sc.TeamChainTails()
	for i, id := range ids {
		if id == T && (tails[i].Seqno != 4 || tails[i].LinkID != hex.EncodeToString(linkIDOf(t, newSub))) {
			t.Fatalf("merkle tail %+v, want seqno 4 id %x", tails[i], linkIDOf(t, newSub))
		}
	}
}

// TestConcurrentPostsCannotBothExtendTail: many admins post a different link
// on the same tail at once; exactly one lands.
func TestConcurrentPostsCannotBothExtendTail(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	aKey := newTestSigKey(71)
	alice := newTeamTestUser(users, "calice", aKey)
	T := rootTeamID("raceteam")
	root := teamLink(t, aKey, alice.UID, "team.root", T, map[string]any{"name": "raceteam",
		"members": map[string]any{"owner": []string{alice.UID + "%1"}}}, 1, nil)
	if code := postLinks(t, handleSigMulti, users, sessions, sc, aKey.nist(t, alice.UID), sigsOf(root)); code != SCOk {
		t.Fatalf("team.root: code %d", code)
	}
	const n = 16
	links := make([]map[string]any, n)
	auths := make([]string, n)
	for i := range links {
		links[i] = teamLink(t, aKey, alice.UID, "team.change_membership", T, map[string]any{
			"members": map[string]any{"reader": []string{fmt.Sprintf("%030x19%%1", i)}}}, 2, linkIDOf(t, root))
		auths[i] = aKey.nist(t, alice.UID)
	}
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range links {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			raw, _ := json.Marshal(sigsOf(links[i]))
			req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/sig/multi.json", strings.NewReader(string(raw)))
			req.Header.Set("X-Keybase-Session", auths[i])
			w := httptest.NewRecorder()
			handleSigMulti(w, req, users, sessions, sc)
			var env struct {
				Status AppStatus `json:"status"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &env)
			codes[i] = env.Status.Code
		}(i)
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, c := range codes {
		switch c {
		case SCOk:
			ok++
		case SCSigOldSeqno:
		default:
			t.Fatalf("unexpected code %d", c)
		}
	}
	if ok != 1 || len(sc.TeamLinks(T)) != 2 {
		t.Fatalf("%d posts won, chain has %d links; want exactly 1 and 2", ok, len(sc.TeamLinks(T)))
	}
}

// TestSeededUserOrdering: a seeded user's chain starts with the 4 synthesized
// bootstrap links, so the first posted link sits at seqno 5 and chains to
// the bootstrap subkey link. sig/post verifies and orders its link the same
// way; a PGP sig that verifies with none of the user's keys is refused.
func TestSeededUserOrdering(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	alice, _ := users.ByUsername("alice")
	k := seededEldestKey("alice")
	tail, err := hex.DecodeString(userChainTailHex(alice.Username, alice.UID))
	if err != nil || len(tail) == 0 {
		t.Fatalf("bootstrap tail: %v", err)
	}
	post := func(links ...map[string]any) int {
		return postLinks(t, handleSigMulti, users, sessions, sc, k.nist(t, alice.UID), sigsOf(links...))
	}
	if code := post(pukLink(t, k, alice.UID, 1, 1, nil)); code != SCSigOldSeqno {
		t.Fatalf("seeded user link at seqno 1: code %d, want %d", code, SCSigOldSeqno)
	}
	if code := post(pukLink(t, k, alice.UID, 1, 5, make([]byte, 32))); code != SCSigOldSeqno {
		t.Fatalf("seeded user link with a wrong prev: code %d, want %d", code, SCSigOldSeqno)
	}
	l5 := pukLink(t, k, alice.UID, 1, 5, tail)
	if code := post(l5); code != SCOk {
		t.Fatalf("seeded user link at seqno 5: code %d", code)
	}

	sigPost := func(sig, inner string) int {
		form := url.Values{"sig": {sig}, "sig_inner": {inner}, "signing_kid": {k.kid}, "type": {"cryptocurrency"}}
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/sig/post.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Keybase-Session", sessions.Mint(alice).Token)
		w := httptest.NewRecorder()
		handleSigPost(w, req, users, sessions, sc)
		return envelopeCode(t, w)
	}
	v2 := func(seqno int, prev []byte) (string, string) {
		raw, _ := json.Marshal(at(map[string]any{"body": map[string]any{"type": "cryptocurrency", "version": 2,
			"key": map[string]any{"uid": alice.UID, "kid": k.kid}}}, seqno, prev))
		// A user link's outer link has seq_type 1 (public).
		outer, err := msgpackEncode(outerLinkV2Partial2{Version: 2, Seqno: int64(seqno), Prev: prev, Curr: sha(raw), LinkType: v2TypeCryptocurrency, SeqType: 1})
		if err != nil {
			t.Fatal(err)
		}
		sig, _, err := k.priv.SignToStringV0(outer, k.pub)
		if err != nil {
			t.Fatal(err)
		}
		return sig, string(raw)
	}
	if code := sigPost(v2(5, tail)); code != SCSigOldSeqno {
		t.Fatalf("sig/post fork at seqno 5: code %d, want %d", code, SCSigOldSeqno)
	}
	if code := sigPost(v2(6, linkIDOf(t, l5))); code != SCOk || len(sc.UserLinks(alice.UID)) != 2 {
		t.Fatalf("sig/post at seqno 6: code %d, %d links", code, len(sc.UserLinks(alice.UID)))
	}
	if code := sigPost("-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----", `{"body":{"type":"cryptocurrency"}}`); code != SCKeyBadSig || len(sc.UserLinks(alice.UID)) != 2 {
		t.Fatalf("unverifiable PGP sig/post: code %d, %d links", code, len(sc.UserLinks(alice.UID)))
	}
}
