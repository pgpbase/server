// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	std64 "encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSigMultiAcceptAndStore exercises the Bucket A surface: POST a body
// shaped like the production sig/multi payload, then confirm the store
// holds one link for the team.
func TestSigMultiAcceptAndStore(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	teams := NewTeamStore()
	teams.Seed()
	sessions := NewSessions()
	kex := NewKexStore()
	merkle := NewMerkleSigner(users)
	sigchain := NewSigchainStore()

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			writeEnvelope(w, http.StatusNotFound,
				statusErr(SCNotFound, "NOT_FOUND", "unknown: "+endpoint), nil)
			return
		}
		h(w, r, users, sessions, teams, kex, merkle, sigchain)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1) GET sig/multi returns empty sigs.
	resp, err := http.Get(srv.URL + apiURIPathPrefix + "/sig/multi.json")
	if err != nil {
		t.Fatalf("GET sig/multi: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var got map[string]interface{}
	_ = json.Unmarshal(body, &got)
	if sigs, _ := got["sigs"].([]interface{}); len(sigs) != 0 {
		t.Fatalf("GET sig/multi: expected empty sigs, got %d", len(sigs))
	}

	// 2) POST a payload shaped like the captured team.root link, signed by a
	// device key of alice and authenticated with her session (sig/multi now
	// refuses unauthenticated or unsigned links).
	useGlobalStores(t, users, sigchain)
	alice, _ := users.ByUsername("alice")
	devKey := newTestSigKey(99)
	_ = users.AddDevice("alice", &Device{DeviceID: "99999999999999999999999999999918", Name: "smoke", Type: "desktop", SigningKID: devKey.kid})
	link := teamLink(t, devKey, alice.UID, "team.root", "5e1f0000000000000000000000000024",
		map[string]any{"name": "smoke-team", "members": map[string]any{"owner": []string{alice.UID + "%1"}}}, 1, nil)
	post := map[string]interface{}{
		"per_team_key": map[string]interface{}{
			"generation":     1,
			"encrypting_kid": "0121deadbeefcafe",
		},
		"sigs": []map[string]interface{}{link},
	}
	b, _ := json.Marshal(post)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+apiURIPathPrefix+"/sig/multi.json", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Keybase-Session", sessions.Mint(alice).Token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST sig/multi: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode POST response: %v (body=%s)", err, string(body))
	}
	if st, _ := got["status"].(map[string]interface{}); st["code"] != float64(0) {
		t.Fatalf("POST sig/multi: status not OK: %v", got)
	}

	// 3) Store now has one link under the team_id.
	links := sigchain.TeamLinks("5e1f0000000000000000000000000024")
	if len(links) != 1 {
		t.Fatalf("expected 1 team link stored, got %d", len(links))
	}
	if links[0].Type != "team.root" {
		t.Fatalf("link type mismatch: %s", links[0].Type)
	}

	// 4) Snapshot/Restore round-trip survives.
	snap, err := sigchain.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	dst := NewSigchainStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if len(dst.TeamLinks("5e1f0000000000000000000000000024")) != 1 {
		t.Fatalf("link did not survive snapshot/restore")
	}
}

// TestMerkleRootCorpusFields verifies the corpus-shaped cosmetic fields
// (ctime, ctime_string, hash, hash160, hash_meta, payload_hash, txid) are
// emitted and look right.
func TestMerkleRootCorpusFields(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	signer := NewMerkleSigner(users)
	body, err := signer.IssueRoot()
	if err != nil {
		t.Fatalf("IssueRoot: %v", err)
	}
	required := []string{"ctime", "ctime_string", "hash", "hash160", "hash_meta", "payload_hash", "txid", "seqno", "sigs", "payload_json"}
	for _, k := range required {
		if _, ok := body[k]; !ok {
			t.Fatalf("merkle root response missing %q", k)
		}
	}
	if s := body["hash"].(string); len(s) != 128 {
		t.Fatalf("hash should be 128 hex (sha512), got %d", len(s))
	}
	if s := body["hash160"].(string); len(s) != 40 {
		t.Fatalf("hash160 should be 40 hex (sha1), got %d", len(s))
	}
	if s := body["hash_meta"].(string); len(s) != 64 {
		t.Fatalf("hash_meta should be 64 hex (sha256), got %d", len(s))
	}
	if body["hash_meta"] != body["payload_hash"] {
		t.Fatalf("payload_hash should equal hash_meta (both sha256(payload))")
	}
}

// TestSigchainStoreTeamBoxesSurviveSnapshot confirms that the per-user
// team-key boxes posted via sig/multi survive a Snapshot/Restore cycle.
// Without persistence, daemons would lose access to their team keys after
// every server restart (reproducing the "no key box from server" wall).
func TestSigchainStoreTeamBoxesSurviveSnapshot(t *testing.T) {
	src := NewSigchainStore()
	teamID := "5e1f0000000000000000000000000024"
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	box := &PerUserTeamBox{
		NonceB64:        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		SenderKID:       "012001020304",
		Generation:      1,
		CtextB64:        "Y2lwaGVydGV4dA==",
		PerUserKeySeqno: 3,
	}
	src.teamBoxes[teamID] = map[string]*PerUserTeamBox{uid: box}

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	dst := NewSigchainStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, ok := dst.TeamBox(teamID, uid)
	if !ok {
		t.Fatalf("team box missing after restore")
	}
	if got.NonceB64 != box.NonceB64 || got.SenderKID != box.SenderKID ||
		got.Generation != box.Generation || got.CtextB64 != box.CtextB64 ||
		got.PerUserKeySeqno != box.PerUserKeySeqno {
		t.Fatalf("team box drift: got %+v want %+v", got, box)
	}
}

// TestIngestTeamBoxes_CapturesPrevs pins that the per_team_key.prev field
// (set on PTK rotations gen>1) is parsed out of the sig/multi raw block,
// stored under (team_id, generation), and round-trips through Snapshot/
// Restore. This is the wire half of the bob-rejoins-after-rotation fix
// — without prevs, the daemon's loader2 walls with
// "unexpected nil PerTeamKeySeedsUnverified at 1".
func TestIngestTeamBoxes_CapturesPrevs(t *testing.T) {
	s := NewSigchainStore()
	teamID := "5e1f0000000000000000000000000024"
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	// A minimal per_team_key wire block with gen=2 + prev set. The boxes
	// map is required (IngestTeamBoxes parses it via parsePerTeamKeyBoxes
	// which errors on empty boxes), so we ship a single fake box for uid.
	// 4-element toarray msgpack matching perTeamSharedSecretBoxStruct:
	// [Version=1, PerUserKeySeqno=3, NonceCounter=0, Ctext=[]byte{0,1}].
	encodedBox := "lAEDAMQCAAE=" // base64 of msgpack(1, 3, 0, [0x00, 0x01]) toarray
	prev2 := "PrEvB64SEALedPREV2WHATEVER"
	raw := map[string]interface{}{
		"generation":     float64(2),
		"encrypting_kid": "0121deadbeef",
		"nonce":          "AAAAAAAAAAAAAAAAAAAAAAAAAAAA", // 20 zero bytes b64 — but actual length matters
		"prev":           prev2,
		"boxes":          map[string]interface{}{uid: encodedBox},
	}
	// The nonce field must decode to exactly 20 bytes. Build a real 20B b64.
	noncePrefix := make([]byte, 20)
	for i := range noncePrefix {
		noncePrefix[i] = byte(i)
	}
	raw["nonce"] = base64StdEnc(noncePrefix)
	if err := s.IngestTeamBoxes(teamID, raw); err != nil {
		t.Fatalf("IngestTeamBoxes: %v", err)
	}
	prevs := s.TeamPrevs(teamID)
	if got := prevs[2]; got != prev2 {
		t.Fatalf("TeamPrevs[2]: got %q want %q", got, prev2)
	}
	if _, ok := prevs[1]; ok {
		t.Errorf("TeamPrevs[1]: unexpected entry — gen=1 has no prev (prev is keyed by the gen that decrypts)")
	}

	// Snapshot/Restore round trip.
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	dst := NewSigchainStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := dst.TeamPrevs(teamID)[2]; got != prev2 {
		t.Errorf("restored TeamPrevs[2]: got %q want %q", got, prev2)
	}
}

// TestIngestTeamBoxes_NoPrevForGen1 confirms that the prev field is only
// captured when the rotation is to gen>1 — gen=1 (team creation) has no
// prior seed and should not produce a TeamPrevs entry, even if the daemon
// posts a stray `prev` field by accident.
func TestIngestTeamBoxes_NoPrevForGen1(t *testing.T) {
	s := NewSigchainStore()
	teamID := "5e2f0000000000000000000000000024"
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	noncePrefix := make([]byte, 20)
	raw := map[string]interface{}{
		"generation":     float64(1),
		"encrypting_kid": "0121deadbeef",
		"nonce":          base64StdEnc(noncePrefix),
		"prev":           "should-not-be-stored",
		"boxes":          map[string]interface{}{uid: "lAEDAMQCAAE="},
	}
	if err := s.IngestTeamBoxes(teamID, raw); err != nil {
		t.Fatalf("IngestTeamBoxes: %v", err)
	}
	if got := s.TeamPrevs(teamID); len(got) != 0 {
		t.Errorf("TeamPrevs at gen=1: want empty, got %v", got)
	}
}

// base64StdEnc is a tiny helper so the test doesn't import encoding/base64
// just for one call site.
func base64StdEnc(b []byte) string { return std64.StdEncoding.EncodeToString(b) }

// TestSigNextSeqnoEmptyChain confirms the captured-from-real-keybase shape:
// for a user with no posted links, prev=null, seqno=1, high_skip is zero.
func TestSigNextSeqnoEmptyChain(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	teams := NewTeamStore()
	teams.Seed()
	sessions := NewSessions()
	kex := NewKexStore()
	merkle := NewMerkleSigner(users)
	sigchain := NewSigchainStore()

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			writeEnvelope(w, http.StatusNotFound, statusErr(SCNotFound, "NOT_FOUND", "no "+endpoint), nil)
			return
		}
		h(w, r, users, sessions, teams, kex, merkle, sigchain)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	alice, _ := users.ByUsername("alice")
	sess := sessions.Mint(alice)
	req, _ := http.NewRequest("GET", srv.URL+apiURIPathPrefix+"/sig/next_seqno.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET sig/next_seqno: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var got map[string]interface{}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, body)
	}
	if got["prev"] != nil {
		t.Fatalf("empty chain should have prev=null, got %v", got["prev"])
	}
	if got["seqno"].(float64) != 1 {
		t.Fatalf("empty chain seqno=%v, want 1", got["seqno"])
	}
	hs, _ := got["high_skip"].(map[string]interface{})
	if hs == nil || hs["seqno"].(float64) != 0 || hs["hash"] != nil {
		t.Fatalf("empty chain high_skip wrong: %v", hs)
	}
}

// TestCheckPwhReturnsMeShape confirms the captured-from-real-keybase shape:
// a successful check_pwh call returns `me` with the same body as /me.
func TestCheckPwhReturnsMeShape(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	teams := NewTeamStore()
	teams.Seed()
	sessions := NewSessions()
	kex := NewKexStore()
	merkle := NewMerkleSigner(users)
	sigchain := NewSigchainStore()

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			writeEnvelope(w, http.StatusNotFound, statusErr(SCNotFound, "NOT_FOUND", "no "+endpoint), nil)
			return
		}
		h(w, r, users, sessions, teams, kex, merkle, sigchain)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	alice, _ := users.ByUsername("alice")
	sess := sessions.Mint(alice)
	form := bytes.NewBufferString("pdpka4=stub&pdpka5=stub")
	req, _ := http.NewRequest("POST", srv.URL+apiURIPathPrefix+"/check_pwh.json", form)
	req.Header.Set("X-Keybase-Session", sess.Token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST check_pwh: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var got map[string]interface{}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, body)
	}
	status, _ := got["status"].(map[string]interface{})
	if status["code"].(float64) != 0 {
		t.Fatalf("check_pwh status not OK: %v", got["status"])
	}
	me, _ := got["me"].(map[string]interface{})
	if me == nil {
		t.Fatalf("check_pwh missing 'me': %v", got)
	}
	if me["id"] != alice.UID {
		t.Fatalf("me.id=%v, want %s", me["id"], alice.UID)
	}
	basics, _ := me["basics"].(map[string]interface{})
	if basics["username"] != "alice" {
		t.Fatalf("me.basics.username=%v, want alice", basics["username"])
	}
}

// TestCheckPwhRejectsMissingPdpka confirms input validation: an authenticated
// caller without pdpka4/pdpka5 gets INPUT_ERROR back.
func TestCheckPwhRejectsMissingPdpka(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	teams := NewTeamStore()
	teams.Seed()
	sessions := NewSessions()
	kex := NewKexStore()
	merkle := NewMerkleSigner(users)
	sigchain := NewSigchainStore()

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			writeEnvelope(w, http.StatusNotFound, statusErr(SCNotFound, "NOT_FOUND", "no "+endpoint), nil)
			return
		}
		h(w, r, users, sessions, teams, kex, merkle, sigchain)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	alice, _ := users.ByUsername("alice")
	sess := sessions.Mint(alice)
	req, _ := http.NewRequest("POST", srv.URL+apiURIPathPrefix+"/check_pwh.json", bytes.NewBufferString(""))
	req.Header.Set("X-Keybase-Session", sess.Token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var got map[string]interface{}
	_ = json.Unmarshal(body, &got)
	status, _ := got["status"].(map[string]interface{})
	if status["name"] != "INPUT_ERROR" {
		t.Fatalf("missing pdpka should be INPUT_ERROR, got %v", got["status"])
	}
}

// TestMerkleSignerSnapshotRestore verifies that the on-disk snapshot
// preserves seqno + leaf history + envelope cache. Without persistence,
// daemons that cached a prior root would see "Server rolled back Merkle
// tree" after a server bounce.
func TestMerkleSignerSnapshotRestore(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	src := NewMerkleSigner(users)

	// Record three mutations so we exercise multiple historical entries.
	for i := 0; i < 3; i++ {
		leaf, err := src.LeafNodeForUsers()
		if err != nil {
			t.Fatalf("LeafNodeForUsers: %v", err)
		}
		if _, err := src.RecordMutation(leaf); err != nil {
			t.Fatalf("RecordMutation: %v", err)
		}
	}
	if src.CurrentSeqno() != 3 {
		t.Fatalf("expected seqno=3 after 3 mutations, got %d", src.CurrentSeqno())
	}

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Restore into a fresh signer (same UserStore — the deterministic
	// signing key is independent of which signer instance owns it).
	dst := NewMerkleSigner(users)
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	// Seqno survives.
	if dst.CurrentSeqno() != 3 {
		t.Fatalf("restored seqno=%d, want 3", dst.CurrentSeqno())
	}
	// Every recorded seqno's envelope + leaf is reachable.
	for s := int64(1); s <= 3; s++ {
		env, ok := dst.HistoricalEnvelope(s)
		if !ok {
			t.Fatalf("envelope at seqno %d missing after restore", s)
		}
		// The JSON roundtrip converts integer fields to float64; the
		// envelope's "seqno" must still be retrievable and equal to s.
		switch v := env["seqno"].(type) {
		case float64:
			if int64(v) != s {
				t.Fatalf("envelope seqno=%v want %d", v, s)
			}
		case int64:
			if v != s {
				t.Fatalf("envelope seqno=%d want %d", v, s)
			}
		default:
			t.Fatalf("envelope seqno has unexpected type %T", v)
		}
		leafJSON, leafHash, ok := dst.HistoricalLeaf(s)
		if !ok {
			t.Fatalf("leaf snapshot at seqno %d missing after restore", s)
		}
		if leafJSON == "" {
			t.Fatalf("leaf JSON at seqno %d empty after restore", s)
		}
		if len(leafHash) != 128 {
			t.Fatalf("leaf hash at seqno %d should be 128 hex, got %d", s, len(leafHash))
		}
	}

	// HistoryKeys exposes what's been recorded.
	if len(dst.HistoryKeys()) != 3 {
		t.Fatalf("HistoryKeys() len=%d, want 3", len(dst.HistoryKeys()))
	}

	// Recording another mutation advances past the restored seqno.
	leaf, _ := dst.LeafNodeForUsers()
	if _, err := dst.RecordMutation(leaf); err != nil {
		t.Fatalf("post-restore RecordMutation: %v", err)
	}
	if dst.CurrentSeqno() != 4 {
		t.Fatalf("post-restore seqno=%d, want 4", dst.CurrentSeqno())
	}
}

// TestComputeLogPatternMerkleSkips_MatchesUpstream pins the exact intermediate
// seqno sequence the daemon's libkb/merkle_client.go::computeLogPatternMerkleSkips
// derives for representative last→this jumps. The skip-sequence shape returned
// to /merkle/root?last=N must match this list exactly, or the daemon errors
// with "Wrong number of skips" or "Unexpected skip index" and bails before
// any team or sigchain operation can complete.
//
// Upstream's loop iterates set-bit indices [len-1..1] (skipping the lowest
// bit) and subtracts each from `curr` starting at `this`, emitting the
// post-subtract value.
func TestComputeLogPatternMerkleSkips_MatchesUpstream(t *testing.T) {
	cases := []struct {
		last, this uint
		want       []uint
	}{
		// (1, 7): diff=6=0b110 → bits asc=[2,4]; i=1: curr-=4 → 3 → [3].
		{1, 7, []uint{3}},
		// (4, 7): diff=3=0b11 → bits asc=[1,2]; i=1: curr-=2 → 5 → [5]. The
		// Step 20 (team leave) wall pre-fix: when computeSetBitsBigEndian
		// returned [2,1] (descending), the loop subtracted 1 instead of 2
		// and we shipped seqno 6, but the daemon expected 5.
		{4, 7, []uint{5}},
		// (1, 2): diff=1 → bits=[1]; loop runs 0 times → [].
		{1, 2, nil},
		// (2, 2): no change → [].
		{2, 2, nil},
		// (1, 9): diff=8=0b1000 → bits=[8]; loop runs 0 times → [].
		{1, 9, nil},
	}
	for _, c := range cases {
		got := computeLogPatternMerkleSkips(c.last, c.this)
		if len(got) != len(c.want) {
			t.Fatalf("computeLogPatternMerkleSkips(%d, %d) length: got %v, want %v",
				c.last, c.this, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("computeLogPatternMerkleSkips(%d, %d) at index %d: got %d, want %d",
					c.last, c.this, i, got[i], c.want[i])
			}
		}
	}
}

// TestComputeSetBitsBigEndian_AscendingOrder pins down the (misleadingly-
// named) helper: it returns the powers of 2 in v's binary expansion in
// ASCENDING order despite the "BigEndian" name. Upstream's name was kept
// verbatim so grep against either tree finds both functions.
func TestComputeSetBitsBigEndian_AscendingOrder(t *testing.T) {
	cases := []struct {
		v    uint
		want []uint
	}{
		{0, nil},
		{1, []uint{1}},
		{2, []uint{2}},
		{3, []uint{1, 2}},
		{5, []uint{1, 4}},
		{6, []uint{2, 4}},
		{7, []uint{1, 2, 4}},
		{8, []uint{8}},
		{15, []uint{1, 2, 4, 8}},
	}
	for _, c := range cases {
		got := computeSetBitsBigEndian(c.v)
		if len(got) != len(c.want) {
			t.Fatalf("computeSetBitsBigEndian(%d) length: got %v, want %v", c.v, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("computeSetBitsBigEndian(%d) at index %d: got %d, want %d",
					c.v, i, got[i], c.want[i])
			}
		}
	}
}

// TestSkipSequencePayloads_ReturnsCachedRoots confirms SkipSequencePayloads
// looks up rootHistory at the intermediate seqnos and returns the cached
// payload_json strings in the order the daemon's
// readSkipSequenceFromAPIRes consumes them.
func TestSkipSequencePayloads_ReturnsCachedRoots(t *testing.T) {
	us := NewUserStore()
	m := NewMerkleSigner(us)
	// Advance to seqno=5 by recording 5 mutations.
	for i := 0; i < 5; i++ {
		leaf, err := m.LeafNodeForUsers()
		if err != nil {
			t.Fatalf("LeafNodeForUsers: %v", err)
		}
		if _, err := m.RecordMutation(leaf); err != nil {
			t.Fatalf("RecordMutation: %v", err)
		}
	}
	if m.CurrentSeqno() != 5 {
		t.Fatalf("CurrentSeqno=%d, want 5", m.CurrentSeqno())
	}
	// (last=1, this=5): diff=4 → bits=[4] → loop runs 0 times → no
	// intermediates. SkipSequencePayloads should return nil/empty.
	if got := m.SkipSequencePayloads(1); len(got) != 0 {
		t.Fatalf("SkipSequencePayloads(1) for seqno=5: got %d intermediates, want 0", len(got))
	}
	// (last=2, this=5): diff=3 → bits=[1,2] → i=1: curr-=2 → 3 → ret=[3].
	if got := m.SkipSequencePayloads(2); len(got) != 1 {
		t.Fatalf("SkipSequencePayloads(2) for seqno=5: got %d intermediates, want 1", len(got))
	}
	// (last=0, this=5): lastSeqno<=0 short-circuit.
	if got := m.SkipSequencePayloads(0); got != nil {
		t.Fatalf("SkipSequencePayloads(0) should be nil; got %v", got)
	}
	// (last=5, this=5): no change.
	if got := m.SkipSequencePayloads(5); got != nil {
		t.Fatalf("SkipSequencePayloads(5) should be nil for no-change; got %v", got)
	}
	// (last=10, this=5): last > this; short-circuit.
	if got := m.SkipSequencePayloads(10); got != nil {
		t.Fatalf("SkipSequencePayloads(10) should be nil when last>=current; got %v", got)
	}
}

// TestIssueRootAtSeqno_DivergedSeqnoFields pins the wire-format invariant
// that handleMerklePath's sentinel branch relies on: the envelope's
// top-level `seqno` is LOW (1, to satisfy assertRespSeqnoPrecedesCurrentRoot
// at merkle_client.go:894) while the parsed payload's body.seqno is the
// REQUESTED `desiredSeqno` (to satisfy the lookupLeafAtSeqno checker at
// merkle_client.go:1902). Without this divergence the FastTeamChainLoader
// checkpoint path (firstSkip=999_999_999) walls on subteam load.
func TestIssueRootAtSeqno_DivergedSeqnoFields(t *testing.T) {
	us := NewUserStore()
	us.Seed()
	m := NewMerkleSigner(us)
	// Bootstrap at seqno=1 so leaf history is initialized.
	leaf, err := m.LeafNodeForUsers()
	if err != nil {
		t.Fatalf("LeafNodeForUsers: %v", err)
	}
	if _, err := m.RecordMutation(leaf); err != nil {
		t.Fatalf("RecordMutation: %v", err)
	}

	const desired = int64(999_999_999)
	env, leafJSON, leafHash, err := m.IssueRootAtSeqno(desired)
	if err != nil {
		t.Fatalf("IssueRootAtSeqno: %v", err)
	}
	if env == nil {
		t.Fatal("envelope is nil")
	}

	// Envelope top-level seqno: must be ≤ daemon's cached root seqno.
	// We set it to 1, the safest small value.
	topSeqno, ok := env["seqno"].(int64)
	if !ok {
		t.Fatalf("envelope.seqno is %T, want int64", env["seqno"])
	}
	if topSeqno != 1 {
		t.Fatalf("envelope.seqno=%d, want 1 (assertRespSeqnoPrecedesCurrentRoot pass)", topSeqno)
	}

	// Payload body.seqno: must equal desiredSeqno (lookupLeafAtSeqno checker).
	payloadJSON, _ := env["payload_json"].(string)
	if payloadJSON == "" {
		t.Fatal("payload_json missing or empty")
	}
	var parsed merkleRootPayload
	if err := json.Unmarshal([]byte(payloadJSON), &parsed); err != nil {
		t.Fatalf("payload_json unmarshal: %v", err)
	}
	if parsed.Body.Seqno != desired {
		t.Fatalf("payload body.seqno=%d, want %d (lookupLeafAtSeqno checker pass)", parsed.Body.Seqno, desired)
	}

	// body.skips schedule: verifyRootSkips at merkle_client.go:1399 asserts
	// the keys match computeExpectedRootSkips. Values can be anything (the
	// daemon stores them but doesn't cross-check in the historical-no-walk
	// flow). Count must match.
	expected := computeExpectedRootSkips(uint(desired))
	if len(parsed.Body.Skips) != len(expected) {
		t.Fatalf("payload body.skips count=%d, want %d (verifyRootSkips count check)",
			len(parsed.Body.Skips), len(expected))
	}
	for _, prior := range expected {
		key := fmt.Sprintf("%d", prior)
		if _, ok := parsed.Body.Skips[key]; !ok {
			t.Fatalf("payload body.skips missing key %s (verifyRootSkips key check)", key)
		}
	}

	// Leaf JSON + hash returned to the caller match what handleMerklePath
	// puts in path[0].node.
	if leafJSON == "" {
		t.Fatal("leafJSON is empty")
	}
	if leafHash == "" {
		t.Fatal("leafHashHex is empty")
	}
}

// TestEnvelopeByHashMeta_RoundTrip verifies the hash_meta reverse-index
// used by handleMerklePath's start_hash_meta branch: a hash_meta string
// from an issued envelope is found back by EnvelopeByHashMeta and returns
// the matching seqno + leaf snapshot.
func TestEnvelopeByHashMeta_RoundTrip(t *testing.T) {
	us := NewUserStore()
	us.Seed()
	m := NewMerkleSigner(us)
	// Advance to seqno=3.
	for i := 0; i < 3; i++ {
		leaf, err := m.LeafNodeForUsers()
		if err != nil {
			t.Fatalf("LeafNodeForUsers iter %d: %v", i, err)
		}
		if _, err := m.RecordMutation(leaf); err != nil {
			t.Fatalf("RecordMutation iter %d: %v", i, err)
		}
	}

	env, ok := m.HistoricalEnvelope(2)
	if !ok {
		t.Fatalf("HistoricalEnvelope(2) missed")
	}
	hm, _ := env["hash_meta"].(string)
	if hm == "" {
		t.Fatal("envelope.hash_meta is empty")
	}

	foundEnv, foundSeqno, leafJSON, leafHash, ok := m.EnvelopeByHashMeta(hm)
	if !ok {
		t.Fatalf("EnvelopeByHashMeta(%s) missed", hm)
	}
	if foundSeqno != 2 {
		t.Fatalf("EnvelopeByHashMeta returned seqno=%d, want 2", foundSeqno)
	}
	if foundEnv["hash_meta"] != hm {
		t.Fatalf("returned envelope hash_meta mismatch")
	}
	if leafJSON == "" || leafHash == "" {
		t.Fatal("EnvelopeByHashMeta returned empty leaf JSON or hash")
	}

	// Negative case: random hash_meta misses cleanly.
	_, _, _, _, ok = m.EnvelopeByHashMeta("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	if ok {
		t.Fatal("EnvelopeByHashMeta returned ok for unknown hash_meta")
	}
}
