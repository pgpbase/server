// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keybase/client/go/libkb"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// TestKBFSRootsRoute: /__emulator/kbfs_roots mints a main merkle root whose
// body.kbfs carries the KBFS roots as the daemon reads them
// (libkb.MerkleRootPayloadUnpacked, compared by VerifyMerkleRootAndKBFS),
// answers with that root's seqno and hash_meta, and later roots and a
// restart keep them.
func TestKBFSRootsRoute(t *testing.T) {
	users := NewUserStore()
	m := NewMerkleSigner(users)
	prev := activeMerkle.Load()
	activeMerkle.Store(m)
	t.Cleanup(func() { activeMerkle.Store(prev) })
	if _, err := m.IssueRoot(); err != nil {
		t.Fatal(err)
	}
	h := emulatorAdminMux(users, NewTeamStore())

	post := func(body string) (int, int64, string) {
		r := httptest.NewRequest(http.MethodPost, "/kbfs_roots", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out struct {
			Seqno    int64  `json:"seqno"`
			HashMeta string `json:"hash_meta"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Seqno, out.HashMeta
	}
	payload := func(seqno int64) (libkb.MerkleRootPayloadUnpacked, string) {
		env, ok := m.HistoricalEnvelope(seqno)
		if !ok {
			t.Fatalf("no root %d", seqno)
		}
		pj, _ := env["payload_json"].(string)
		var p libkb.MerkleRootPayloadUnpacked
		if err := json.Unmarshal([]byte(pj), &p); err != nil {
			t.Fatalf("daemon cannot parse root %d: %v", seqno, err)
		}
		sum := sha256.Sum256([]byte(pj))
		return p, hex.EncodeToString(sum[:])
	}

	privRoot, teamRoot := "a1b2c3", "d4e5f6"
	code, seqno, hm := post(`{"private":{"root":"` + privRoot + `","version":3},"privateteam":{"root":"` + teamRoot + `","version":1}}`)
	if code != http.StatusOK || seqno != 2 {
		t.Fatalf("post: %d seqno %d", code, seqno)
	}
	p, wantHM := payload(seqno)
	if hm != wantHM {
		t.Fatalf("hash_meta %s, want sha256(payload) %s", hm, wantHM)
	}
	rootBytes := func(h string) keybase1.KBFSRootHash {
		b, _ := hex.DecodeString(h)
		return keybase1.KBFSRootHash(b)
	}
	want := rootBytes(privRoot)
	if !p.Body.Kbfs.Private.Root.Eq(want) || p.Body.Kbfs.Private.Version == nil || *p.Body.Kbfs.Private.Version != 3 {
		t.Fatalf("body.kbfs.private = %+v", p.Body.Kbfs.Private)
	}
	if len(p.Body.Kbfs.Public.Root) != 0 {
		t.Fatalf("body.kbfs.public = %+v, want none", p.Body.Kbfs.Public)
	}

	// An ordinary mutation keeps the roots; a commit of one tree keeps
	// the others.
	leaf, _ := m.LeafNodeForUsers()
	if _, err := m.RecordMutation(leaf); err != nil {
		t.Fatal(err)
	}
	if p, _ := payload(3); !p.Body.Kbfs.Private.Root.Eq(want) {
		t.Fatal("next root dropped body.kbfs")
	}
	if code, seqno, _ = post(`{"public":{"root":"0102","version":1}}`); code != http.StatusOK || seqno != 4 {
		t.Fatalf("second post: %d %d", code, seqno)
	}
	team := rootBytes(teamRoot)
	if p, _ := payload(4); !p.Body.Kbfs.PrivateTeam.Root.Eq(team) || !p.Body.Kbfs.Private.Root.Eq(want) || len(p.Body.Kbfs.Public.Root) != 2 {
		t.Fatalf("after public commit: %+v", p.Body.Kbfs)
	}

	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	m2 := NewMerkleSigner(users)
	if err := m2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	activeMerkle.Store(m2)
	m = m2
	if code, seqno, _ = post(`{"public":{"root":"0103","version":2}}`); code != http.StatusOK || seqno != 5 {
		t.Fatalf("post after restart: %d %d", code, seqno)
	}
	if p, _ := payload(5); !p.Body.Kbfs.Private.Root.Eq(want) {
		t.Fatal("restart lost body.kbfs")
	}

	for _, bad := range []string{`{"private":{"root":"zz","version":1}}`, `{"other":{"root":"01","version":1}}`, `{"private":{"root":"01","version":0}}`, `nope`} {
		if code, _, _ := post(bad); code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", bad, code)
		}
	}
}

// TestTeamMembersPTKKID: team_members also names the team's newest per-team
// encryption key, which kbfs seals team folders' merkle leaves to. The
// unsigned links stored here do not replay, so this covers the fallback to
// the raw links; TestTeamMembershipFromPlayer covers the player state.
func TestTeamMembersPTKKID(t *testing.T) {
	teamID := "cccccccccccccccccccccccccccccc24"
	sc := NewSigchainStore()
	prev := activeSigchain.Load()
	activeSigchain.Store(sc)
	t.Cleanup(func() { activeSigchain.Store(prev) })
	sc.Accept(&SigchainLink{Type: "team.root", TeamID: teamID, Version: 2,
		SigInner: `{"body":{"team":{"per_team_key":{"generation":1,"encryption_kid":"0121aa"}}}}`})
	sc.Accept(&SigchainLink{Type: "team.rotate_key", TeamID: teamID, Version: 2,
		SigInner: `{"body":{"team":{"per_team_key":{"generation":2,"encryption_kid":"0121bb"}}}}`})
	sc.Accept(&SigchainLink{Type: "team.change_membership", TeamID: teamID, Version: 2,
		SigInner: `{"body":{"team":{"members":{}}}}`})
	h := emulatorAdminMux(NewUserStore(), NewTeamStore())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/team_members?team_id="+teamID, nil))
	var body struct {
		KID string `json:"ptk_encryption_kid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.KID != "0121bb" {
		t.Fatalf("got %q (%v), want the generation 2 key", body.KID, err)
	}
}
