// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/base64"
	"testing"

	codec "github.com/keybase/go-codec/codec"
)

// ptkBlock is a sig/multi per_team_key block of generation gen boxing a seed
// for each of us, with an optional prev (base64 prevKeySealed).
func ptkBlock(t *testing.T, gen int, prev string, us ...*User) map[string]any {
	t.Helper()
	boxes := map[string]any{}
	for i, u := range us {
		var raw []byte
		box := perTeamSharedSecretBoxStruct{Version: 1, PerUserKeySeqno: 3, NonceCounter: uint32(i), Ctext: []byte{byte(gen), byte(i)}}
		if err := codec.NewEncoderBytes(&raw, codecHandle()).Encode(box); err != nil {
			t.Fatal(err)
		}
		boxes[u.UID] = base64.StdEncoding.EncodeToString(raw)
	}
	block := map[string]any{
		"generation":     gen,
		"encrypting_kid": "0121" + "ab",
		"nonce":          base64.StdEncoding.EncodeToString(make([]byte, 20)),
		"boxes":          boxes,
		"prev":           nil,
	}
	if prev != "" {
		block["prev"] = prev
	}
	return block
}

// postWithPTK posts links with a per_team_key block as u; on success it
// advances the chain tails like playerFixture.post.
func (f *playerFixture) postWithPTK(k testSigKey, u *User, ptk map[string]any, links ...map[string]any) {
	f.t.Helper()
	body := sigsOf(links...)
	body["per_team_key"] = ptk
	if code := postLinks(f.t, handleSigMulti, f.users, f.sessions, f.sc, k.nist(f.t, u.UID), body); code != SCOk {
		f.t.Fatalf("post: code %d", code)
	}
	for _, l := range links {
		id := l["team_id"].(string)
		f.seqnos[id]++
		f.tails[id] = linkIDOf(f.t, l)
	}
}

// TestSubteamCreateKeepsParentBoxes: the per_team_key block of a subteam
// create (parent's team.new_subteam + subteam's team.subteam_head in one
// sig/multi) holds the subteam's gen-1 boxes. It used to be filed under the
// parent as well, so after a parent rotation team/get served the parent's
// members a gen-1 box beside the parent's gen-2 prev, and the daemon's
// loader ended with "unexpected nil check item" for the parent's KBFS keys.
func TestSubteamCreateKeepsParentBoxes(t *testing.T) {
	f := newPlayerFixture(t)
	oKey, bKey := newTestSigKey(121), newTestSigKey(122)
	owner := newTeamTestUser(f.users, "bxowner", oKey)
	bob := newTeamTestUser(f.users, "bxbob", bKey)
	T := rootTeamID("bxteam")
	S := "cccccccccccccccccccccccccccccc25"

	f.postWithPTK(oKey, owner, ptkBlock(t, 1, "", owner),
		f.link(oKey, owner, "team.root", T, map[string]any{"name": "bxteam", "members": members("owner", owner)["members"]}))
	f.expect(SCOk, "add bob", oKey, owner, f.link(oKey, owner, "team.change_membership", T, members("writer", bob)))
	// Removing bob rotates the parent to gen 2.
	f.postWithPTK(oKey, owner, ptkBlock(t, 2, "cHJldjI=", owner),
		f.link(oKey, owner, "team.change_membership", T, map[string]any{"members": map[string]any{"none": []string{uv1(bob)}}, "per_team_key": 2}))

	newSub := f.link(oKey, owner, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "bxteam.sub"}})
	head := teamLink(t, oKey, owner.UID, "team.subteam_head", S, map[string]any{"name": "bxteam.sub",
		"parent": map[string]any{"id": T, "seqno": f.seqnos[T] + 1, "seq_type": 3}, "members": map[string]any{},
		"admin": map[string]any{"team_id": T, "seqno": 1, "seq_type": 3}}, 1, nil)
	f.postWithPTK(oKey, owner, ptkBlock(t, 1, "", owner), newSub, head)

	if box, ok := f.sc.TeamBox(T, owner.UID); !ok || box.Generation != 2 {
		t.Fatalf("parent box for owner = %+v, want generation 2", box)
	}
	if prevs := f.sc.TeamPrevs(T); len(prevs) != 1 || prevs[2] != "cHJldjI=" {
		t.Fatalf("parent prevs = %v, want {2: cHJldjI=}", prevs)
	}
	if box, ok := f.sc.TeamBox(S, owner.UID); !ok || box.Generation != 1 {
		t.Fatalf("subteam box for owner = %+v, want generation 1", box)
	}
	if prevs := f.sc.TeamPrevs(S); len(prevs) != 0 {
		t.Fatalf("subteam prevs = %v, want none", prevs)
	}
}
