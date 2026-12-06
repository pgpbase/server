// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/keybase/client/go/protocol/keybase1"
)

// playerFixture is a team chain under test: it tracks the tail of each team
// chain so links can be built at the right seqno and prev.
type playerFixture struct {
	t        *testing.T
	users    *UserStore
	sessions *Sessions
	sc       *SigchainStore
	tails    map[string][]byte
	seqnos   map[string]int
}

func newPlayerFixture(t *testing.T) *playerFixture {
	users := NewUserStore()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	return &playerFixture{t: t, users: users, sessions: NewSessions(), sc: sc, tails: map[string][]byte{}, seqnos: map[string]int{}}
}

// link builds the next link of teamID's chain, signed by k for u.
func (f *playerFixture) link(k testSigKey, u *User, typ, teamID string, team map[string]any) map[string]any {
	return teamLink(f.t, k, u.UID, typ, teamID, team, f.seqnos[teamID]+1, f.tails[teamID])
}

// post posts links as u; on success it advances the chain tails.
func (f *playerFixture) post(k testSigKey, u *User, links ...map[string]any) int {
	f.t.Helper()
	code := postLinks(f.t, handleSigMulti, f.users, f.sessions, f.sc, k.nist(f.t, u.UID), sigsOf(links...))
	if code == SCOk {
		for _, l := range links {
			id := l["team_id"].(string)
			f.seqnos[id]++
			f.tails[id] = linkIDOf(f.t, l)
		}
	}
	return code
}

func (f *playerFixture) expect(want int, what string, k testSigKey, u *User, links ...map[string]any) {
	f.t.Helper()
	if code := f.post(k, u, links...); code != want {
		f.t.Fatalf("%s: code %d, want %d", what, code, want)
	}
}

func uv1(u *User) string { return u.UID + "%1" }

func members(role string, us ...*User) map[string]any {
	uvs := make([]string, len(us))
	for i, u := range us {
		uvs[i] = uv1(u)
	}
	return map[string]any{"members": map[string]any{role: uvs}}
}

// TestTeamPlayerRefusesWhatUpstreamForbids: links the daemon's own team
// chain player would refuse when loading the team are refused at post time.
func TestTeamPlayerRefusesWhatUpstreamForbids(t *testing.T) {
	f := newPlayerFixture(t)
	oKey, aKey, wKey, xKey := newTestSigKey(101), newTestSigKey(102), newTestSigKey(103), newTestSigKey(104)
	owner := newTeamTestUser(f.users, "powner", oKey)
	admin := newTeamTestUser(f.users, "padmin", aKey)
	writer := newTeamTestUser(f.users, "pwriter", wKey)
	outsider := newTeamTestUser(f.users, "poutsider", xKey)
	T := rootTeamID("pteam")

	// The signer of a new root team must be one of its owners.
	f.expect(SCTeamWritePermDenied, "root not listing signer as owner", xKey, outsider,
		f.link(xKey, outsider, "team.root", T, map[string]any{"name": "pteam", "members": map[string]any{"owner": []string{uv1(owner)}}}))
	// The team ID must be the hash of the root team's name.
	f.expect(SCInputError, "root with a foreign team id", oKey, owner,
		f.link(oKey, owner, "team.root", rootTeamID("other"), map[string]any{"name": "pteam", "members": members("owner", owner)["members"]}))
	f.expect(SCOk, "root", oKey, owner,
		f.link(oKey, owner, "team.root", T, map[string]any{"name": "pteam", "members": members("owner", owner)["members"]}))
	f.expect(SCOk, "owner adds admin and writer", oKey, owner,
		f.link(oKey, owner, "team.change_membership", T, map[string]any{"members": map[string]any{
			"admin": []string{uv1(admin)}, "writer": []string{uv1(writer)}}}))

	// A non-admin's change_membership.
	f.expect(SCTeamWritePermDenied, "writer changes membership", wKey, writer,
		f.link(wKey, writer, "team.change_membership", T, members("reader", outsider)))
	// An admin may not add an owner, nor demote one.
	f.expect(SCTeamWritePermDenied, "admin adds an owner", aKey, admin,
		f.link(aKey, admin, "team.change_membership", T, members("owner", outsider)))
	f.expect(SCTeamWritePermDenied, "admin demotes the owner", aKey, admin,
		f.link(aKey, admin, "team.change_membership", T, members("reader", owner)))
	// Invites follow the same rule: an admin cannot invite an owner.
	f.expect(SCTeamWritePermDenied, "admin invites an owner", aKey, admin,
		f.link(aKey, admin, "team.invite", T, map[string]any{"invites": map[string]any{"owner": []map[string]any{
			{"id": "54eafff3400b5bcd8b40bff3d225ab27", "name": "x@example.com", "type": "email"}}}}))
	// An outsider cannot even leave.
	f.expect(SCTeamWritePermDenied, "outsider leaves", xKey, outsider, f.link(xKey, outsider, "team.leave", T, map[string]any{}))

	// Rotation by a writer must take the next generation.
	f.expect(SCTeamBadGeneration, "writer rotates to gen 3", wKey, writer,
		f.link(wKey, writer, "team.rotate_key", T, map[string]any{"per_team_key": 3}))
	f.expect(SCTeamBadGeneration, "writer re-uses gen 1", wKey, writer,
		f.link(wKey, writer, "team.rotate_key", T, map[string]any{"per_team_key": 1}))
	f.expect(SCOk, "writer rotates to gen 2", wKey, writer,
		f.link(wKey, writer, "team.rotate_key", T, map[string]any{"per_team_key": 2}))
	// A per-team key whose reverse sig does not verify.
	bad := f.link(aKey, admin, "team.rotate_key", T, map[string]any{"per_team_key": 3})
	var in map[string]any
	_ = json.Unmarshal([]byte(bad["sig_inner"].(string)), &in)
	in["body"].(map[string]any)["team"].(map[string]any)["per_team_key"].(map[string]any)["reverse_sig"] =
		ptkTestKey("x", 1).signV1(t, map[string]any{"not": "the link"})
	raw, _ := json.Marshal(in)
	bad = map[string]any{"sig": aKey.signV2(t, string(raw), v2LinkTypeFromString("team.rotate_key"), f.seqnos[T]+1, f.tails[T]),
		"signing_kid": aKey.kid, "type": "team.rotate_key", "seq_type": 3, "sig_inner": string(raw), "team_id": T, "version": 2}
	f.expect(SCKeyBadSig, "bad reverse sig", aKey, admin, bad)

	// The last owner can neither be removed nor leave.
	f.expect(SCTeamNeedOwner, "owner removes themself", oKey, owner,
		f.link(oKey, owner, "team.change_membership", T, members("none", owner)))
	f.expect(SCTeamNeedOwner, "last owner leaves", oKey, owner, f.link(oKey, owner, "team.leave", T, map[string]any{}))
	// A subteam_head with no team.new_subteam on the parent chain.
	S := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeee25"
	f.expect(SCInputError, "orphan subteam head", oKey, owner,
		f.link(oKey, owner, "team.subteam_head", S, map[string]any{"name": "pteam.orphan",
			"parent": map[string]any{"id": T, "seqno": f.seqnos[T], "seq_type": 3}, "members": map[string]any{}}))
	// Only an owner deletes a root team.
	f.expect(SCTeamWritePermDenied, "admin deletes root", aKey, admin, f.link(aKey, admin, "team.delete_root", T, map[string]any{}))
	if n := len(f.sc.TeamLinks(T)); n != 3 {
		t.Fatalf("team chain has %d links, want 3", n)
	}
	// A second owner may now leave; the last one may delete the team, which
	// then takes no more links.
	f.expect(SCOk, "owner adds a second owner", oKey, owner, f.link(oKey, owner, "team.change_membership", T, members("owner", admin)))
	f.expect(SCOk, "second owner leaves", aKey, admin, f.link(aKey, admin, "team.leave", T, map[string]any{}))
	f.expect(SCOk, "owner deletes root", oKey, owner, f.link(oKey, owner, "team.delete_root", T, map[string]any{}))
	f.expect(SCTeamNotFound, "link after delete", oKey, owner, f.link(oKey, owner, "team.rotate_key", T, map[string]any{"per_team_key": 3}))
}

// TestTeamPlayerSubteamsAndRestart: subteam create/rename/delete and an
// implicit admin's links are accepted; implicit admin power has to come from
// an ancestor the signer administers; the player state is rebuilt from the
// stored chain after a restore, including chains stored before signers were
// recorded.
func TestTeamPlayerSubteamsAndRestart(t *testing.T) {
	f := newPlayerFixture(t)
	oKey, bKey, mKey := newTestSigKey(111), newTestSigKey(112), newTestSigKey(113)
	owner := newTeamTestUser(f.users, "sowner", oKey)
	bob := newTeamTestUser(f.users, "sbob", bKey)
	mal := newTeamTestUser(f.users, "smal", mKey)
	T, M := rootTeamID("steam"), rootTeamID("mteam")
	S := "cccccccccccccccccccccccccccccc25"
	admin := func(team string) map[string]any {
		return map[string]any{"team_id": team, "seqno": 1, "seq_type": 3}
	}

	f.expect(SCOk, "root", oKey, owner, f.link(oKey, owner, "team.root", T, map[string]any{"name": "steam", "members": members("owner", owner)["members"]}))
	f.expect(SCOk, "mal's own team", mKey, mal, f.link(mKey, mal, "team.root", M, map[string]any{"name": "mteam", "members": members("owner", mal)["members"]}))
	newSub := f.link(oKey, owner, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "steam.sub"}})
	head := teamLink(t, oKey, owner.UID, "team.subteam_head", S, map[string]any{"name": "steam.sub",
		"parent": map[string]any{"id": T, "seqno": 2, "seq_type": 3}, "members": map[string]any{}, "admin": admin(T)}, 1, nil)
	// mal cannot post the pair: she is no admin of the parent.
	malSub := f.link(mKey, mal, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "steam.sub"}})
	malHead := teamLink(t, mKey, mal.UID, "team.subteam_head", S, map[string]any{"name": "steam.sub",
		"parent": map[string]any{"id": T, "seqno": 2, "seq_type": 3}, "members": map[string]any{}}, 1, nil)
	f.expect(SCTeamWritePermDenied, "outsider subteam", mKey, mal, malSub, malHead)
	f.expect(SCOk, "subteam create", oKey, owner, newSub, head)
	// The owner of the parent is an implicit admin of the subteam.
	f.expect(SCOk, "implicit admin adds bob", oKey, owner,
		f.link(oKey, owner, "team.change_membership", S, map[string]any{"members": map[string]any{"writer": []string{uv1(bob)}}, "admin": admin(T)}))
	// Without an admin section the owner is not an explicit subteam admin.
	f.expect(SCTeamWritePermDenied, "no admin section", oKey, owner,
		f.link(oKey, owner, "team.change_membership", S, members("reader", mal)))
	// mal names a team she does administer, but it is no ancestor of S;
	// bob names the parent, where he is not an admin.
	f.expect(SCTeamWritePermDenied, "foreign admin team", mKey, mal,
		f.link(mKey, mal, "team.change_membership", S, map[string]any{"members": map[string]any{"reader": []string{uv1(mal)}}, "admin": admin(M)}))
	f.expect(SCTeamWritePermDenied, "admin section of a non-admin", bKey, bob,
		f.link(bKey, bob, "team.change_membership", S, map[string]any{"members": map[string]any{"reader": []string{uv1(mal)}}, "admin": admin(T)}))
	// Subteams have no owners.
	f.expect(SCInputError, "owner in a subteam", oKey, owner,
		f.link(oKey, owner, "team.change_membership", S, map[string]any{"members": map[string]any{"owner": []string{uv1(bob)}}, "admin": admin(T)}))
	// bob, a writer, rotates; implicit admins cannot leave.
	f.expect(SCOk, "writer rotates subteam", bKey, bob, f.link(bKey, bob, "team.rotate_key", S, map[string]any{"per_team_key": 2}))
	f.expect(SCTeamWritePermDenied, "implicit admin leaves", oKey, owner, f.link(oKey, owner, "team.leave", S, map[string]any{}))
	// Rename: both halves.
	ren := f.link(oKey, owner, "team.rename_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "steam.sub2"}})
	up := f.link(oKey, owner, "team.rename_up_pointer", S, map[string]any{"name": "steam.sub2",
		"parent": map[string]any{"id": T, "seqno": f.seqnos[T] + 1, "seq_type": 3}, "admin": admin(T)})
	f.expect(SCInputError, "up pointer without the parent half", oKey, owner, up)
	f.expect(SCOk, "rename", oKey, owner, ren, up)

	// Restart: a fresh store restored from the snapshot replays the chains.
	snap, err := f.sc.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restart := func(snap []byte) {
		sc := NewSigchainStore()
		if err := sc.Restore(snap); err != nil {
			t.Fatal(err)
		}
		f.sc = sc
		useGlobalStores(t, f.users, sc)
	}
	restart(snap)
	f.expect(SCTeamWritePermDenied, "writer changes membership after restart", bKey, bob,
		f.link(bKey, bob, "team.change_membership", S, members("reader", mal)))
	f.expect(SCOk, "implicit admin after restart", oKey, owner,
		f.link(oKey, owner, "team.change_membership", S, map[string]any{"members": map[string]any{"reader": []string{uv1(mal)}}, "admin": admin(T)}))
	for id, e := range f.sc.players {
		if e.err != nil || e.links != len(f.sc.TeamLinks(id)) {
			t.Fatalf("team %s: rebuilt player %d/%d links, err %v", id, e.links, len(f.sc.TeamLinks(id)), e.err)
		}
	}

	// A snapshot without recorded signers (written before the player)
	// still replays.
	snap, _ = f.sc.Snapshot()
	var legacy sigchainSnapshot
	if err := json.Unmarshal(snap, &legacy); err != nil {
		t.Fatal(err)
	}
	for _, chain := range legacy.Team {
		for _, l := range chain {
			l.SignerEldestSeqno, l.SignerImplicitAdmin = 0, false
		}
	}
	legacyJSON, _ := json.Marshal(legacy)
	if strings.Contains(string(legacyJSON), "signer_") {
		t.Fatalf("legacy snapshot still records signers")
	}
	restart(legacyJSON)
	f.expect(SCTeamWritePermDenied, "writer changes membership on a legacy chain", bKey, bob,
		f.link(bKey, bob, "team.change_membership", S, members("reader", owner)))
	del := f.link(oKey, owner, "team.delete_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "steam.sub2"}})
	delUp := f.link(oKey, owner, "team.delete_up_pointer", S, map[string]any{"name": "steam.sub2",
		"parent": map[string]any{"id": T, "seqno": f.seqnos[T] + 1, "seq_type": 3}, "admin": admin(T)})
	f.expect(SCInputError, "delete up pointer alone", oKey, owner, delUp)
	f.expect(SCOk, "delete subteam", oKey, owner, del, delUp)
	f.expect(SCTeamNotFound, "link on a deleted subteam", bKey, bob, f.link(bKey, bob, "team.rotate_key", S, map[string]any{"per_team_key": 3}))
	if e := f.sc.players[S]; e == nil || !e.deleted {
		t.Fatalf("subteam not marked deleted")
	}
	uid, _ := keybase1.UIDFromString(bob.UID)
	if role, _ := f.sc.players[T].state.GetUserRole(keybase1.NewUserVersion(uid, 1)); role != keybase1.TeamRole_NONE {
		t.Fatalf("bob has role %v in the parent", role)
	}
}
