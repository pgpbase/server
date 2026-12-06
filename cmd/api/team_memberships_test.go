// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/keybase/client/go/protocol/keybase1"
)

// membershipOf returns uid's entry for teamID in TeamMembershipsForUID.
func membershipOf(s *SigchainStore, uid, teamID string) (TeamMembership, bool) {
	for _, m := range s.TeamMembershipsForUID(uid) {
		if m.TeamID == teamID {
			return m, true
		}
	}
	return TeamMembership{}, false
}

func sortedCopy(uids []string) []string {
	out := slices.Clone(uids)
	slices.Sort(out)
	return out
}

func uidSet(us ...*User) []string {
	out := make([]string, len(us))
	for i, u := range us {
		out[i] = u.UID
	}
	slices.Sort(out)
	return out
}

func uvN(u *User, eldest int) string { return fmt.Sprintf("%s%%%d", u.UID, eldest) }

// TestTeamMembershipFromPlayer: team membership (TeamMembers, TeamRoles,
// TeamMembershipsForUID, TeamEKRecipients, TeamPTKEncryptionKID) is read
// from the team chain player's state, for links posted through sig/multi.
// Roles are keybase1.TeamRole numbers (1=reader 2=writer 3=admin 4=owner
// 5=bot 6=restricted_bot).
func TestTeamMembershipFromPlayer(t *testing.T) {
	f := newPlayerFixture(t)
	aKey, bKey, cKey, dKey, eKey, fKey := newTestSigKey(121), newTestSigKey(122), newTestSigKey(123),
		newTestSigKey(124), newTestSigKey(125), newTestSigKey(126)
	alice := newTeamTestUser(f.users, "malice", aKey)
	bob := newTeamTestUser(f.users, "mbob", bKey)
	carol := newTeamTestUser(f.users, "mcarol", cKey) // bot
	dave := newTeamTestUser(f.users, "mdave", dKey)   // restricted bot
	erin := newTeamTestUser(f.users, "merin", eKey)
	frank := newTeamTestUser(f.users, "mfrank", fKey)
	sc := func() *SigchainStore { return f.sc }
	T := rootTeamID("mship")
	cm := func(m map[string]any) map[string]any { return map[string]any{"members": m} }
	wantRoles := func(what, team string, want map[string]int) {
		t.Helper()
		if got := sc().TeamRoles(team); !maps.Equal(got, want) {
			t.Fatalf("%s: roles %v, want %v", what, got, want)
		}
	}

	f.expect(SCOk, "root", aKey, alice, f.link(aKey, alice, "team.root", T, map[string]any{"name": "mship", "members": members("owner", alice)["members"]}))
	if m, ok := membershipOf(sc(), alice.UID, T); !ok || m.Role != 4 || m.IsImplicitTeam || m.ImplicitAncestorID != "" {
		t.Fatalf("alice after root: %+v %v, want owner", m, ok)
	}
	if got := sc().TeamMembershipsForUID(bob.UID); len(got) != 0 {
		t.Fatalf("bob has memberships %v before being added", got)
	}

	f.expect(SCOk, "add bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("writer", bob)))
	wantRoles("bob added", T, map[string]int{alice.UID: 4, bob.UID: 2})
	f.expect(SCOk, "promote bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("admin", bob)))
	if m, _ := membershipOf(sc(), bob.UID, T); m.Role != 3 {
		t.Fatalf("bob after promotion: %+v, want admin", m)
	}
	f.expect(SCOk, "remove bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("none", bob)))
	if got := sortedCopy(sc().TeamMembers(T)); !slices.Equal(got, uidSet(alice)) {
		t.Fatalf("members after removal %v, want [alice]", got)
	}
	if _, ok := membershipOf(sc(), bob.UID, T); ok {
		t.Fatalf("removed bob still listed")
	}
	f.expect(SCOk, "re-add bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("writer", bob)))
	f.expect(SCOk, "bob leaves", bKey, bob, f.link(bKey, bob, "team.leave", T, map[string]any{}))
	if got := sortedCopy(sc().TeamMembers(T)); !slices.Equal(got, uidSet(alice)) {
		t.Fatalf("members after leave %v, want [alice]", got)
	}

	// Bots and restricted bots are members with their own roles; team EKs
	// are not boxed for restricted bots.
	f.expect(SCOk, "add bots", aKey, alice, f.link(aKey, alice, "team.change_membership", T, cm(map[string]any{
		"bot": []string{uv1(carol)}, "restricted_bot": []string{uv1(dave)}})))
	wantRoles("bots", T, map[string]int{alice.UID: 4, carol.UID: 5, dave.UID: 6})
	if got := sortedCopy(sc().TeamMembers(T)); !slices.Equal(got, uidSet(alice, carol, dave)) {
		t.Fatalf("members with bots %v", got)
	}
	if got := sortedCopy(sc().TeamEKRecipients(T)); !slices.Equal(got, uidSet(alice, carol)) {
		t.Fatalf("team EK recipients %v, want alice and the bot", got)
	}

	// A reset user replaced by its new UserVersion in one link stays a
	// member. The old reading of the raw links applied the "none" list
	// last by UID and dropped them.
	f.expect(SCOk, "add bob again", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("writer", bob)))
	f.expect(SCOk, "bob reset, re-added", aKey, alice, f.link(aKey, alice, "team.change_membership", T, cm(map[string]any{
		"writer": []string{uvN(bob, 2)}, "none": []string{uvN(bob, 1)}})))
	if got := sc().TeamRoles(T)[bob.UID]; got != 2 {
		t.Fatalf("reset-and-readded bob has role %d, want writer", got)
	}
	if legacy, _, _ := legacyTeamRoles(sc().TeamLinks(T)); legacy[bob.UID] != keybase1.TeamRole_NONE {
		t.Fatalf("legacy parser now keeps bob (%v); update the difference noted above", legacy[bob.UID])
	}

	// The newest per-team key comes from the player state.
	f.expect(SCOk, "rotate", aKey, alice, f.link(aKey, alice, "team.rotate_key", T, map[string]any{"per_team_key": 2}))
	enc := sha256.Sum256([]byte(fmt.Sprintf("enc|%s|%d", T, 2)))
	if got, want := sc().TeamPTKEncryptionKID(T), "0121"+hex.EncodeToString(enc[:])+"0a"; got != want {
		t.Fatalf("ptk encryption kid %s, want %s", got, want)
	}

	// Subteams: the owners and admins of every ancestor are implicit
	// admins. frank is an admin of T and an explicit writer of S, so he
	// keeps writer on S and is an implicit admin of S's subteam S2 (the old
	// parser only fanned in the parent's admins, so it missed him on S2).
	S, S2 := "cccccccccccccccccccccccccccccc25", "dddddddddddddddddddddddddddddd25"
	adm := map[string]any{"team_id": T, "seqno": 1, "seq_type": 3}
	f.expect(SCOk, "frank admin of T", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("admin", frank)))
	newSub := f.link(aKey, alice, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "mship.sub"}})
	head := teamLink(t, aKey, alice.UID, "team.subteam_head", S, map[string]any{"name": "mship.sub",
		"parent": map[string]any{"id": T, "seqno": f.seqnos[T] + 1, "seq_type": 3}, "members": map[string]any{}, "admin": adm}, 1, nil)
	f.expect(SCOk, "subteam", aKey, alice, newSub, head)
	f.expect(SCOk, "implicit admin adds erin and frank", aKey, alice, f.link(aKey, alice, "team.change_membership", S, map[string]any{
		"members": map[string]any{"writer": []string{uv1(erin), uv1(frank)}}, "admin": adm}))
	wantRoles("subteam", S, map[string]int{alice.UID: 3, erin.UID: 2, frank.UID: 2})
	if m, ok := membershipOf(sc(), alice.UID, S); !ok || m.Role != 3 || m.ImplicitAncestorID != T {
		t.Fatalf("alice on S: %+v %v, want implicit admin via T", m, ok)
	}
	if m, ok := membershipOf(sc(), frank.UID, S); !ok || m.Role != 2 || m.ImplicitAncestorID != "" {
		t.Fatalf("frank on S: %+v %v, want explicit writer", m, ok)
	}
	newSub2 := f.link(aKey, alice, "team.new_subteam", S, map[string]any{"subteam": map[string]any{"id": S2, "name": "mship.sub.deep"}, "admin": adm})
	head2 := teamLink(t, aKey, alice.UID, "team.subteam_head", S2, map[string]any{"name": "mship.sub.deep",
		"parent": map[string]any{"id": S, "seqno": f.seqnos[S] + 1, "seq_type": 3}, "members": map[string]any{}, "admin": adm}, 1, nil)
	f.expect(SCOk, "nested subteam", aKey, alice, newSub2, head2)
	wantRoles("nested subteam", S2, map[string]int{alice.UID: 3, frank.UID: 3})
	if m, ok := membershipOf(sc(), frank.UID, S2); !ok || m.Role != 3 || m.ImplicitAncestorID != T {
		t.Fatalf("frank on S2: %+v %v, want implicit admin via T", m, ok)
	}
	if got := sc().TeamEKRecipients(S2); len(got) != 0 {
		t.Fatalf("implicit admins are team EK recipients: %v", got)
	}
	// Chat membership and KBFS folder access follow explicit members only:
	// an implicit admin manages S2 but isn't given its application keys.
	if got := sc().TeamExplicitRoles(S2); len(got) != 0 {
		t.Fatalf("implicit admins counted as explicit members of S2: %v", got)
	}
	if got := sc().TeamExplicitRoles(S); !maps.Equal(got, map[string]int{erin.UID: 2, frank.UID: 2}) {
		t.Fatalf("explicit roles on S = %v, want erin and frank writers only", got)
	}
	// Demoting frank in T ends his implicit adminship below it.
	f.expect(SCOk, "demote frank", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("writer", frank)))
	wantRoles("after demotion", S2, map[string]int{alice.UID: 3})

	// A deleted team has no members.
	del := f.link(aKey, alice, "team.delete_subteam", S, map[string]any{"subteam": map[string]any{"id": S2, "name": "mship.sub.deep"}, "admin": adm})
	delUp := f.link(aKey, alice, "team.delete_up_pointer", S2, map[string]any{"name": "mship.sub.deep",
		"parent": map[string]any{"id": S, "seqno": f.seqnos[S] + 1, "seq_type": 3}, "admin": adm})
	f.expect(SCOk, "delete nested subteam", aKey, alice, del, delUp)
	if got := sc().TeamMembers(S2); len(got) != 0 {
		t.Fatalf("deleted team has members %v", got)
	}
	if _, ok := membershipOf(sc(), alice.UID, S2); ok {
		t.Fatalf("deleted team listed in alice's memberships")
	}

	// Implicit teams: owners and readers; a reset reader re-added under
	// the new UserVersion stays a reader.
	name := "__keybase_implicit_team__" + strings.Repeat("ab", 16)
	I := rootTeamID(name)
	f.expect(SCOk, "implicit team", aKey, alice, f.link(aKey, alice, "team.root", I, map[string]any{"name": name, "is_implicit": true,
		"members": map[string]any{"owner": []string{uv1(alice)}, "reader": []string{uv1(bob)}}}))
	if m, ok := membershipOf(sc(), bob.UID, I); !ok || m.Role != 1 || !m.IsImplicitTeam {
		t.Fatalf("bob on the implicit team: %+v %v, want reader of an implicit team", m, ok)
	}
	f.expect(SCOk, "implicit team accepts bob's reset", aKey, alice, f.link(aKey, alice, "team.change_membership", I, map[string]any{"is_implicit": true,
		"members": map[string]any{"reader": []string{uvN(bob, 2)}, "none": []string{uvN(bob, 1)}}}))
	wantRoles("implicit team after reset", I, map[string]int{alice.UID: 4, bob.UID: 1})

	// Every chain replayed: nothing came from the fallback parser.
	for _, id := range []string{T, S, S2, I} {
		if r := sc().TeamRoster(id); r == nil || r.state == nil {
			t.Fatalf("team %s has no player state", id)
		}
	}
}

// TestTeamMembershipFallback: a team whose stored chain does not replay
// (here: links stored by Accept without signatures) falls back to reading
// the raw links. A legacy subteam still gets its parent's admins.
func TestTeamMembershipFallback(t *testing.T) {
	alice := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bob := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	teamID := "cccccccccccccccccccccccccccccc24"
	root := func(s *SigchainStore) {
		s.Accept(&SigchainLink{Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`})
	}
	change := func(s *SigchainStore, slot, uid string) {
		s.Accept(&SigchainLink{Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"` + slot + `":["` + uid + `%1"]}}}}`})
	}

	t.Run("roles, removal and leave", func(t *testing.T) {
		s := NewSigchainStore()
		root(s)
		change(s, "writer", bob)
		if got := s.TeamRoles(teamID); !maps.Equal(got, map[string]int{alice: 4, bob: 2}) {
			t.Fatalf("roles %v", got)
		}
		if r := s.TeamRoster(teamID); r == nil || r.state != nil {
			t.Fatalf("unsigned chain has a player state")
		}
		change(s, "admin", bob)
		if m, _ := membershipOf(s, bob, teamID); m.Role != 3 {
			t.Fatalf("bob after promotion: %+v", m)
		}
		change(s, "none", bob)
		if got := s.TeamMembers(teamID); !slices.Equal(got, []string{alice}) {
			t.Fatalf("members after removal %v", got)
		}
		change(s, "writer", bob)
		s.Accept(&SigchainLink{Type: "team.leave", TeamID: teamID,
			SigInner: `{"body":{"version":2,"key":{"uid":"` + bob + `"},"team":{}}}`})
		if got := s.TeamMembershipsForUID(bob); len(got) != 0 {
			t.Fatalf("bob after leave: %v", got)
		}
		if got := s.TeamMembershipsForUID(alice); len(got) != 1 || got[0].Role != 4 {
			t.Fatalf("alice: %v", got)
		}
	})

	t.Run("implicit flag and case-folded UIDs", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"is_implicit":true,"members":{"owner":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%1"]}}}}`})
		got := s.TeamMembershipsForUID(alice)
		if len(got) != 1 || got[0].Role != 4 || !got[0].IsImplicitTeam {
			t.Fatalf("got %v, want alice owner of an implicit team", got)
		}
	})

	t.Run("legacy subteam gets parent admins", func(t *testing.T) {
		s := NewSigchainStore()
		subID := "ddddddddddddddddddddddddddddddd5"
		root(s)
		s.Accept(&SigchainLink{Type: "team.subteam_head", TeamID: subID, Version: 2,
			SigInner: `{"body":{"team":{"parent":{"id":"` + teamID + `"},"members":{}}}}`})
		s.Accept(&SigchainLink{Type: "team.change_membership", TeamID: subID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`})
		if got := s.TeamRoles(subID); !maps.Equal(got, map[string]int{alice: 3, bob: 2}) {
			t.Fatalf("subteam roles %v, want alice implicit admin and bob writer", got)
		}
		if m, ok := membershipOf(s, alice, subID); !ok || m.ImplicitAncestorID != teamID {
			t.Fatalf("alice on the subteam: %+v %v", m, ok)
		}
	})
}
