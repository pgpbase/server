// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"testing"
)

// TestTeamMembershipsForUID_ChainWalk exercises the team-chain role walking
// behind handleTeamForUser. Each sub-case feeds a sequence of accepted team
// links into SigchainStore and asserts the resulting per-UID role matches
// what TeamMembershipsForUID computes.
//
// Roles match keybase1.TeamRole — 0=none, 1=reader, 2=writer, 3=admin,
// 4=owner, 5=bot, 6=restricted_bot. Note the "none" slot encodes a
// remove-member operation: the UID's role resets to 0 and the team is
// omitted from TeamMembershipsForUID's result.
func TestTeamMembershipsForUID_ChainWalk(t *testing.T) {
	alice := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bob := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	teamID := "cccccccccccccccccccccccccccccc24"

	t.Run("team.root with alice as owner — solo team", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type:     "team.root",
			TeamID:   teamID,
			Version:  2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(alice)
		if len(got) != 1 {
			t.Fatalf("expected 1 membership for alice, got %d", len(got))
		}
		if got[0].Role != 4 {
			t.Fatalf("alice should be OWNER (4); got %d", got[0].Role)
		}
		if got[0].TeamID != teamID {
			t.Fatalf("team_id mismatch: got %s", got[0].TeamID)
		}
		if bobGot := s.TeamMembershipsForUID(bob); len(bobGot) != 0 {
			t.Fatalf("bob should have no memberships; got %d", len(bobGot))
		}
	})

	t.Run("team.change_membership adds bob as writer", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type:     "team.root",
			TeamID:   teamID,
			Version:  2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type:     "team.change_membership",
			TeamID:   teamID,
			Version:  0, // upstream-buggy envelope
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(bob)
		if len(got) != 1 || got[0].Role != 2 {
			t.Fatalf("bob should be WRITER (2); got %v", got)
		}
		// alice's role must still be owner — change_membership didn't touch her.
		aliceGot := s.TeamMembershipsForUID(alice)
		if len(aliceGot) != 1 || aliceGot[0].Role != 4 {
			t.Fatalf("alice should still be OWNER (4); got %v", aliceGot)
		}
	})

	t.Run("change_membership promotes bob to admin", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"admin":["` + bob + `%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(bob)
		if len(got) != 1 || got[0].Role != 3 {
			t.Fatalf("bob should be ADMIN (3) after promotion; got %v", got)
		}
	})

	t.Run("change_membership removes bob via none slot", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"none":["` + bob + `%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(bob)
		if len(got) != 0 {
			t.Fatalf("bob should be removed (no memberships); got %v", got)
		}
		// alice still owner.
		aliceGot := s.TeamMembershipsForUID(alice)
		if len(aliceGot) != 1 || aliceGot[0].Role != 4 {
			t.Fatalf("alice should still be OWNER (4); got %v", aliceGot)
		}
	})

	t.Run("implicit team is flagged via is_implicit", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"is_implicit":true,"members":{"owner":["` + alice + `%1","` + bob + `%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(alice)
		if len(got) != 1 {
			t.Fatalf("alice should have one membership; got %d", len(got))
		}
		if !got[0].IsImplicitTeam {
			t.Fatalf("team should be flagged as implicit")
		}
	})

	t.Run("UV suffix is stripped case-insensitively", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%1"]}}}}`,
		})
		got := s.TeamMembershipsForUID(alice) // lowercase
		if len(got) != 1 || got[0].Role != 4 {
			t.Fatalf("lowercase UID should match uppercase storage; got %v", got)
		}
	})

	t.Run("team.leave clears the signer's role (Step 20)", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		// bob signs a team.leave link himself. Upstream encodes the signer
		// in body.key.uid; computeRoleForUID and TeamMembers must clear
		// bob's role on this link (no members map present). Mirrors how
		// `keybase team leave` is shaped from bob's daemon.
		s.Accept(&SigchainLink{
			Type: "team.leave", TeamID: teamID,
			SigInner: `{"body":{"version":2,"key":{"uid":"` + bob + `"},"team":{}}}`,
		})
		got := s.TeamMembershipsForUID(bob)
		if len(got) != 0 {
			t.Fatalf("bob should be gone after team.leave; got %v", got)
		}
		aliceGot := s.TeamMembershipsForUID(alice)
		if len(aliceGot) != 1 || aliceGot[0].Role != 4 {
			t.Fatalf("alice should still be OWNER after bob's leave; got %v", aliceGot)
		}
		members := s.TeamMembers(teamID)
		if len(members) != 1 || members[0] != alice {
			t.Fatalf("TeamMembers should be [alice] after bob's leave; got %v", members)
		}
	})

	// Subteam parent-admin fan-in (Step 22). When TeamMembers is called on
	// a subteam (first link = team.subteam_head with body.team.parent.id),
	// the returned UID set must include the parent's admins+owners as
	// implicit admins on top of the subteam's explicit members. Without
	// this fan-in, alice (parent owner) wouldn't appear in the subteam's
	// chat server membership snapshot even though she's the implicit
	// admin who would receive chat traffic on the subteam.
	t.Run("subteam includes parent admins (Step 22 fan-in)", func(t *testing.T) {
		s := NewSigchainStore()
		parentID := teamID
		subID := "ddddddddddddddddddddddddddddddd5"
		// Parent: alice owner.
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: parentID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		// Subteam_head: parent pointer set, no explicit members yet.
		s.Accept(&SigchainLink{
			Type: "team.subteam_head", TeamID: subID, Version: 2,
			SigInner: `{"body":{"team":{"parent":{"id":"` + parentID + `"},"members":{}}}}`,
		})
		// Subteam add-member: alice promotes bob to writer.
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: subID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		members := s.TeamMembers(subID)
		if len(members) != 2 {
			t.Fatalf("subteam should have 2 members (bob writer + alice implicit admin); got %d (%v)", len(members), members)
		}
		hasAlice := false
		hasBob := false
		for _, m := range members {
			if m == alice {
				hasAlice = true
			}
			if m == bob {
				hasBob = true
			}
		}
		if !hasAlice {
			t.Fatalf("subteam TeamMembers missing alice (parent owner): %v", members)
		}
		if !hasBob {
			t.Fatalf("subteam TeamMembers missing bob (writer): %v", members)
		}
	})

	// TeamMembers (the UID set used by the chat-pusher) must honor the
	// "none" slot too — the prior implementation just unioned across
	// owner/admin/writer/reader slots and left removed UIDs in the set,
	// which kept the chat server's explicit_team snapshot stale after
	// `team remove-member` even though TeamMembershipsForUID had already
	// dropped the role to 0. This sub-test guards the parity.
	t.Run("TeamMembers honors none slot for removal", func(t *testing.T) {
		s := NewSigchainStore()
		s.Accept(&SigchainLink{
			Type: "team.root", TeamID: teamID, Version: 2,
			SigInner: `{"body":{"team":{"members":{"owner":["` + alice + `%1"]}}}}`,
		})
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"writer":["` + bob + `%1"]}}}}`,
		})
		// alice + bob both present pre-removal.
		members := s.TeamMembers(teamID)
		if len(members) != 2 {
			t.Fatalf("expected 2 members after add; got %d (%v)", len(members), members)
		}
		s.Accept(&SigchainLink{
			Type: "team.change_membership", TeamID: teamID,
			SigInner: `{"body":{"version":2,"team":{"members":{"none":["` + bob + `%1"]}}}}`,
		})
		// alice only after remove.
		members = s.TeamMembers(teamID)
		if len(members) != 1 || members[0] != alice {
			t.Fatalf("expected only alice after remove; got %v", members)
		}
	})
}
