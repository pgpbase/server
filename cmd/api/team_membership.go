// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"log"
	"strings"
	"sync"

	"github.com/keybase/client/go/libkb"
	"github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/client/go/teams"
)

// Team membership.
//
// Who is in a team, and with what role, is read from the team chain
// player's state (team_player.go): the same teams.TeamSigChainState the
// daemon's TeamLoader builds from the chain. A member is a UserVersion whose
// latest role is not NONE (TeamSigChainState.GetUserRole), so removals,
// leaves, a reset user replaced by its new UserVersion in the same link,
// bots and restricted bots come out exactly as the daemon sees them. A
// reset user who was not replaced yet keeps the old UserVersion's role, as
// on the chain (implicit teams list such users until someone re-adds them).
// Members are keyed by UID; a UID with several live UserVersions takes the
// role of the one with the highest eldest seqno (GetLatestUVWithUID).
//
// Implicit admins of a subteam are the owners and admins of every ancestor
// team, as teams.(*TeamLoader).ImplicitAdmins computes them, read from the
// ancestors' player states. A deleted team has no members: the daemon cannot
// load it.
//
// A team whose stored chain does not replay (teamPlayerEntry.err) falls back
// to the old reading of the raw links (legacyTeamRoles), logged once per
// team.

// teamMember is one UID's standing in a team.
type teamMember struct {
	// Role is the explicit role on the team's own chain (NONE if the UID
	// only has implicit admin power).
	Role keybase1.TeamRole
	// Ancestor is the closest ancestor team in which the UID is an
	// explicit owner or admin, which makes it an implicit admin here; ""
	// if none.
	Ancestor string
}

// effective is the role a UID is treated as having: its explicit role, or
// admin for an implicit admin with no explicit role. Role numbers are
// keybase1.TeamRole (1=reader 2=writer 3=admin 4=owner 5=bot
// 6=restricted_bot).
func (m teamMember) effective() keybase1.TeamRole {
	if m.Role == keybase1.TeamRole_NONE && m.Ancestor != "" {
		return keybase1.TeamRole_ADMIN
	}
	return m.Role
}

// teamRoster is the membership of one team.
type teamRoster struct {
	members  map[string]teamMember    // uid → standing; entries have an explicit role or an Ancestor
	implicit bool                     // implicit (impteam) team
	deleted  bool                     // team.delete_root / team.delete_up_pointer played
	state    *teams.TeamSigChainState // player state; nil when read by the legacy parser
}

// rosterFallbackLogged records the teams whose membership was read with the
// legacy parser, so the fallback is logged once per team.
var rosterFallbackLogged sync.Map

// TeamRoster returns the membership of teamID, or nil for an unknown team.
func (s *SigchainStore) TeamRoster(teamID string) *teamRoster {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rosterLocked(teamID, map[string]*teamRoster{}, map[string]bool{})
}

// rosterLocked computes the roster of teamID, memoized in cache; visiting
// breaks a (malformed) parent cycle. Caller holds s.mu for writing
// (playerLocked may rebuild the cached player state).
func (s *SigchainStore) rosterLocked(teamID string, cache map[string]*teamRoster, visiting map[string]bool) *teamRoster {
	if r, ok := cache[teamID]; ok {
		return r
	}
	chain := s.team[teamID]
	if len(chain) == 0 || visiting[teamID] {
		return nil
	}
	visiting[teamID] = true
	defer delete(visiting, teamID)

	r := &teamRoster{members: map[string]teamMember{}}
	parentID := ""
	e := s.playerLocked(teamID)
	switch {
	case e.err == nil && e.deleted:
		r.deleted = true
		if e.state != nil {
			r.state, r.implicit = e.state, e.state.IsImplicit()
		}
		cache[teamID] = r
		return r
	case e.err == nil && e.state != nil:
		st := e.state
		r.state, r.implicit = st, st.IsImplicit()
		eldest := map[string]keybase1.Seqno{}
		for _, uv := range st.GetAllUVs() {
			role, _ := st.GetUserRole(uv)
			if role == keybase1.TeamRole_NONE {
				continue
			}
			uid := uv.Uid.String()
			if _, ok := r.members[uid]; ok && eldest[uid] >= uv.EldestSeqno {
				continue
			}
			eldest[uid] = uv.EldestSeqno
			r.members[uid] = teamMember{Role: role}
		}
		if p := st.GetParentID(); p != nil {
			parentID = p.String()
		}
	default:
		if _, logged := rosterFallbackLogged.LoadOrStore(teamID, true); !logged {
			log.Printf("team membership: team %s has no player state (%v); reading members from the raw links", teamID, e.err)
		}
		roles, pid, implicit := legacyTeamRoles(chain)
		for uid, role := range roles {
			r.members[uid] = teamMember{Role: role}
		}
		parentID, r.implicit = pid, implicit
	}

	if parentID != "" {
		if pr := s.rosterLocked(strings.ToLower(parentID), cache, visiting); pr != nil && !pr.deleted {
			for uid, pm := range pr.members {
				anc := pm.Ancestor
				if pm.Role == keybase1.TeamRole_OWNER || pm.Role == keybase1.TeamRole_ADMIN {
					anc = strings.ToLower(parentID)
				}
				if anc == "" {
					continue
				}
				m := r.members[uid]
				m.Ancestor = anc
				r.members[uid] = m
			}
		}
	}
	cache[teamID] = r
	return r
}

// roles is the effective role of every member (explicit members and
// implicit admins).
func (r *teamRoster) roles() map[string]int {
	out := map[string]int{}
	if r == nil {
		return out
	}
	for uid, m := range r.members {
		if role := m.effective(); role != keybase1.TeamRole_NONE {
			out[uid] = int(role)
		}
	}
	return out
}

// uids lists every member (explicit members and implicit admins).
func (r *teamRoster) uids() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.members))
	for uid, m := range r.members {
		if m.effective() != keybase1.TeamRole_NONE {
			out = append(out, uid)
		}
	}
	return out
}

// TeamMembers returns the UIDs of teamID's members: everyone with an
// explicit role (bots and restricted bots included) plus the implicit admins
// of a subteam. Nil for an unknown or deleted team. Used for the chat
// server's explicit-team membership, team/get's current-member check and
// member counts.
func (s *SigchainStore) TeamMembers(teamID string) []string {
	return s.TeamRoster(teamID).uids()
}

// TeamRoles returns teamID's members with their effective roles
// (keybase1.TeamRole numbers; implicit admins without an explicit role are
// admins).
func (s *SigchainStore) TeamRoles(teamID string) map[string]int {
	return s.TeamRoster(teamID).roles()
}

// TeamExplicitMembers returns the UIDs with an explicit role in teamID
// (bots and restricted bots included), without a subteam's implicit admins.
// That is the set the daemon gives the team's application keys to
// (teams.(*Team) TeamPlusApplicationKeys uses Members()), so it is what chat
// membership and KBFS folder access follow: implicit admins manage a subteam
// but read its chat and files only after adding themselves.
func (s *SigchainStore) TeamExplicitMembers(teamID string) []string {
	var out []string
	for uid := range s.TeamExplicitRoles(teamID) {
		out = append(out, uid)
	}
	return out
}

// TeamExplicitRoles is TeamRoles without implicit admins.
func (s *SigchainStore) TeamExplicitRoles(teamID string) map[string]int {
	out := map[string]int{}
	r := s.TeamRoster(teamID)
	if r == nil {
		return out
	}
	for uid, m := range r.members {
		if m.Role != keybase1.TeamRole_NONE {
			out[uid] = int(m.Role)
		}
	}
	return out
}

// TeamEKRecipients returns the UIDs a new team EK is boxed for: the explicit
// members other than restricted bots. Implicit admins are not team EK
// recipients (teams.(*Team).rotateBoxes takes the EK recipients before it
// adds them), and the daemon drops any UID that is not an explicit member
// (ephemeral/team_ek.go::fetchTeamMemberStatements); restricted bots get
// teambot keys instead.
func (s *SigchainStore) TeamEKRecipients(teamID string) []string {
	r := s.TeamRoster(teamID)
	if r == nil {
		return nil
	}
	var out []string
	for uid, m := range r.members {
		if m.Role != keybase1.TeamRole_NONE && m.Role != keybase1.TeamRole_RESTRICTEDBOT {
			out = append(out, uid)
		}
	}
	return out
}

// TeamPTKEncryptionKID is the encryption KID of the team's newest per-team
// key, "" if none. Read from the player state; a team without one falls back
// to the newest body.team.per_team_key of the raw links.
func (s *SigchainStore) TeamPTKEncryptionKID(teamID string) string {
	r := s.TeamRoster(teamID)
	if r == nil {
		return ""
	}
	if r.state != nil {
		ptk, err := r.state.GetLatestPerTeamKey(libkb.NewMetaContextBackground(teamPlayerG()))
		if err == nil {
			return ptk.EncKID.String()
		}
	}
	return legacyPTKEncryptionKID(s.TeamLinks(teamID))
}

// TeamMembership is one entry of a per-UID membership listing returned by
// TeamMembershipsForUID. Role mirrors keybase1.TeamRole (0=none, 1=reader,
// 2=writer, 3=admin, 4=owner, 5=bot, 6=restricted_bot).
type TeamMembership struct {
	TeamID         string
	Role           int
	IsImplicitTeam bool
	// ImplicitAncestorID is set when this membership is INHERITED from an
	// ancestor team (the UID is admin/owner of an ancestor, granting implicit
	// admin role on this subteam). Role is then admin (3); the UID has no
	// explicit role on this team. Empty string for explicit memberships.
	ImplicitAncestorID string
}

// TeamMembershipsForUID lists every team uid is currently a member of: the
// teams where it has an explicit role, and the subteams where it has none but
// is an implicit admin (Role 3, ImplicitAncestorID the closest ancestor in
// which it is an owner or admin). The implicit entries make `keybase team
// show-tree` see the whole subteam hierarchy below a team the user
// administers. Deleted teams are left out.
func (s *SigchainStore) TeamMembershipsForUID(uid string) []TeamMembership {
	target := strings.ToLower(strings.TrimSpace(uid))
	if target == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cache := map[string]*teamRoster{}
	var out []TeamMembership
	for tid := range s.team {
		r := s.rosterLocked(tid, cache, map[string]bool{})
		if r == nil || r.deleted {
			continue
		}
		m, ok := r.members[target]
		if !ok {
			continue
		}
		e := TeamMembership{TeamID: tid, Role: int(m.effective()), IsImplicitTeam: r.implicit}
		if m.Role == keybase1.TeamRole_NONE {
			e.ImplicitAncestorID = m.Ancestor
		}
		if e.Role != 0 {
			out = append(out, e)
		}
	}
	return out
}

// legacyTeamRoles is the reading of a team chain used before the chain
// player, kept for chains that do not replay: walk the links in order, each
// link's body.team.members.{role} lists (UIDs case-folded, "%eldest"
// stripped) set the role, the "none" list last; team.leave clears the
// signer (body.key.uid). Returns the UIDs with a non-NONE role, the parent
// of a subteam (from team.subteam_head) and whether team.root declared an
// implicit team.
func legacyTeamRoles(links []*SigchainLink) (map[string]keybase1.TeamRole, string, bool) {
	roles := map[string]keybase1.TeamRole{}
	parentID := ""
	implicit := false
	for _, link := range links {
		if link == nil || link.SigInner == "" {
			continue
		}
		var parsed struct {
			Body struct {
				Key struct {
					UID string `json:"uid"`
				} `json:"key"`
				Team struct {
					IsImplicit bool `json:"is_implicit"`
					Parent     struct {
						ID string `json:"id"`
					} `json:"parent"`
					Members struct {
						Owner         []string `json:"owner"`
						Admin         []string `json:"admin"`
						Writer        []string `json:"writer"`
						Reader        []string `json:"reader"`
						Bot           []string `json:"bot"`
						RestrictedBot []string `json:"restricted_bot"`
						None          []string `json:"none"`
					} `json:"members"`
				} `json:"team"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(link.SigInner), &parsed) != nil {
			continue
		}
		switch link.Type {
		case "team.root":
			implicit = parsed.Body.Team.IsImplicit
		case "team.subteam_head":
			parentID = parsed.Body.Team.Parent.ID
		case "team.leave":
			if u := strings.ToLower(strings.TrimSpace(parsed.Body.Key.UID)); u != "" {
				delete(roles, u)
			}
			continue
		}
		assign := func(uvs []string, role keybase1.TeamRole) {
			for _, uv := range uvs {
				u, _, _ := strings.Cut(uv, "%")
				if u = strings.ToLower(strings.TrimSpace(u)); u == "" {
					continue
				}
				if role == keybase1.TeamRole_NONE {
					delete(roles, u)
				} else {
					roles[u] = role
				}
			}
		}
		mem := parsed.Body.Team.Members
		assign(mem.Owner, keybase1.TeamRole_OWNER)
		assign(mem.Admin, keybase1.TeamRole_ADMIN)
		assign(mem.Writer, keybase1.TeamRole_WRITER)
		assign(mem.Reader, keybase1.TeamRole_READER)
		assign(mem.Bot, keybase1.TeamRole_BOT)
		assign(mem.RestrictedBot, keybase1.TeamRole_RESTRICTEDBOT)
		assign(mem.None, keybase1.TeamRole_NONE)
	}
	return roles, parentID, implicit
}

// legacyPTKEncryptionKID is the encryption KID of the newest
// body.team.per_team_key in the raw links, "" if none.
func legacyPTKEncryptionKID(links []*SigchainLink) string {
	kid, gen := "", 0
	for _, link := range links {
		if link == nil || link.SigInner == "" {
			continue
		}
		var parsed struct {
			Body struct {
				Team struct {
					PerTeamKey *struct {
						Generation    int    `json:"generation"`
						EncryptionKID string `json:"encryption_kid"`
					} `json:"per_team_key"`
				} `json:"team"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(link.SigInner), &parsed) != nil {
			continue
		}
		if k := parsed.Body.Team.PerTeamKey; k != nil && k.EncryptionKID != "" && k.Generation >= gen {
			kid, gen = k.EncryptionKID, k.Generation
		}
	}
	return kid
}
