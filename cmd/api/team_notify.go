// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"log"
	"sort"
	"strings"

	"github.com/keybase/client/go/protocol/keybase1"
)

// Team change notifications.
//
// When a team's chain grows, the Keybase server tells the daemons of the
// people concerned through gregor, and the daemon's teamHandler
// (client/go/service/team_handler.go) acts on the item:
//
//   - team.change, body []keybase1.TeamChangeRow: teams.HandleChangeNotification
//     hints the team loaders at latest_seqno (so the next load fetches the
//     new links) and fires NotifyTeam.TeamChangedByID, on which KBFS drops
//     its cached team info (libkbfs KeybaseServiceBase.TeamChangedByID) and
//     reloads the team, keys and membership, on the next access.
//   - team.rename, same body: as team.change with Renamed set; the daemon
//     also purges its resolver cache and KBFS renames the folder.
//   - team.delete, same body: teams.HandleDeleteNotification tombstones the
//     team and fires NotifyTeam.TeamDeleted.
//   - team.exit, body []keybase1.TeamExitRow: teams.HandleExitNotification
//     freezes the team (the next load starts from scratch) and fires
//     NotifyTeam.TeamExit; the daemon then dismisses the item.
//   - team.newly_added_to_team, body []{id, name, implicit_team}:
//     NotifyTeam.NewlyAddedToTeam, and the "new team" badge
//     (badges/badgestate.go) until the user dismisses it.
//
// Recipients: everyone who was a member before the change or is one after
// it (implicit admins of a subteam included, since they load it too). Users
// who are no longer members also get team.exit, users who became members
// (other than the signer) team.newly_added_to_team, and a deleted team's
// former members team.delete instead of team.change.
//
// Items go through the chat server's gregor (ChatPusher.PushGregorItem),
// keyed by team ID so a user keeps the latest item of each category per
// team.

// teamNotifySnap is a team's state at one point of a sig/multi.
type teamNotifySnap struct {
	exists   bool
	deleted  bool
	implicit bool
	name     string
	seqno    int
	members  map[string]bool // explicit members and implicit admins
}

// teamNotifySnapshot reads teamID's members, name and chain length.
func (s *SigchainStore) teamNotifySnapshot(teamID string) teamNotifySnap {
	snap := teamNotifySnap{members: map[string]bool{}}
	r := s.TeamRoster(teamID)
	if r == nil {
		return snap
	}
	snap.exists, snap.deleted, snap.implicit = true, r.deleted, r.implicit
	// The registry holds an explicit team's full (dotted) name; the chain
	// state only its last part, which is the whole name of a root team
	// (an implicit team's __keybase_implicit_team__ name included).
	snap.name = s.ExplicitTeamName(teamID)
	if snap.name == "" && r.state != nil {
		snap.name = string(r.state.LatestLastNamePart())
	}
	snap.seqno = len(s.TeamLinks(teamID))
	if !r.deleted {
		for _, uid := range r.uids() {
			snap.members[uid] = true
		}
	}
	return snap
}

// teamNotifyPush is one gregor item for one user.
type teamNotifyPush struct {
	UID      string
	Category string
	Body     string
	Key      string // team ID: replaces the user's earlier item of the category for the team
}

// teamLinkChange is what one team's new links in a sig/multi did.
type teamLinkChange struct {
	types      []string
	keyRotated bool // a per_team_key in a link (rotate_key, or a removal's rotation)
}

// collectTeamLinkChanges groups the new (non-duplicate) team links of a
// batch by team ID.
func collectTeamLinkChanges(links []postedLink) (order []string, changes map[string]*teamLinkChange) {
	changes = map[string]*teamLinkChange{}
	for _, l := range links {
		if l.dup || l.TeamID == "" {
			continue
		}
		c := changes[l.TeamID]
		if c == nil {
			c = &teamLinkChange{}
			changes[l.TeamID] = c
			order = append(order, l.TeamID)
		}
		c.types = append(c.types, l.Type)
		if l.Type == "team.rotate_key" || linkHasPerTeamKey(l.SigInner) {
			c.keyRotated = true
		}
	}
	return order, changes
}

// linkHasPerTeamKey reports whether a team link's body carries a new
// per-team key (body.team.per_team_key).
func linkHasPerTeamKey(sigInner string) bool {
	if sigInner == "" {
		return false
	}
	var p struct {
		Body struct {
			Team struct {
				PerTeamKey json.RawMessage `json:"per_team_key"`
			} `json:"team"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(sigInner), &p) != nil {
		return false
	}
	k := strings.TrimSpace(string(p.Body.Team.PerTeamKey))
	return k != "" && k != "null"
}

// planTeamNotifications computes the gregor items for one team whose chain
// went from before to after with the links in change, signed by signerUID.
func planTeamNotifications(teamID, signerUID string, change *teamLinkChange, before, after teamNotifySnap) []teamNotifyPush {
	if change == nil || !after.exists {
		return nil
	}
	name := after.name
	if name == "" {
		name = before.name
	}
	row := keybase1.TeamChangeRow{
		Id:           keybase1.TeamID(teamID),
		Name:         name,
		KeyRotated:   change.keyRotated,
		LatestSeqno:  keybase1.Seqno(after.seqno),
		ImplicitTeam: after.implicit,
	}
	category := "team.change"
	membershipLink, misc := false, false
	for _, t := range change.types {
		switch t {
		case "team.root", "team.subteam_head", "team.change_membership", "team.leave":
			membershipLink = true
		case "team.rename_up_pointer":
			category = "team.rename"
		case "team.delete_root", "team.delete_up_pointer":
			category = "team.delete"
		case "team.rotate_key":
		default:
			misc = true
		}
	}
	added, removed := diffMembers(before.members, after.members)
	row.MembershipChanged = membershipLink || len(added) > 0 || len(removed) > 0
	row.Misc = misc

	var pushes []teamNotifyPush
	add := func(uids []string, category string, body interface{}) {
		buf, err := json.Marshal(body)
		if err != nil {
			return
		}
		for _, uid := range uids {
			pushes = append(pushes, teamNotifyPush{UID: uid, Category: category, Body: string(buf), Key: teamID})
		}
	}
	if category == "team.delete" || after.deleted {
		add(sortedKeys(before.members), "team.delete", []keybase1.TeamChangeRow{row})
		return pushes
	}
	everyone := map[string]bool{}
	for uid := range before.members {
		everyone[uid] = true
	}
	for uid := range after.members {
		everyone[uid] = true
	}
	add(sortedKeys(everyone), category, []keybase1.TeamChangeRow{row})
	if len(removed) > 0 {
		add(removed, "team.exit", []keybase1.TeamExitRow{{Id: keybase1.TeamID(teamID)}})
	}
	if !after.implicit {
		var newcomers []string
		for _, uid := range added {
			if uid != signerUID {
				newcomers = append(newcomers, uid)
			}
		}
		type newlyAddedRow struct {
			ID       keybase1.TeamID `json:"id"`
			Name     string          `json:"name"`
			Implicit bool            `json:"implicit_team"`
		}
		add(newcomers, "team.newly_added_to_team", []newlyAddedRow{{ID: keybase1.TeamID(teamID), Name: name}})
	}
	return pushes
}

// diffMembers lists the UIDs only in after (added) and only in before
// (removed), sorted.
func diffMembers(before, after map[string]bool) (added, removed []string) {
	for uid := range after {
		if !before[uid] {
			added = append(added, uid)
		}
	}
	for uid := range before {
		if !after[uid] {
			removed = append(removed, uid)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// teamNotifier carries a sig/multi's team snapshots from before the append
// to after it.
type teamNotifier struct {
	sigchain *SigchainStore
	before   map[string]teamNotifySnap
}

// newTeamNotifier snapshots every team the batch touches. Call before
// appendLinkBatch.
func newTeamNotifier(sigchain *SigchainStore, links []postedLink) *teamNotifier {
	n := &teamNotifier{sigchain: sigchain, before: map[string]teamNotifySnap{}}
	for _, l := range links {
		if l.TeamID == "" {
			continue
		}
		if _, ok := n.before[l.TeamID]; !ok {
			n.before[l.TeamID] = sigchain.teamNotifySnapshot(l.TeamID)
		}
	}
	return n
}

// plan computes the pushes for the batch once it is stored.
func (n *teamNotifier) plan(signerUID string, links []postedLink) []teamNotifyPush {
	order, changes := collectTeamLinkChanges(links)
	var out []teamNotifyPush
	for _, teamID := range order {
		after := n.sigchain.teamNotifySnapshot(teamID)
		out = append(out, planTeamNotifications(teamID, signerUID, changes[teamID], n.before[teamID], after)...)
	}
	return out
}

// sendTeamNotifications delivers pushes in order, off the request path: an unreachable chat
// server must not hold up sig/multi.
func sendTeamNotifications(pusher *ChatPusher, pushes []teamNotifyPush) {
	if pusher == nil || len(pushes) == 0 {
		return
	}
	go func() {
		for _, p := range pushes {
			pusher.PushKeyedGregorItem(context.Background(), p.UID, p.Category, p.Body, p.Key)
		}
		log.Printf("team-notify: sent %d gregor item(s)", len(pushes))
	}()
}
