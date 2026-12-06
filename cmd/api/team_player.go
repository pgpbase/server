// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/keybase/client/go/libkb"
	"github.com/keybase/client/go/logger"
	"github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/client/go/teams"
)

// Team sigchain semantics.
//
// Every team link posted to sig/multi is replayed, before it is stored, with
// upstream's own team chain player (teams.AppendChainLink, the function the
// daemon's TeamLoader and its pre-post check run). The player enforces the
// link rules per type (required/forbidden sections, first-in-chain, implicit
// team restrictions), the role the signer needs (admin for membership,
// invites, settings, bots and subteam links; writer for rotate_key; explicit
// writer for team.kbfs; a member to leave; an owner to add or demote owners;
// the signer of a new root team is one of its owners), member sanity (no
// owners in subteams, only owners and readers in implicit teams, the
// implicit-team reset/invite rules), invite sanity, root team ID =
// hash(name), subteam names one level under the parent, rename depth and
// root ancestor, and the per-team-key reverse signature.
//
// Around the player the server does what the TeamLoader does before calling
// it (teams/loader2.go::verifyLink): the signer's UserVersion is the
// authenticated caller's uid and current eldest seqno, and implicit admin
// (admin power derived from an ancestor team) is granted only when the link's
// body.team.admin names an ancestor in which the signer became admin at that
// seqno and still is one. On top of that, policy the real server enforces
// and the player leaves to it: a new per-team key is generation latest+1
// (SCTeamBadGeneration); a root team keeps at least one owner
// (SCTeamNeedOwner); the parent half of a subteam create, rename or delete is
// on the parent chain; team.delete_root (which the player refuses to play)
// needs an explicit owner, and a deleted team takes no more links.
//
// The player state of each team is cached in SigchainStore.players and
// updated under SigchainStore.mu together with AppendOrdered's append, so a
// batch is checked and applied atomically. The cache is rebuilt lazily from
// the stored links (after a restart, a Restore, or links stored by Accept),
// replaying each with the signer recorded on the link.
//
// Not checked here (the server has no view of them): that the signing key
// was valid at the link's merkle time (authorizeLinkBatch checks it is an
// active key of the caller now), the hidden team chain (sig3 links; PTK
// generations rotated on the hidden chain), and the box/seed contents.

// teamPlayerEntry is the replayed state of one team chain.
type teamPlayerEntry struct {
	state   *teams.TeamSigChainState // nil before the first link
	links   int                      // stored links the state reflects
	deleted bool                     // team.delete_root or team.delete_up_pointer played
	err     error                    // the stored chain does not replay
}

func (e *teamPlayerEntry) clone() *teamPlayerEntry {
	c := *e
	if e.state != nil {
		c.state = e.state.DeepCopyToPtr()
	}
	return &c
}

var (
	teamPlayerGOnce sync.Once
	teamPlayerGCtx  *libkb.GlobalContext
)

// noProofServices answers GetServiceType for TeamInviteTypeFromString: no
// parameterized proof services, so an unknown invite type stays "unknown"
// (which the player accepts, as the daemon does).
type noProofServices struct{}

func (noProofServices) GetServiceType(context.Context, string) libkb.ServiceType { return nil }
func (noProofServices) ListProofCheckers(libkb.MetaContext) []string             { return nil }
func (noProofServices) ListServicesThatAcceptNewProofs(libkb.MetaContext) []string {
	return nil
}

func (noProofServices) ListDisplayConfigs(libkb.MetaContext) []keybase1.ServiceDisplayConfig {
	return nil
}
func (noProofServices) SuggestionFoldPriority(libkb.MetaContext) int { return 0 }
func (noProofServices) Shutdown()                                    {}

// teamPlayerG returns the GlobalContext the player runs with. The player only
// reads g.Log (reverse-sig verification), g.Env (Test.TeamNoHeadMerkleStore,
// run mode) and g.GetProofServices (invite types), so the context is built
// without Init: no API client, no local database, no daemon state. Its home
// points at a directory that is never created, so nothing can read or write a
// real ~/.config/keybase through it.
func teamPlayerG() *libkb.GlobalContext {
	teamPlayerGOnce.Do(func() {
		g := libkb.NewGlobalContext()
		g.Log = logger.NewNull()
		g.Env = libkb.NewEnv(nil, nil, g.GetLog)
		g.Env.Test.Home = filepath.Join(os.TempDir(), "pgpbase-team-player-unused-home")
		g.Env.Test.TeamNoHeadMerkleStore = true
		g.SetProofServices(noProofServices{})
		teamPlayerGCtx = g
	})
	return teamPlayerGCtx
}

// teamSignerUV is the UserVersion of a team link's signer.
func teamSignerUV(uid string, eldest int) (keybase1.UserVersion, error) {
	u, err := keybase1.UIDFromString(strings.ToLower(uid))
	if err != nil {
		return keybase1.UserVersion{}, err
	}
	return keybase1.NewUserVersion(u, keybase1.Seqno(eldest)), nil
}

// unpackTeamLink turns a posted or stored team link into the player's input,
// the way the daemon reads a team/get chain entry (SCChainLink: sig,
// payload_json, seqno, version 2).
func unpackTeamLink(l *SigchainLink, seqno int64, uv keybase1.UserVersion) (*teams.ChainLinkUnpacked, *teams.SCChainLinkPayload, error) {
	src := &teams.SCChainLink{
		Seqno:       keybase1.Seqno(seqno),
		Sig:         l.Sig,
		Payload:     l.SigInner,
		UID:         uv.Uid,
		EldestSeqno: uv.EldestSeqno,
		Version:     libkb.KeybaseSignatureV2,
	}
	link, err := teams.UnpackChainLink(src)
	if err != nil {
		return nil, nil, err
	}
	payload, err := src.UnmarshalPayload()
	if err != nil {
		return nil, nil, err
	}
	if payload.Body.Team == nil {
		return nil, nil, errors.New("missing team section")
	}
	return link, &payload, nil
}

// teamPlayerErr maps a player refusal to a status the daemon understands.
func teamPlayerErr(typ string, err error) *linkAuthError {
	var rs libkb.ReverseSigError
	msg := err.Error()
	switch {
	case errors.As(err, &rs):
		return linkErr(SCKeyBadSig, "KEY_BAD_SIG", "%s: %v", typ, err)
	case strings.Contains(msg, "permission"), strings.Contains(msg, "non-owner"),
		strings.Contains(msg, "is not an owner"):
		return linkErr(SCTeamWritePermDenied, "TEAM_WRITE_PERM_DENIED", "%s: %v", typ, err)
	}
	return linkErr(SCInputError, "INPUT_ERROR", "%s: invalid team link: %v", typ, err)
}

// playerLocked returns the cached player state of teamID, rebuilding it from
// the stored chain when the cache does not reflect every stored link. The
// result is shared: callers that change it work on a clone. Caller holds s.mu.
func (s *SigchainStore) playerLocked(teamID string) *teamPlayerEntry {
	chain := s.team[teamID]
	if e := s.players[teamID]; e != nil && e.links == len(chain) {
		return e
	}
	e := &teamPlayerEntry{}
	g := teamPlayerG()
	for i, l := range chain {
		e.links = i + 1
		if e.err != nil || e.deleted {
			continue
		}
		uv, implicitAdmin := storedTeamSigner(e.state, l)
		link, payload, err := unpackTeamLink(l, int64(i+1), uv)
		if err == nil {
			switch payload.Body.Type {
			case "team.delete_root", "team.delete_up_pointer":
				e.deleted = true
				continue
			}
			signer := teams.NewSignerX(uv, implicitAdmin)
			var next teams.TeamSigChainState
			if next, err = teams.AppendChainLink(context.Background(), g, keybase1.UserVersion{}, e.state, link, &signer); err == nil {
				e.state = &next
				continue
			}
		}
		e.err = fmt.Errorf("seqno %d (%s): %v", i+1, l.Type, err)
		log.Printf("team player: team %s chain does not replay: %v", teamID, e.err)
	}
	if s.players == nil {
		s.players = map[string]*teamPlayerEntry{}
	}
	s.players[teamID] = e
	return e
}

// storedTeamSigner is the signer a stored link was accepted with. Links
// stored before the signer was recorded fall back to the signer's UserVersion
// in the link's own member lists or in the team state, and to implicit admin
// when the link names another team as its admin source.
func storedTeamSigner(state *teams.TeamSigChainState, l *SigchainLink) (keybase1.UserVersion, bool) {
	var in struct {
		Body struct {
			Key struct {
				UID string `json:"uid"`
			} `json:"key"`
			Team struct {
				ID    string `json:"id"`
				Admin *struct {
					TeamID string `json:"team_id"`
				} `json:"admin"`
				Members map[string][]string `json:"members"`
			} `json:"team"`
		} `json:"body"`
	}
	_ = json.Unmarshal([]byte(l.SigInner), &in)
	uid := strings.ToLower(in.Body.Key.UID)
	if l.SignerEldestSeqno > 0 {
		uv, _ := teamSignerUV(uid, l.SignerEldestSeqno)
		return uv, l.SignerImplicitAdmin
	}
	implicit := in.Body.Team.Admin != nil && !strings.EqualFold(in.Body.Team.Admin.TeamID, in.Body.Team.ID)
	for _, uvs := range in.Body.Team.Members {
		for _, s := range uvs {
			if uv, err := keybase1.ParseUserVersion(keybase1.UserVersionPercentForm(s)); err == nil && uv.Uid.String() == uid {
				return uv, implicit
			}
		}
	}
	u, err := keybase1.UIDFromString(uid)
	if err != nil {
		return keybase1.UserVersion{}, implicit
	}
	if state != nil {
		if uv, err := state.GetLatestUVWithUID(u); err == nil {
			return uv, implicit
		}
	}
	return keybase1.NewUserVersion(u, 1), implicit
}

// teamAdminSigner decides whether uv may sign a link that needs admin power
// on the team whose state is state, as teams/loader2.go::
// verifyAdminPermissions does: without a body.team.admin section the signer
// must have been an explicit admin at loc; with one, the named team must be
// this team or an ancestor in which the signer became admin at the named
// seqno, and the signer must still be admin there (the loader proves the same
// with a happens-before check against the demotion). It reports whether the
// power is implicit (derived from an ancestor).
func teamAdminSigner(view func(string) *teamPlayerEntry, state *teams.TeamSigChainState,
	admin *teams.SCTeamAdmin, uv keybase1.UserVersion, loc keybase1.SigChainLocation) (bool, error) {
	if admin == nil {
		return false, state.AssertWasAdminAt(uv, loc)
	}
	adminID, err := admin.TeamID.ToTeamID()
	if err != nil {
		return false, err
	}
	adminState := state
	for !adminState.GetID().Eq(adminID) {
		parent := adminState.GetParentID()
		if parent == nil {
			return false, fmt.Errorf("admin team %s is not an ancestor of %s", adminID, state.GetID())
		}
		pe := view(parent.String())
		if pe == nil || pe.state == nil || pe.err != nil || pe.deleted {
			return false, fmt.Errorf("ancestor team %s is not available", parent)
		}
		adminState = pe.state
	}
	if err := adminState.AssertWasAdminAt(uv, admin.SigChainLocation()); err != nil {
		return false, err
	}
	if role, _ := adminState.GetUserRole(uv); !role.IsAdminOrAbove() {
		return false, fmt.Errorf("%v is no longer an admin of %s", uv, adminID)
	}
	return !adminState.GetID().Eq(state.GetID()), nil
}

// replayTeamLinksLocked plays the team links of an ordered batch (those with
// appended[i] set) on the cached team states, in batch order, and returns a
// commit function that installs the new states once the links are stored.
// Nothing is changed if a link is refused. Caller holds s.mu.
func (s *SigchainStore) replayTeamLinksLocked(batch []orderedLink, appended []bool) (func(), *linkAuthError) {
	staged := map[string]*teamPlayerEntry{}
	view := func(id string) *teamPlayerEntry {
		if e := staged[id]; e != nil {
			return e
		}
		if len(s.team[id]) == 0 {
			return nil
		}
		return s.playerLocked(id)
	}
	g := teamPlayerG()
	for i, b := range batch {
		l := b.Link
		if !appended[i] || l.TeamID == "" {
			continue
		}
		tid := l.TeamID
		e := staged[tid]
		if e == nil {
			e = s.playerLocked(tid).clone()
			staged[tid] = e
		}
		if e.err != nil {
			return nil, linkErr(SCGeneric, "GENERIC", "%s: team %s chain does not replay on this server: %v", l.Type, tid, e.err)
		}
		if e.deleted {
			return nil, linkErr(SCTeamNotFound, "TEAM_NOT_FOUND", "%s: team %s was deleted", l.Type, tid)
		}
		seqno := int64(e.links + 1)
		if b.Pos != nil {
			seqno = b.Pos.Seqno
		}
		uv := b.Signer
		if !uv.Uid.Exists() {
			return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "%s: no signer for team link", l.Type)
		}
		link, payload, err := unpackTeamLink(l, seqno, uv)
		if err != nil {
			return nil, linkErr(SCInputError, "INPUT_ERROR", "%s: cannot unpack team link: %v", l.Type, err)
		}
		team := payload.Body.Team
		typ := payload.Body.Type
		denied := func(err error) *linkAuthError {
			return linkErr(SCTeamWritePermDenied, "TEAM_WRITE_PERM_DENIED", "%s: %v lacks permission on team %s: %v", typ, uv, tid, err)
		}
		bad := func(format string, args ...any) *linkAuthError {
			return linkErr(SCInputError, "INPUT_ERROR", "%s: "+format, append([]any{typ}, args...)...)
		}
		tidT, err := keybase1.TeamIDFromString(tid)
		if err != nil {
			return nil, bad("bad team id: %v", err)
		}

		// The signer, as teams/loader2.go::verifyLink derives it.
		implicitAdmin := false
		if e.state != nil {
			minRole := link.LinkType().RequiresAtLeastRole()
			loc := link.SigChainLocation().Sub1()
			explicit := minRole == keybase1.TeamRole_NONE ||
				(!minRole.IsAdminOrAbove() && e.state.AssertWasRoleOrAboveAt(uv, minRole, loc) == nil)
			if !explicit {
				if implicitAdmin, err = teamAdminSigner(view, e.state, link.TeamAdmin(), uv, loc); err != nil {
					return nil, denied(err)
				}
			}
		} else if typ == "team.subteam_head" {
			// The loader checks a subteam head against its parent half
			// (team.new_subteam, which the player only lets a parent admin
			// sign). The head's signer must be a parent admin too.
			if team.Parent == nil || team.Name == nil {
				return nil, bad("missing parent or name")
			}
			pe := view(strings.ToLower(string(team.Parent.ID)))
			if pe == nil || pe.state == nil || pe.err != nil || pe.deleted {
				return nil, denied(fmt.Errorf("no parent team %s", team.Parent.ID))
			}
			at := keybase1.SigChainLocation{Seqno: pe.state.GetLatestSeqno(), SeqType: link.SigChainLocation().SeqType}
			if _, err := teamAdminSigner(view, pe.state, link.TeamAdmin(), uv, at); err != nil {
				return nil, denied(err)
			}
			name, err := keybase1.TeamNameFromString(string(*team.Name))
			if err != nil {
				return nil, bad("bad name: %v", err)
			}
			if err := pe.state.SubteamRenameOccurred(tidT, name, team.Parent.Seqno); err != nil {
				return nil, bad("parent chain has no matching team.new_subteam: %v", err)
			}
		}

		// Parent/child halves the player cannot see from one chain.
		switch typ {
		case "team.rename_subteam", "team.delete_subteam":
			if team.Subteam == nil || e.state == nil {
				return nil, bad("missing subteam")
			}
			child, err := keybase1.TeamIDFromString(strings.ToLower(string(team.Subteam.ID)))
			if err != nil {
				return nil, bad("bad subteam id %q", team.Subteam.ID)
			}
			if name, err := e.state.GetSubteamName(child); err != nil || name.IsNil() {
				return nil, bad("%s is not a subteam of %s", child, tid)
			}
		case "team.rename_up_pointer", "team.delete_up_pointer":
			if e.state == nil || !e.state.IsSubteam() || team.Parent == nil {
				return nil, bad("not a subteam link")
			}
			parentID, err := keybase1.TeamIDFromString(strings.ToLower(string(team.Parent.ID)))
			if err != nil || !parentID.Eq(*e.state.GetParentID()) {
				return nil, bad("wrong parent %q", team.Parent.ID)
			}
			pe := view(parentID.String())
			if pe == nil || pe.state == nil || pe.err != nil {
				return nil, bad("no parent team %s", parentID)
			}
			if typ == "team.delete_up_pointer" {
				if name, err := pe.state.GetSubteamName(tidT); err != nil || !name.IsNil() {
					return nil, bad("parent chain has no team.delete_subteam for %s", tid)
				}
				break
			}
			if team.Name == nil {
				return nil, bad("missing name")
			}
			name, err := keybase1.TeamNameFromString(string(*team.Name))
			if err != nil {
				return nil, bad("bad name: %v", err)
			}
			if err := pe.state.SubteamRenameOccurred(tidT, name, team.Parent.Seqno); err != nil {
				return nil, bad("parent chain has no matching team.rename_subteam: %v", err)
			}
		}

		switch typ {
		case "team.delete_root", "team.delete_up_pointer":
			// The player refuses to play deletions (TeamDeletedError);
			// the team simply ends. teams.(*Team).deleteRoot needs an
			// owner of a root team; the up pointer was checked above.
			if err := link.AssertInnerOuterMatch(); err != nil {
				return nil, bad("%v", err)
			}
			if typ == "team.delete_root" {
				if e.state == nil || e.state.IsSubteam() {
					return nil, bad("not a root team")
				}
				if role, _ := e.state.GetUserRole(uv); role != keybase1.TeamRole_OWNER {
					return nil, denied(fmt.Errorf("%v is a %v, not an owner", uv, role))
				}
			}
			e.deleted = true
		default:
			if team.PerTeamKey != nil {
				want := keybase1.PerTeamKeyGeneration(1)
				if e.state != nil {
					want = e.state.GetLatestGeneration() + 1
				}
				if team.PerTeamKey.Generation != want {
					return nil, linkErr(SCTeamBadGeneration, "TEAM_BAD_GENERATION", "%s: per-team key generation %d, want %d", typ, team.PerTeamKey.Generation, want)
				}
			}
			owners := 0
			if e.state != nil {
				o, _ := e.state.GetUsersWithRole(keybase1.TeamRole_OWNER)
				owners = len(o)
			}
			signer := teams.NewSignerX(uv, implicitAdmin)
			next, err := teams.AppendChainLink(context.Background(), g, keybase1.UserVersion{}, e.state, link, &signer)
			if err != nil {
				return nil, teamPlayerErr(typ, err)
			}
			if o, _ := next.GetUsersWithRole(keybase1.TeamRole_OWNER); owners > 0 && len(o) == 0 && !next.IsSubteam() {
				return nil, linkErr(SCTeamNeedOwner, "TEAM_NEED_OWNER", "%s: team %s would have no owner left", typ, tid)
			}
			e.state = &next
		}
		e.links++
		l.SignerEldestSeqno = int(uv.EldestSeqno)
		l.SignerImplicitAdmin = implicitAdmin
	}
	return func() {
		if s.players == nil {
			s.players = map[string]*teamPlayerEntry{}
		}
		for id, e := range staged {
			e.links = len(s.team[id])
			s.players[id] = e
		}
	}, nil
}
