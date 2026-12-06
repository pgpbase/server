// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"errors"
	"fmt"
	"log"
	"sync"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// folderACL decides who may read and write each folder (TLF). It follows
// the in-process mdserver upstream ships for tests (kbfs/libkbfs/
// mdserver_memory.go with mdserver_local_shared.go: isReader,
// isWriterOrValidRekey, getHandleID), which is the client's own model of
// what the real server enforces:
//
//   - The folder's members come from its latest MD, read back into a handle
//     with RootMetadata.MakeBareTlfHandle: for MDv3 private folders the
//     writer and reader key bundles (stored per folder by bundle ID), for
//     public and team-keyed folders WriterMetadata.Writers. Before the first
//     MD they come from the handle the folder ID was allocated for
//     (getMetadata by handle), or, for a team folder whose ID the client
//     made from the team ID (tlf.MakeIDFromTeam), from that team.
//   - Private folder: writers read and write, readers (after '#') read.
//     Public folder: anyone reads, even a connection that has not
//     authenticated (a logged-out daemon reads public folders); writers
//     write. Team-backed folder (/keybase/team/t, or a private/public folder
//     backed by an implicit team): team readers read, writers and above
//     write, a public team's folder is readable by anyone. Team roles come
//     from the api (teamRoles), cached for teamRolesTTL.
//   - Unresolved assertions (bob@twitter) grant nothing; once resolved, the
//     next MD names the uid and grants access.
//   - A reader may put an MD only if it is a valid rekey of the head
//     (RootMetadata.IsValidRekeyRequest), as upstream allows.
//
// A folder whose members cannot be determined is readable only while it
// holds no MD, and not writable.
type folderACL struct {
	md    *MDStore
	codec kbfscodec.Codec
	teams teamRoles // nil: team-backed folders are readable only when public

	mu    sync.Mutex
	cache map[string]cachedMembers // members derived from a folder's head MD
}

type cachedMembers struct {
	revs int
	m    folderMembers
}

// folderMembers is who may use one folder.
type folderMembers struct {
	known   bool
	public  bool            // anyone may read
	team    keybase1.TeamID // set: roles come from the team
	writers map[keybase1.UID]bool
	readers map[keybase1.UID]bool
}

func newFolderACL(md *MDStore, teams teamRoles) *folderACL {
	return &folderACL{md: md, codec: kbfscodec.NewMsgpack(), teams: teams, cache: map[string]cachedMembers{}}
}

// errDenied is the reason a check failed; callers turn it into the
// protocol's own error (kbfsmd / kbfsblock server errors).
var errDenied = errors.New("access denied")

// membersOfHandle reads the members out of a bare handle. A handle whose
// only writer is a team is backed by that team (tlf.Handle.IsBackedByTeam,
// also for a public implicit team whose handle lists the public reader).
func membersOfHandle(h tlf.Handle) folderMembers {
	m := folderMembers{known: true, public: h.Type() == tlf.Public}
	if len(h.Writers) == 1 && h.Writers[0].IsTeamOrSubteam() {
		m.team = h.Writers[0].AsTeamOrBust()
		m.public = m.public || m.team.IsPublic()
		return m
	}
	m.writers = map[keybase1.UID]bool{}
	m.readers = map[keybase1.UID]bool{}
	for _, w := range h.Writers {
		if w.IsUser() {
			m.writers[w.AsUserOrBust()] = true
		}
	}
	for _, r := range h.Readers {
		if r.IsUser() && !r.Equal(keybase1.PublicUID.AsUserOrTeam()) {
			m.readers[r.AsUserOrBust()] = true
		}
	}
	return m
}

func (a *folderACL) decodeMD(b keybase1.MDBlock) (*kbfsmd.RootMetadataSigned, error) {
	rmds, err := kbfsmd.DecodeRootMetadataSigned(a.codec, tlf.ID{}, kbfsmd.MetadataVer(b.Version), kbfsmd.ImplicitTeamsVer, b.Block)
	if err != nil {
		return nil, err
	}
	if rmds == nil || rmds.MD == nil {
		return nil, errors.New("empty MD")
	}
	return rmds, nil
}

// extra assembles the MDv3 key bundles md refers to (nil for MDv2 and for
// public or team-keyed folders), preferring bundles posted alongside it.
// Mirrors libkbfs getExtraMetadata.
func (a *folderACL) extra(folderID string, md kbfsmd.RootMetadata, postedW, postedR keybase1.KeyBundle) (kbfsmd.ExtraMetadata, error) {
	wid, rid := md.GetTLFWriterKeyBundleID(), md.GetTLFReaderKeyBundleID()
	if (wid == kbfsmd.TLFWriterKeyBundleID{}) != (rid == kbfsmd.TLFReaderKeyBundleID{}) {
		return nil, errors.New("MD names only one of its key bundles")
	}
	if wid == (kbfsmd.TLFWriterKeyBundleID{}) {
		return nil, nil
	}
	var wkb kbfsmd.TLFWriterKeyBundleV3
	var rkb kbfsmd.TLFReaderKeyBundleV3
	haveW, haveR := false, false
	if postedW.Bundle != nil && a.codec.Decode(postedW.Bundle, &wkb) == nil {
		id, err := kbfsmd.MakeTLFWriterKeyBundleID(a.codec, wkb)
		haveW = err == nil && id == wid
	}
	if postedR.Bundle != nil && a.codec.Decode(postedR.Bundle, &rkb) == nil {
		id, err := kbfsmd.MakeTLFReaderKeyBundleID(a.codec, rkb)
		haveR = err == nil && id == rid
	}
	if !haveW || !haveR {
		stored := a.md.BundlesByID(folderID, wid.String(), rid.String())
		if !haveW {
			wkb = kbfsmd.TLFWriterKeyBundleV3{}
			if stored.WriterBundle.Bundle == nil || a.codec.Decode(stored.WriterBundle.Bundle, &wkb) != nil {
				return nil, fmt.Errorf("writer key bundle %s not found", wid)
			}
		}
		if !haveR {
			rkb = kbfsmd.TLFReaderKeyBundleV3{}
			if stored.ReaderBundle.Bundle == nil || a.codec.Decode(stored.ReaderBundle.Bundle, &rkb) != nil {
				return nil, fmt.Errorf("reader key bundle %s not found", rid)
			}
		}
	}
	return kbfsmd.NewExtraMetadataV3(wkb, rkb, false, false), nil
}

// headMembers derives the members from the folder's head MD (cached per
// revision count). ok is false when there is no head or it cannot be read.
func (a *folderACL) headMembers(folderID string) (m folderMembers, hasRevs, ok bool) {
	head, revs, has := a.md.Head(folderID)
	if !has {
		return folderMembers{}, false, false
	}
	a.mu.Lock()
	c, hit := a.cache[folderID]
	a.mu.Unlock()
	if hit && c.revs == revs {
		return c.m, true, true
	}
	rmds, err := a.decodeMD(head)
	if err != nil {
		log.Printf("kbfs/acl: folder %s: head MD unreadable (%v)", folderID, err)
		return folderMembers{}, true, false
	}
	extra, err := a.extra(folderID, rmds.MD, keybase1.KeyBundle{}, keybase1.KeyBundle{})
	if err != nil {
		log.Printf("kbfs/acl: folder %s: %v", folderID, err)
		return folderMembers{}, true, false
	}
	h, err := rmds.MD.MakeBareTlfHandle(extra)
	if err != nil {
		log.Printf("kbfs/acl: folder %s: head handle: %v", folderID, err)
		return folderMembers{}, true, false
	}
	m = membersOfHandle(h)
	a.mu.Lock()
	a.cache[folderID] = cachedMembers{revs: revs, m: m}
	a.mu.Unlock()
	return m, true, true
}

// registeredMembers reads the handle folderID was allocated for, if any.
func (a *folderACL) registeredMembers(folderID string) (folderMembers, bool) {
	raw := a.md.HandleIfKnown(folderID)
	if len(raw) == 0 {
		return folderMembers{}, false
	}
	var h tlf.Handle
	if err := a.codec.Decode(raw, &h); err != nil || (len(h.Writers) == 0 && len(h.UnresolvedWriters) == 0) {
		return folderMembers{}, false // e.g. getFolderHandle's placeholder
	}
	return membersOfHandle(h), true
}

// members resolves who may use folderID: head MD, else the handle it was
// allocated for, else the team its ID was made from.
func (a *folderACL) members(folderID string) (m folderMembers, hasRevs bool, err error) {
	if m, hasRevs, ok := a.headMembers(folderID); ok {
		return m, true, nil
	} else if hasRevs {
		if m, ok := a.registeredMembers(folderID); ok {
			return m, true, nil
		}
		return folderMembers{}, true, nil
	}
	if m, ok := a.registeredMembers(folderID); ok {
		return m, false, nil
	}
	if a.teams != nil {
		if _, err := tlf.ParseID(folderID); err == nil {
			team, _, err := a.teams.rolesForTLF(folderID)
			if err != nil {
				return folderMembers{}, false, err
			}
			if team != "" {
				return folderMembers{known: true, team: team, public: team.IsPublic()}, false, nil
			}
		}
	}
	return folderMembers{}, false, nil
}

func (a *folderACL) teamRole(team keybase1.TeamID, uid keybase1.UID) (keybase1.TeamRole, error) {
	if a.teams == nil {
		return keybase1.TeamRole_NONE, nil
	}
	roles, err := a.teams.rolesForTeam(team)
	if err != nil {
		return keybase1.TeamRole_NONE, err
	}
	return roles[uid], nil
}

func (a *folderACL) isReader(m folderMembers, uid keybase1.UID) (bool, error) {
	if m.public {
		return true, nil
	}
	if uid == "" {
		return false, nil
	}
	if m.team != "" {
		role, err := a.teamRole(m.team, uid)
		return role.IsReaderOrAbove(), err
	}
	return m.writers[uid] || m.readers[uid], nil
}

func (a *folderACL) isWriter(m folderMembers, uid keybase1.UID) (bool, error) {
	if uid == "" {
		return false, nil
	}
	if m.team != "" {
		role, err := a.teamRole(m.team, uid)
		return role.IsWriterOrAbove(), err
	}
	return m.writers[uid], nil
}

// canRead allows uid ("" = not authenticated) to read folderID.
func (a *folderACL) canRead(folderID string, uid keybase1.UID) error {
	m, hasRevs, err := a.members(folderID)
	if err != nil {
		return fmt.Errorf("%w: %v", errDenied, err)
	}
	if !m.known {
		if hasRevs {
			return fmt.Errorf("%w: members of folder %s unknown", errDenied, folderID)
		}
		return nil // nothing stored to protect
	}
	ok, err := a.isReader(m, uid)
	if err != nil {
		return fmt.Errorf("%w: %v", errDenied, err)
	}
	if !ok {
		return fmt.Errorf("%w: %s may not read folder %s", errDenied, uidOrAnon(uid), folderID)
	}
	return nil
}

// canWrite allows uid to change folderID's blocks, locks and branches.
func (a *folderACL) canWrite(folderID string, uid keybase1.UID) error {
	m, _, err := a.members(folderID)
	if err != nil {
		return fmt.Errorf("%w: %v", errDenied, err)
	}
	if !m.known {
		return fmt.Errorf("%w: members of folder %s unknown", errDenied, folderID)
	}
	ok, err := a.isWriter(m, uid)
	if err != nil {
		return fmt.Errorf("%w: %v", errDenied, err)
	}
	if !ok {
		return fmt.Errorf("%w: %s may not write folder %s", errDenied, uidOrAnon(uid), folderID)
	}
	return nil
}

// canReadHandle allows uid to look up (and, when authenticated, allocate)
// the folder for a handle: only the handle's readers may, as in
// getHandleID upstream.
func (a *folderACL) canReadHandle(handle []byte, uid keybase1.UID) error {
	var h tlf.Handle
	if err := a.codec.Decode(handle, &h); err != nil {
		return fmt.Errorf("decode folder handle: %w", err)
	}
	ok, err := a.isReader(membersOfHandle(h), uid)
	if err != nil {
		return fmt.Errorf("%w: %v", errDenied, err)
	}
	if !ok {
		return fmt.Errorf("%w: %s is not a reader of that folder", errDenied, uidOrAnon(uid))
	}
	return nil
}

// errBadMD marks a put refused because the MD itself is wrong, not because
// of who sent it.
type errBadMD struct{ reason string }

func (e errBadMD) Error() string { return e.reason }

// canPut allows uid, signed in with the device key kid, to put rmds as the
// next revision of folderID. Follows MDServerMemory.Put:
// RootMetadataSigned.IsLastModifiedBy, then isWriterOrValidRekey against
// the head. The first MD of a folder establishes its members: the putter
// must be a writer of the handle the MD describes and of the handle the
// folder ID was allocated for, and a team folder's ID must have been made
// from that team's ID or allocated here for a handle of that team.
func (a *folderACL) canPut(folderID string, uid keybase1.UID, kid keybase1.KID, rmds *kbfsmd.RootMetadataSigned, postedW, postedR keybase1.KeyBundle) error {
	if uid == "" {
		return fmt.Errorf("%w: not authenticated", errDenied)
	}
	if err := rmds.IsLastModifiedBy(uid, kbfscrypto.MakeVerifyingKey(kid)); err != nil {
		return errBadMD{err.Error()}
	}
	newExtra, err := a.extra(folderID, rmds.MD, postedW, postedR)
	if err != nil {
		return errBadMD{err.Error()}
	}

	if head, _, ok := a.md.Head(folderID); ok {
		m, _, err := a.members(folderID)
		if err != nil {
			return fmt.Errorf("%w: %v", errDenied, err)
		}
		if !m.known {
			return fmt.Errorf("%w: members of folder %s unknown", errDenied, folderID)
		}
		w, err := a.isWriter(m, uid)
		if err != nil {
			return fmt.Errorf("%w: %v", errDenied, err)
		}
		if w {
			return nil
		}
		// Team folders can't be rekeyed, so readers never put there.
		if r, _ := a.isReader(m, uid); r && m.team == "" && !m.public {
			prev, err := a.decodeMD(head)
			if err != nil {
				return fmt.Errorf("%w: %v", errDenied, err)
			}
			prevExtra, err := a.extra(folderID, prev.MD, keybase1.KeyBundle{}, keybase1.KeyBundle{})
			if err != nil {
				return fmt.Errorf("%w: %v", errDenied, err)
			}
			if ok, err := rmds.MD.IsValidRekeyRequest(a.codec, prev.MD, uid, prevExtra, newExtra); err == nil && ok {
				return nil
			}
		}
		return fmt.Errorf("%w: %s may not write folder %s", errDenied, uid, folderID)
	}

	h, err := rmds.MD.MakeBareTlfHandle(newExtra)
	if err != nil {
		return errBadMD{err.Error()}
	}
	nm := membersOfHandle(h)
	if w, err := a.isWriter(nm, uid); err != nil || !w {
		return fmt.Errorf("%w: %s is not a writer of the folder its first MD describes", errDenied, uid)
	}
	if nm.team != "" {
		if match, _, err := rmds.MD.TlfID().GetEpochFromTeamTLF(nm.team); err == nil && match {
			return nil
		}
		// Or this server allocated the folder for a handle backed by the
		// same team (getMetadata by handle mints a random ID for a team
		// handle, as MDServerMemory.getHandleID does; a /keybase/team/t
		// folder whose team has no TLF ID yet gets one that way).
		if rm, ok := a.registeredMembers(folderID); ok && rm.team == nm.team {
			return nil
		}
		return errBadMD{fmt.Sprintf("folder %s was not made from team %s", folderID, nm.team)}
	}
	rm, ok := a.registeredMembers(folderID)
	if !ok {
		return errBadMD{fmt.Sprintf("folder %s was never allocated for a handle", folderID)}
	}
	if w, err := a.isWriter(rm, uid); err != nil || !w {
		return fmt.Errorf("%w: %s is not a writer of folder %s", errDenied, uid, folderID)
	}
	return nil
}

func uidOrAnon(uid keybase1.UID) string {
	if uid == "" {
		return "an unauthenticated connection"
	}
	return "uid " + uid.String()
}
