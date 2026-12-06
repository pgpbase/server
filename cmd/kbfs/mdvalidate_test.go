// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// asDaemonSees sends err through the wire the way the md server does
// (wrapStatusError) and decodes it as the daemon does
// (kbfsmd.ServerErrorUnwrapper), so assertions see the daemon's view.
func asDaemonSees(t *testing.T, err error) error {
	t.Helper()
	st, ok := wrapStatusError(err).(*keybase1.Status)
	if !ok {
		t.Fatalf("%v is not sent as a keybase1.Status", err)
	}
	appErr, dispatchErr := kbfsmd.ServerErrorUnwrapper{}.UnwrapError(st)
	if dispatchErr != nil {
		t.Fatal(dispatchErr)
	}
	return appErr
}

func wantBadRequest(t *testing.T, what string, err error) {
	t.Helper()
	var bad kbfsmd.ServerErrorBadRequest
	if err == nil || !errors.As(asDaemonSees(t, err), &bad) {
		t.Fatalf("%s: got %v, want a bad request", what, err)
	}
}

func wantConflict[E error](t *testing.T, what string, err error) {
	t.Helper()
	var c E
	if err == nil || !errors.As(asDaemonSees(t, err), &c) {
		t.Fatalf("%s: got %v (%T), want %T", what, err, err, c)
	}
}

// putRMDS re-encodes an MD put after changing its signed form.
func (e *aclEnv) putRMDS(arg keybase1.PutMetadataArg, change func(*kbfsmd.RootMetadataSigned)) keybase1.PutMetadataArg {
	e.t.Helper()
	rmds, err := e.acl.decodeMD(arg.MdBlock)
	if err != nil {
		e.t.Fatal(err)
	}
	change(rmds)
	buf, err := kbfsmd.EncodeRootMetadataSigned(e.codec, rmds)
	if err != nil {
		e.t.Fatal(err)
	}
	arg.MdBlock.Block = buf
	return arg
}

// TestPutMDValidation: putMetadata refuses unsigned and wrongly signed MDs
// as bad requests, and MDs that do not follow the head with the conflict
// errors the daemon resolves; valid successors go through.
func TestPutMDValidation(t *testing.T) {
	e := newACLEnv(t)
	ctx := context.Background()
	alice, bob := newACLUser(1, "alice"), newACLUser(2, "bob")
	w := []keybase1.UserOrTeamID{alice.uid.AsUserOrTeam()}
	r := []keybase1.UserOrTeamID{bob.uid.AsUserOrTeam()}
	id, err := e.idForHandle(&alice, e.handle(w, r))
	wantOK(t, "allocate folder", err)
	conn := e.mdConn(&alice)
	put := func(arg keybase1.PutMetadataArg) error { return conn.PutMetadata(ctx, arg) }

	wantBadRequest(t, "unsigned MD", put(e.putRMDS(e.putArg(alice, id, w, r, 1), func(m *kbfsmd.RootMetadataSigned) {
		m.SigInfo = kbfscrypto.SignatureInfo{}
	})))
	wantBadRequest(t, "MD without writer signature", put(e.putRMDS(e.putArg(alice, id, w, r, 1), func(m *kbfsmd.RootMetadataSigned) {
		m.WriterSigInfo = kbfscrypto.SignatureInfo{}
	})))
	wantBadRequest(t, "MD changed after signing", put(e.putRMDS(e.putArg(alice, id, w, r, 1), func(m *kbfsmd.RootMetadataSigned) {
		m.MD.(kbfsmd.MutableRootMetadata).SetDiskUsage(12345)
	})))
	forged := e.putArg(newACLUser(1, "not alice's device"), id, w, r, 1)
	wantBadRequest(t, "MD signed by another key, claiming the session's", put(e.putRMDS(forged, func(m *kbfsmd.RootMetadataSigned) {
		m.SigInfo.VerifyingKey = alice.key.GetVerifyingKey()
		m.WriterSigInfo.VerifyingKey = alice.key.GetVerifyingKey()
	})))
	other := kbfscrypto.SigningKeySigner{Key: kbfscrypto.MakeFakeSigningKeyOrBust("another device")}
	// Refused by IsLastModifiedBy (writer key != session key).
	wantBadRequest(t, "writer metadata signed by another device", put(e.signedPutArg(kbfscrypto.SigningKeySigner{Key: alice.key}, other, alice, id, w, r, 1)))
	if _, _, ok := e.md.Head(id); ok {
		t.Fatal("a refused MD was stored")
	}

	wantConflict[kbfsmd.ServerErrorConflictRevision](t, "first MD at revision 2", put(e.putArg(alice, id, w, r, 2, func(m kbfsmd.MutableRootMetadata) {
		m.SetPrevRoot(kbfsmd.FakeID(9))
	})))
	wantOK(t, "first MD", put(e.putArg(alice, id, w, r, 1)))
	wantConflict[kbfsmd.ServerErrorConflictRevision](t, "revision 1 again", put(e.putArg(alice, id, w, r, 1)))
	wantConflict[kbfsmd.ServerErrorConflictRevision](t, "revision 3 after 1", put(e.putArg(alice, id, w, r, 3)))
	wantConflict[kbfsmd.ServerErrorConflictPrevRoot](t, "revision 2 with wrong PrevRoot", put(e.putArg(alice, id, w, r, 2, func(m kbfsmd.MutableRootMetadata) {
		m.SetPrevRoot(kbfsmd.FakeID(9))
	})))
	wantConflict[kbfsmd.ServerErrorConflictDiskUsage](t, "revision 2 with wrong disk usage", put(e.putArg(alice, id, w, r, 2, func(m kbfsmd.MutableRootMetadata) {
		m.SetDiskUsage(4096)
	})))
	rev2 := e.putArg(alice, id, w, r, 2)
	wantOK(t, "valid revision 2", put(rev2))
	// Two devices raced for revision 2: the loser gets the conflict.
	wantConflict[kbfsmd.ServerErrorConflictRevision](t, "second revision 2", put(rev2))
	if blocks, _ := e.getMD(&alice, id); len(blocks) != 2 {
		t.Fatalf("folder has %d revisions, want 2", len(blocks))
	}
}

// TestPutMDBranch: an unmerged MD (the daemon's conflict branch) starts
// from merged revision rev-1, is kept apart from the merged history, is
// read back by the device that put it, and is forgotten after PruneBranch.
func TestPutMDBranch(t *testing.T) {
	e := newACLEnv(t)
	ctx := context.Background()
	alice := newACLUser(1, "alice")
	w := []keybase1.UserOrTeamID{alice.uid.AsUserOrTeam()}
	id, err := e.idForHandle(&alice, e.handle(w, nil))
	wantOK(t, "allocate folder", err)
	conn := e.mdConn(&alice)
	wantOK(t, "rev 1", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 1)))
	rev1, _, _ := e.md.Head(id)
	wantOK(t, "rev 2", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 2)))

	bid := kbfsmd.FakeBranchID(7)
	unmerged := func(prev kbfsmd.ID) func(kbfsmd.MutableRootMetadata) {
		return func(m kbfsmd.MutableRootMetadata) {
			m.SetUnmerged()
			m.SetBranchID(bid)
			m.SetPrevRoot(prev)
		}
	}
	// The branch forks from revision 1 (it lost the race for revision 2).
	wantConflict[kbfsmd.ServerErrorConflictPrevRoot](t, "branch with wrong base", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 2, unmerged(kbfsmd.FakeID(3)))))
	wantOK(t, "unmerged rev 2", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 2, unmerged(e.mdID(rev1)))))
	b2 := e.md.BranchRange(id, bid.String(), 0, 0)[0]
	wantConflict[kbfsmd.ServerErrorConflictRevision](t, "unmerged rev 4 after 2", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 4, unmerged(e.mdID(b2)))))
	wantOK(t, "unmerged rev 3", conn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 3, unmerged(e.mdID(b2)))))

	merged, err := conn.GetMetadata(ctx, keybase1.GetMetadataArg{FolderID: id, BranchID: kbfsmd.NullBranchID.String()})
	wantOK(t, "merged head", err)
	if rmds, _ := e.acl.decodeMD(merged.MdBlocks[0]); rmds.MD.RevisionNumber() != 2 || rmds.MD.MergedStatus() != kbfsmd.Merged {
		t.Fatalf("merged head is revision %d (%v), want merged 2", rmds.MD.RevisionNumber(), rmds.MD.MergedStatus())
	}
	got, err := conn.GetMetadata(ctx, keybase1.GetMetadataArg{FolderID: id, BranchID: kbfsmd.NullBranchID.String(), Unmerged: true, StartRevision: 1})
	wantOK(t, "own branch", err)
	if len(got.MdBlocks) != 2 {
		t.Fatalf("branch has %d MDs, want 2", len(got.MdBlocks))
	}
	otherDevice := newACLUser(1, "alice's phone")
	if got, _ := e.mdConn(&otherDevice).GetMetadata(ctx, keybase1.GetMetadataArg{FolderID: id, Unmerged: true}); len(got.MdBlocks) != 0 {
		t.Fatalf("another device sees %d MDs of this device's branch", len(got.MdBlocks))
	}
	wantBadRequest(t, "prune the null branch", conn.PruneBranch(ctx, keybase1.PruneBranchArg{FolderID: id, BranchID: kbfsmd.NullBranchID.String()}))
	wantOK(t, "prune", conn.PruneBranch(ctx, keybase1.PruneBranchArg{FolderID: id, BranchID: bid.String()}))
	if got, _ := conn.GetMetadata(ctx, keybase1.GetMetadataArg{FolderID: id, Unmerged: true}); len(got.MdBlocks) != 0 {
		t.Fatalf("pruned branch still served: %d MDs", len(got.MdBlocks))
	}
}

// TestUpdatesStopAfterRemoval: a team member registered for a team folder's
// updates gets pushes until removed from the team, then none, and its
// subscription is dropped.
func TestUpdatesStopAfterRemoval(t *testing.T) {
	e := newACLEnv(t)
	ctx := context.Background()
	alice, carol := newACLUser(1, "alice"), newACLUser(4, "carol")
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	e.teams.set(team, alice.uid, keybase1.TeamRole_WRITER)
	e.teams.set(team, carol.uid, keybase1.TeamRole_READER)
	tid, err := tlf.MakeIDFromTeam(tlf.SingleTeam, team, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := tid.String()
	w := []keybase1.UserOrTeamID{team.AsUserOrTeam()}

	broker := NewMDBroker()
	conn := func(u *aclUser, c mdUpdateClient) *mdServer {
		m := e.mdConn(u)
		m.broker, m.subID = broker, broker.Register(c)
		broker.SetReadCheck(m.subID, m.checkRead)
		return m
	}
	aliceConn := conn(&alice, &fakeMDUpdateClient{})
	carolPushes := &fakeMDUpdateClient{}
	carolConn := conn(&carol, carolPushes)

	wantOK(t, "rev 1", aliceConn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 1)))
	wantOK(t, "carol registers", carolConn.RegisterForUpdates(ctx, keybase1.RegisterForUpdatesArg{FolderID: id, CurrRevision: 1}))
	wantOK(t, "rev 2", aliceConn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 2)))
	if carolPushes.count() != 1 {
		t.Fatalf("member got %d pushes, want 1", carolPushes.count())
	}

	e.teams.set(team, carol.uid, keybase1.TeamRole_NONE)
	wantOK(t, "rev 3", aliceConn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 3)))
	if carolPushes.count() != 1 {
		t.Fatalf("removed member got a push (%d total)", carolPushes.count())
	}
	// The subscription is gone: re-adding carol does not revive it.
	e.teams.set(team, carol.uid, keybase1.TeamRole_READER)
	wantOK(t, "rev 4", aliceConn.PutMetadata(ctx, e.putArg(alice, id, w, nil, 4)))
	if carolPushes.count() != 1 {
		t.Fatalf("dropped subscription still pushed (%d total)", carolPushes.count())
	}
}

// TestTeamQuotaNeedsMembership: team quota is for team readers and above.
func TestTeamQuotaNeedsMembership(t *testing.T) {
	e := newACLEnv(t)
	ctx := context.Background()
	carol, eve := newACLUser(4, "carol"), newACLUser(3, "eve")
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	e.teams.set(team, carol.uid, keybase1.TeamRole_READER)

	_, err := e.blockConn(&eve).GetTeamQuotaInfo2(ctx, keybase1.GetTeamQuotaInfo2Arg{Tid: team})
	wantDenied(t, "non-member team quota", err)
	_, err = e.blockConn(&eve).GetTeamQuotaInfo(ctx, team)
	wantDenied(t, "non-member legacy team quota", err)
	_, err = e.blockConn(nil).GetTeamQuotaInfo2(ctx, keybase1.GetTeamQuotaInfo2Arg{Tid: team})
	if err == nil {
		t.Fatal("unauthenticated team quota allowed")
	}
	_, err = e.blockConn(&carol).GetTeamQuotaInfo2(ctx, keybase1.GetTeamQuotaInfo2Arg{Tid: team})
	wantOK(t, "member team quota", err)
	_, err = e.blockConn(&carol).GetTeamQuotaInfo(ctx, team)
	wantOK(t, "member legacy team quota", err)
}
