// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"fmt"

	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// MD validation on putMetadata, as upstream's own server model does it
// (kbfs/libkbfs/mdserver_memory.go Put): RootMetadataSigned.IsValidAndSigned
// on the posted MD (validateSigned, after acl.go canPut), then CheckValidSuccessorForServer
// against the head the MD must follow (checkSuccessor, run by
// MDStore.PutChecked under the folder's lock).

// teamChecker is the kbfsmd.TeamMembershipChecker IsValidAndSigned uses for
// team-keyed folders, backed by the ACL's team roles (teamroles.go). The
// writer's verifying key can only be tied to a user for the session's own
// user: it must then be the session's device key. For another user (writer
// metadata copied by a later MD) only the role is checked.
type teamChecker struct {
	acl *folderACL
	uid keybase1.UID
	key kbfscrypto.VerifyingKey
}

var _ kbfsmd.TeamMembershipChecker = teamChecker{}

func (c teamChecker) IsTeamWriter(_ context.Context, tid keybase1.TeamID, uid keybase1.UID, key kbfscrypto.VerifyingKey, _ keybase1.OfflineAvailability) (bool, error) {
	if uid == c.uid && key != c.key {
		return false, nil
	}
	role, err := c.acl.teamRole(tid, uid)
	return role.IsWriterOrAbove(), err
}

func (c teamChecker) IsTeamReader(_ context.Context, tid keybase1.TeamID, uid keybase1.UID, _ keybase1.OfflineAvailability) (bool, error) {
	role, err := c.acl.teamRole(tid, uid)
	return role.IsReaderOrAbove(), err
}

// validateSigned checks that rmds is well formed and signed: both
// signatures verify, revision/PrevRoot/branch fields are consistent, the
// key bundles match their IDs, and its last writer and last modifier are a
// writer and a reader of the folder it describes (IsValidAndSigned). That
// both signatures are the session device's (unless the writer metadata was
// copied from an earlier MD) is canPut's RootMetadataSigned.IsLastModifiedBy.
//
// It runs after canPut, so a non-member is told it lacks write access
// rather than that its MD is invalid; both refuse the put.
func (a *folderACL) validateSigned(folderID string, uid keybase1.UID, kid keybase1.KID, rmds *kbfsmd.RootMetadataSigned, postedW, postedR keybase1.KeyBundle) error {
	key := kbfscrypto.MakeVerifyingKey(kid)
	extra, err := a.extra(folderID, rmds.MD, postedW, postedR)
	if err != nil {
		return err
	}
	return rmds.IsValidAndSigned(context.Background(), a.codec, teamChecker{acl: a, uid: uid, key: key}, extra, keybase1.OfflineAvailability_NONE)
}

// checkSuccessor refuses rmds unless it follows head (nil: the folder has
// no MD yet, so rmds must be revision 1 with no PrevRoot). Mismatches come
// back as the server conflict errors the daemon resolves
// (folder_branch_ops.go isRevisionConflict): ServerErrorConflictRevision,
// ServerErrorConflictPrevRoot, ServerErrorConflictDiskUsage.
func (a *folderACL) checkSuccessor(head *keybase1.MDBlock, rmds *kbfsmd.RootMetadataSigned) error {
	if head == nil {
		if rev := rmds.MD.RevisionNumber(); rev != kbfsmd.RevisionInitial {
			return kbfsmd.ServerErrorConflictRevision{Expected: kbfsmd.RevisionInitial, Actual: rev}
		}
		if prev := rmds.MD.GetPrevRoot(); prev != (kbfsmd.ID{}) {
			return kbfsmd.ServerErrorConflictPrevRoot{Expected: kbfsmd.ID{}, Actual: prev}
		}
		return nil
	}
	prev, err := a.decodeMD(*head)
	if err != nil {
		return kbfsmd.ServerError{Err: fmt.Errorf("stored head unreadable: %w", err)}
	}
	id, err := kbfsmd.MakeID(a.codec, prev.MD)
	if err != nil {
		return kbfsmd.ServerError{Err: err}
	}
	return prev.MD.CheckValidSuccessorForServer(id, rmds.MD)
}
