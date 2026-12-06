// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"fmt"
	"github.com/keybase/client/go/kbfs/kbfsblock"
	"log"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// blockServer implements the generated keybase1.BlockInterface against an
// in-memory Store. Per-connection handlers require a verified session
// (requireAuth); with -api-url every folder-scoped call is also checked
// against the folder's members as the md server knows them (acl.go): reads
// need a reader (anyone for a public folder), everything that adds, moves
// or drops a reference needs a writer. Quota uses a fixed generous limit
// (never enforced) but reports real live-block usage.
type blockServer struct {
	store *Store
	auth  *authSession // per connection; nil in unit tests (auth accepted)
	acl   *folderACL   // shared with the md server; nil without -api-url (no checks)
}

func (b *blockServer) callerUID() keybase1.UID {
	if b.auth == nil {
		return ""
	}
	return b.auth.authenticatedUID()
}

func (b *blockServer) checkRead(folder string) error {
	if b.acl == nil {
		return nil
	}
	if err := b.acl.canRead(folder, b.callerUID()); err != nil {
		log.Printf("kbfs: %v", err)
		return kbfsblock.ServerErrorNoPermission{Msg: err.Error()}
	}
	return nil
}

func (b *blockServer) checkWrite(folder string) error {
	if b.acl == nil {
		return nil
	}
	if err := b.acl.canWrite(folder, b.callerUID()); err != nil {
		log.Printf("kbfs: %v", err)
		return kbfsblock.ServerErrorNoPermission{Msg: err.Error()}
	}
	return nil
}

func newBlockServer(s *Store) *blockServer { return &blockServer{store: s} }

// newBlockServerForConn is the per-connection handler with real session auth.
func newBlockServerForConn(s *Store, apiURL string, acl *folderACL) *blockServer {
	return &blockServer{store: s, auth: newAuthSession(kbfsblock.ServerTokenServer, kbfsblock.ServerTokenExpireIn, apiURL), acl: acl}
}

// Auth handshake: real random challenge + verified auth token (auth.go).

func (b *blockServer) GetSessionChallenge(_ context.Context) (keybase1.ChallengeInfo, error) {
	if b.auth == nil {
		return (&authSession{}).newChallenge()
	}
	return b.auth.newChallenge()
}

func (b *blockServer) AuthenticateSession(_ context.Context, signature string) error {
	if b.auth == nil {
		log.Printf("kbfs: AuthenticateSession without auth session (test handler), accepting")
		return nil
	}
	return b.auth.verify(signature)
}

// Block storage methods.

func (b *blockServer) PutBlock(_ context.Context, arg keybase1.PutBlockArg) error {
	if err := b.checkWrite(arg.Folder); err != nil {
		return err
	}
	if err := b.store.Put(arg.Folder, arg.Bid, arg.BlockKey, keybase1.BlockRefNonce{}, arg.Buf); err != nil {
		return err
	}
	log.Printf("kbfs: PutBlock folder=%s size=%d (total blocks=%d)", arg.Folder, len(arg.Buf), b.store.Count())
	return nil
}

func (b *blockServer) PutBlockAgain(_ context.Context, arg keybase1.PutBlockAgainArg) error {
	if err := b.checkWrite(arg.Folder); err != nil {
		return err
	}
	return b.store.Put(arg.Folder, arg.Ref.Bid, arg.BlockKey, arg.Ref.Nonce, arg.Buf)
}

func (b *blockServer) GetBlock(_ context.Context, arg keybase1.GetBlockArg) (keybase1.GetBlockRes, error) {
	if err := b.checkRead(arg.Folder); err != nil {
		return keybase1.GetBlockRes{}, err
	}
	res, ok, err := b.store.Get(arg.Folder, arg.Bid)
	if err != nil {
		return keybase1.GetBlockRes{}, err
	}
	if !ok {
		return keybase1.GetBlockRes{}, &blockNotFound{folder: arg.Folder}
	}
	if arg.SizeOnly {
		res.Buf = nil
	}
	log.Printf("kbfs: GetBlock folder=%s size=%d sizeOnly=%v", arg.Folder, res.Size, arg.SizeOnly)
	return res, nil
}

func (b *blockServer) GetBlockSizes(_ context.Context, arg keybase1.GetBlockSizesArg) (keybase1.GetBlockSizesRes, error) {
	if err := b.checkRead(arg.Folder); err != nil {
		return keybase1.GetBlockSizesRes{}, err
	}
	sizes, statuses := b.store.Sizes(arg.Folder, arg.Bids)
	return keybase1.GetBlockSizesRes{Sizes: sizes, Statuses: statuses}, nil
}

// Reference management.

func (b *blockServer) AddReference(_ context.Context, arg keybase1.AddReferenceArg) error {
	if err := b.checkWrite(arg.Folder); err != nil {
		return err
	}
	return b.store.AddRef(arg.Folder, arg.Ref)
}

func (b *blockServer) DelReference(_ context.Context, arg keybase1.DelReferenceArg) error {
	if err := b.checkWrite(arg.Folder); err != nil {
		return err
	}
	b.store.DelRef(arg.Folder, arg.Ref)
	return nil
}

func (b *blockServer) ArchiveReference(_ context.Context, arg keybase1.ArchiveReferenceArg) ([]keybase1.BlockReference, error) {
	if err := b.checkWrite(arg.Folder); err != nil {
		return nil, err
	}
	for _, ref := range arg.Refs {
		b.store.ArchiveRef(arg.Folder, ref)
	}
	return arg.Refs, nil
}

func (b *blockServer) DelReferenceWithCount(_ context.Context, arg keybase1.DelReferenceWithCountArg) (keybase1.DowngradeReferenceRes, error) {
	if err := b.checkWrite(arg.Folder); err != nil {
		return keybase1.DowngradeReferenceRes{}, err
	}
	completed := make([]keybase1.BlockReferenceCount, 0, len(arg.Refs))
	for _, ref := range arg.Refs {
		live := b.store.DelRef(arg.Folder, ref)
		completed = append(completed, keybase1.BlockReferenceCount{Ref: ref, LiveCount: live})
	}
	return keybase1.DowngradeReferenceRes{Completed: completed}, nil
}

func (b *blockServer) ArchiveReferenceWithCount(_ context.Context, arg keybase1.ArchiveReferenceWithCountArg) (keybase1.DowngradeReferenceRes, error) {
	if err := b.checkWrite(arg.Folder); err != nil {
		return keybase1.DowngradeReferenceRes{}, err
	}
	completed := make([]keybase1.BlockReferenceCount, 0, len(arg.Refs))
	for _, ref := range arg.Refs {
		b.store.ArchiveRef(arg.Folder, ref)
		completed = append(completed, keybase1.BlockReferenceCount{Ref: ref, LiveCount: 0})
	}
	return keybase1.DowngradeReferenceRes{Completed: completed}, nil
}

func (b *blockServer) GetReferenceCount(_ context.Context, arg keybase1.GetReferenceCountArg) (keybase1.ReferenceCountRes, error) {
	if err := b.checkRead(arg.Folder); err != nil {
		return keybase1.ReferenceCountRes{}, err
	}
	// Report the live (or archived, per arg.Status) reference count from the
	// backing store rather than a fixed sentinel, so a daemon that audits or
	// garbage-collects block references sees real counts — including 0 once a
	// block's last live ref has been deleted.
	counts := make([]keybase1.BlockIdCount, len(arg.Ids))
	for i, id := range arg.Ids {
		counts[i] = keybase1.BlockIdCount{Id: id, LiveCount: b.store.RefCount(arg.Folder, id, arg.Status)}
	}
	return keybase1.ReferenceCountRes{Counts: counts}, nil
}

// Quota. The limit stays a generous fixed 1TiB (1GiB for git) — the emulator
// never enforces quota — but usage is now the store's real live-block footprint
// instead of a hardcoded 0, so `keybase fs quota` reflects actual stored data.
// The daemon reads usage from Total.Bytes[UsageWrite] (kbfs/libkbfs/
// quota_usage.go:124); the *2 variants are what BlockServerRemote actually
// calls (bserver_remote.go), the []byte variants are legacy.

const (
	quotaLimitBytes    = 1 << 40 // 1 TiB
	quotaGitLimitBytes = 1 << 30 // 1 GiB
)

func (b *blockServer) realQuota() keybase1.BlockQuotaInfo {
	return keybase1.BlockQuotaInfo{
		Total:    keybase1.UsageStat{Bytes: keybase1.UsageStatRecord{Write: b.store.LiveBytes()}},
		Limit:    quotaLimitBytes,
		GitLimit: quotaGitLimitBytes,
	}
}

func (b *blockServer) GetUserQuotaInfo(_ context.Context) ([]byte, error) {
	return []byte(fmt.Sprintf(`{"limit": %d, "usage": {"bytes": %d}}`, int64(quotaLimitBytes), b.store.LiveBytes())), nil
}

// checkTeamMember refuses team quota to a caller who is not a reader (or
// above) of the team (teamroles.go).
func (b *blockServer) checkTeamMember(tid keybase1.TeamID) error {
	if b.acl == nil {
		return nil
	}
	uid := b.callerUID()
	if uid == "" {
		return kbfsblock.ServerErrorUnauthorized{Msg: "not authenticated"}
	}
	role, err := b.acl.teamRole(tid, uid)
	if err != nil || !role.IsReaderOrAbove() {
		log.Printf("kbfs: team quota for %s refused to uid %s (role %v, err %v)", tid, uid, role, err)
		return kbfsblock.ServerErrorNoPermission{Msg: fmt.Sprintf("uid %s is not a member of team %s", uid, tid)}
	}
	return nil
}

func (b *blockServer) GetTeamQuotaInfo(_ context.Context, tid keybase1.TeamID) ([]byte, error) {
	if err := b.checkTeamMember(tid); err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf(`{"limit": %d, "usage": {"bytes": %d}}`, int64(quotaLimitBytes), b.store.LiveBytes())), nil
}

func (b *blockServer) GetUserQuotaInfo2(_ context.Context, _ bool) (keybase1.BlockQuotaInfo, error) {
	return b.realQuota(), nil
}

func (b *blockServer) GetTeamQuotaInfo2(_ context.Context, arg keybase1.GetTeamQuotaInfo2Arg) (keybase1.BlockQuotaInfo, error) {
	if err := b.checkTeamMember(arg.Tid); err != nil {
		return keybase1.BlockQuotaInfo{}, err
	}
	return b.realQuota(), nil
}

func (b *blockServer) BlockPing(_ context.Context) (keybase1.BlockPingResponse, error) {
	return keybase1.BlockPingResponse{}, nil
}

// blockNotFound is returned by GetBlock when the requested block ID isn't in
// the store. Real KBFS returns a kbfsblock.ServerErrorBlockNonExistent here;
// for the emulator a generic error is enough — the client surfaces it the
// same way.
type blockNotFound struct{ folder string }

func (e *blockNotFound) Error() string { return "block not found in folder " + e.folder }
