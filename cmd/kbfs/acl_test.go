// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keybase/client/go/kbfs/kbfsblock"
	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

type aclUser struct {
	uid keybase1.UID
	key kbfscrypto.SigningKey
}

func newACLUser(n uint32, seed string) aclUser {
	return aclUser{uid: keybase1.MakeTestUID(n), key: kbfscrypto.MakeFakeSigningKeyOrBust(seed)}
}

// fakeTeams is an in-memory teamRoles.
type fakeTeams struct {
	mu    sync.Mutex
	roles map[keybase1.TeamID]map[keybase1.UID]keybase1.TeamRole
}

func (f *fakeTeams) rolesForTeam(id keybase1.TeamID) (map[keybase1.UID]keybase1.TeamRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[keybase1.UID]keybase1.TeamRole{}
	for u, r := range f.roles[id] {
		out[u] = r
	}
	return out, nil
}

func (f *fakeTeams) rolesForTLF(tlfID string) (keybase1.TeamID, map[keybase1.UID]keybase1.TeamRole, error) {
	f.mu.Lock()
	var team keybase1.TeamID
	for id := range f.roles {
		if id.String()[:28] == tlfID[:28] {
			team = id
		}
	}
	f.mu.Unlock()
	if team == "" {
		return "", nil, nil
	}
	r, err := f.rolesForTeam(team)
	return team, r, err
}

func (f *fakeTeams) set(id keybase1.TeamID, u keybase1.UID, r keybase1.TeamRole) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.roles[id] == nil {
		f.roles[id] = map[keybase1.UID]keybase1.TeamRole{}
	}
	if r == keybase1.TeamRole_NONE {
		delete(f.roles[id], u)
		return
	}
	f.roles[id][u] = r
}

// aclEnv is one kbfs process with per-folder checks on: one shared MD
// store, block store and ACL, and a connection per caller.
type aclEnv struct {
	t      *testing.T
	md     *MDStore
	blocks *Store
	acl    *folderACL
	teams  *fakeTeams
	codec  kbfscodec.Codec
}

func newACLEnv(t *testing.T) *aclEnv {
	md := NewMDStore()
	teams := &fakeTeams{roles: map[keybase1.TeamID]map[keybase1.UID]keybase1.TeamRole{}}
	return &aclEnv{t: t, md: md, blocks: NewStore(), acl: newFolderACL(md, teams), teams: teams, codec: kbfscodec.NewMsgpack()}
}

// session is an authenticated connection for u (nil u: not authenticated).
func (e *aclEnv) session(u *aclUser) *authSession {
	if u == nil {
		return &authSession{}
	}
	return &authSession{uid: u.uid, kid: u.key.GetVerifyingKey().KID()}
}

func (e *aclEnv) mdConn(u *aclUser) *mdServer {
	s := newMDServer(e.md, NewKeyHalfStore())
	s.auth, s.acl = e.session(u), e.acl
	return s
}

func (e *aclEnv) blockConn(u *aclUser) *blockServer {
	return &blockServer{store: e.blocks, auth: e.session(u), acl: e.acl}
}

func (e *aclEnv) handle(writers, readers []keybase1.UserOrTeamID) []byte {
	e.t.Helper()
	h, err := tlf.MakeHandle(writers, readers, nil, nil, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	b, err := e.codec.Encode(h)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// putArg builds revision rev of folder id for handle h, signed by u, the
// way the daemon does (MDv3, key bundles posted alongside for private
// folders). A revision after the first follows the folder's merged head
// (PrevRoot); tweak may change the MD before it is signed.
func (e *aclEnv) putArg(u aclUser, id string, writers, readers []keybase1.UserOrTeamID, rev int, tweak ...func(kbfsmd.MutableRootMetadata)) keybase1.PutMetadataArg {
	e.t.Helper()
	signer := kbfscrypto.SigningKeySigner{Key: u.key}
	return e.signedPutArg(signer, signer, u, id, writers, readers, rev, tweak...)
}

// signedPutArg is putArg with the root and writer metadata signers given.
func (e *aclEnv) signedPutArg(rootSigner, writerSigner kbfscrypto.Signer, u aclUser, id string, writers, readers []keybase1.UserOrTeamID, rev int, tweak ...func(kbfsmd.MutableRootMetadata)) keybase1.PutMetadataArg {
	e.t.Helper()
	tid, err := tlf.ParseID(id)
	if err != nil {
		e.t.Fatal(err)
	}
	h, err := tlf.MakeHandle(writers, readers, nil, nil, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	md, err := kbfsmd.MakeInitialRootMetadata(kbfsmd.SegregatedKeyBundlesVer, tid, h)
	if err != nil {
		e.t.Fatal(err)
	}
	var extra kbfsmd.ExtraMetadata
	if md.TypeForKeying() == tlf.PrivateKeying {
		extra = kbfsmd.FakeInitialRekey(md, h, kbfscrypto.TLFPublicKey{})
	}
	md.SetLastModifyingWriter(u.uid)
	md.SetLastModifyingUser(u.uid)
	md.SetRevision(kbfsmd.Revision(rev))
	md.SetSerializedPrivateMetadata([]byte("encrypted private metadata"))
	if head, _, ok := e.md.Head(id); ok && rev > 1 {
		md.SetPrevRoot(e.mdID(head))
	}
	for _, f := range tweak {
		f(md)
	}
	rmds, err := kbfsmd.SignRootMetadata(context.Background(), e.codec, rootSigner, writerSigner, md)
	if err != nil {
		e.t.Fatal(err)
	}
	buf, err := kbfsmd.EncodeRootMetadataSigned(e.codec, rmds)
	if err != nil {
		e.t.Fatal(err)
	}
	arg := keybase1.PutMetadataArg{MdBlock: keybase1.MDBlock{Version: int(md.Version()), Block: buf}}
	if x, ok := extra.(*kbfsmd.ExtraMetadataV3); ok {
		wb, _ := e.codec.Encode(x.GetWriterKeyBundle())
		rb, _ := e.codec.Encode(x.GetReaderKeyBundle())
		arg.WriterKeyBundle = keybase1.KeyBundle{Version: int(md.Version()), Bundle: wb}
		arg.ReaderKeyBundle = keybase1.KeyBundle{Version: int(md.Version()), Bundle: rb}
	}
	return arg
}

// mdID is the ID (the next revision's PrevRoot) of a stored MD block.
func (e *aclEnv) mdID(b keybase1.MDBlock) kbfsmd.ID {
	e.t.Helper()
	rmds, err := e.acl.decodeMD(b)
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := kbfsmd.MakeID(e.codec, rmds.MD)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

var aclBid = keybase1.BlockIdCombo{BlockHash: "01aa000000000000000000000000000000000000000000000000000000000000"}

func (e *aclEnv) putBlock(u *aclUser, folder string, bid keybase1.BlockIdCombo) error {
	return e.blockConn(u).PutBlock(context.Background(), keybase1.PutBlockArg{Bid: bid, Folder: folder, BlockKey: "k", Buf: []byte("ciphertext")})
}

func (e *aclEnv) getBlock(u *aclUser, folder string) error {
	_, err := e.blockConn(u).GetBlock(context.Background(), keybase1.GetBlockArg{Bid: aclBid, Folder: folder})
	return err
}

func (e *aclEnv) getMD(u *aclUser, folder string) ([]keybase1.MDBlock, error) {
	res, err := e.mdConn(u).GetMetadata(context.Background(), keybase1.GetMetadataArg{FolderID: folder, StartRevision: 1})
	return res.MdBlocks, err
}

func (e *aclEnv) idForHandle(u *aclUser, handle []byte) (string, error) {
	res, err := e.mdConn(u).GetMetadata(context.Background(), keybase1.GetMetadataArg{FolderHandle: handle})
	return res.FolderID, err
}

func wantDenied(t *testing.T, what string, err error) {
	t.Helper()
	var md kbfsmd.ServerErrorUnauthorized
	var mdw kbfsmd.ServerErrorWriteAccess
	var bl kbfsblock.ServerErrorNoPermission
	if err == nil || !(errors.As(err, &md) || errors.As(err, &mdw) || errors.As(err, &bl)) {
		t.Fatalf("%s: got %v, want an access error", what, err)
	}
}

func wantOK(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// TestACLPrivateFolder: /keybase/private/alice#bob. An outsider can neither
// look the folder up nor read its MD or blocks; the reader reads but cannot
// put blocks or MD; the writer does everything.
func TestACLPrivateFolder(t *testing.T) {
	e := newACLEnv(t)
	alice, bob, eve := newACLUser(1, "alice"), newACLUser(2, "bob"), newACLUser(3, "eve")
	w := []keybase1.UserOrTeamID{alice.uid.AsUserOrTeam()}
	r := []keybase1.UserOrTeamID{bob.uid.AsUserOrTeam()}
	handle := e.handle(w, r)

	_, err := e.idForHandle(&eve, handle)
	wantDenied(t, "outsider looks up handle", err)
	_, err = e.idForHandle(nil, handle)
	wantDenied(t, "anonymous looks up private handle", err)
	id, err := e.idForHandle(&alice, handle)
	wantOK(t, "writer allocates folder", err)

	// Before the first MD the allocating handle decides.
	wantDenied(t, "outsider puts block before first MD", e.putBlock(&eve, id, aclBid))
	wantDenied(t, "reader puts block before first MD", e.putBlock(&bob, id, aclBid))
	wantOK(t, "writer puts block before first MD", e.putBlock(&alice, id, aclBid))

	// The first MD must come from a writer.
	wantDenied(t, "outsider puts first MD", e.mdConn(&eve).PutMetadata(context.Background(), e.putArg(eve, id, []keybase1.UserOrTeamID{eve.uid.AsUserOrTeam()}, nil, 1)))
	wantOK(t, "writer puts first MD", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, r, 1)))

	_, err = e.getMD(&eve, id)
	wantDenied(t, "outsider reads MD", err)
	_, err = e.getMD(nil, id)
	wantDenied(t, "anonymous reads private MD", err)
	wantDenied(t, "outsider reads block", e.getBlock(&eve, id))
	wantDenied(t, "anonymous reads private block", e.getBlock(nil, id))
	_, err = e.mdConn(&eve).GetKeyBundles(context.Background(), keybase1.GetKeyBundlesArg{FolderID: id})
	wantDenied(t, "outsider reads key bundles", err)
	wantDenied(t, "outsider registers for updates", e.mdConn(&eve).RegisterForUpdates(context.Background(), keybase1.RegisterForUpdatesArg{FolderID: id}))
	_, err = e.blockConn(&eve).DelReferenceWithCount(context.Background(), keybase1.DelReferenceWithCountArg{Folder: id, Refs: []keybase1.BlockReference{{Bid: aclBid}}})
	wantDenied(t, "outsider deletes a block reference", err)

	blocks, err := e.getMD(&bob, id)
	wantOK(t, "reader reads MD", err)
	if len(blocks) != 1 {
		t.Fatalf("reader got %d MD blocks, want 1", len(blocks))
	}
	wantOK(t, "reader reads block", e.getBlock(&bob, id))
	wantDenied(t, "reader puts block", e.putBlock(&bob, id, aclBid))
	err = e.mdConn(&bob).PutMetadata(context.Background(), e.putArg(bob, id, w, r, 2))
	wantDenied(t, "reader puts MD (not a rekey)", err)
	wantDenied(t, "reader takes a lock", e.mdConn(&bob).Lock(context.Background(), keybase1.LockArg{FolderID: id, LockID: 7}))

	wantOK(t, "writer reads block", e.getBlock(&alice, id))
	wantOK(t, "writer puts MD rev 2", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, r, 2)))

	// An MD signed by another device than the session's is refused.
	mallory := aclUser{uid: alice.uid, key: kbfscrypto.MakeFakeSigningKeyOrBust("not alice's device")}
	err = e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(mallory, id, w, r, 3))
	var bad kbfsmd.ServerErrorBadRequest
	if !errors.As(err, &bad) {
		t.Fatalf("MD signed by another key: got %v, want bad request", err)
	}
}

// TestACLPublicFolder: anyone reads, even unauthenticated; only writers write.
func TestACLPublicFolder(t *testing.T) {
	e := newACLEnv(t)
	alice, eve := newACLUser(1, "alice"), newACLUser(3, "eve")
	w := []keybase1.UserOrTeamID{alice.uid.AsUserOrTeam()}
	pub := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	handle := e.handle(w, pub)

	_, err := e.idForHandle(nil, handle)
	wantDenied(t, "anonymous creates a public folder", err)
	id, err := e.idForHandle(&eve, handle)
	wantOK(t, "anyone signed in looks up a public folder", err)
	if got, err := e.idForHandle(nil, handle); err != nil || got != id {
		t.Fatalf("anonymous lookup of existing public folder: %q, %v", got, err)
	}
	wantDenied(t, "non-writer puts block", e.putBlock(&eve, id, aclBid))
	wantOK(t, "writer puts block", e.putBlock(&alice, id, aclBid))
	wantDenied(t, "non-writer puts first MD", e.mdConn(&eve).PutMetadata(context.Background(), e.putArg(eve, id, w, pub, 1)))
	wantOK(t, "writer puts first MD", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, pub, 1)))

	for _, u := range []*aclUser{nil, &eve, &alice} {
		if _, err := e.getMD(u, id); err != nil {
			t.Fatalf("read public MD as %v: %v", u, err)
		}
		if err := e.getBlock(u, id); err != nil {
			t.Fatalf("read public block as %v: %v", u, err)
		}
	}
	wantDenied(t, "non-writer puts MD", e.mdConn(&eve).PutMetadata(context.Background(), e.putArg(eve, id, w, pub, 2)))
	wantDenied(t, "anonymous puts block", e.putBlock(nil, id, aclBid))
}

// TestACLTeamFolder: /keybase/team/t. Roles come from the team; the folder
// ID is made from the team ID, so the team is known before the first MD;
// removing a member revokes access.
func TestACLTeamFolder(t *testing.T) {
	e := newACLEnv(t)
	alice, carol, eve := newACLUser(1, "alice"), newACLUser(4, "carol"), newACLUser(3, "eve")
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	other := keybase1.TeamID("fedcba9876543210fedcba9876543224")
	e.teams.set(team, alice.uid, keybase1.TeamRole_WRITER)
	e.teams.set(team, carol.uid, keybase1.TeamRole_READER)
	e.teams.set(other, eve.uid, keybase1.TeamRole_OWNER)
	tid, err := tlf.MakeIDFromTeam(tlf.SingleTeam, team, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := tid.String()
	w := []keybase1.UserOrTeamID{team.AsUserOrTeam()}

	wantDenied(t, "outsider puts block in team folder", e.putBlock(&eve, id, aclBid))
	wantDenied(t, "team reader puts block", e.putBlock(&carol, id, aclBid))
	wantOK(t, "team writer puts block before first MD", e.putBlock(&alice, id, aclBid))

	// Eve may not bind team's folder ID to her own team.
	err = e.mdConn(&eve).PutMetadata(context.Background(), e.putArg(eve, id, []keybase1.UserOrTeamID{other.AsUserOrTeam()}, nil, 1))
	if err == nil {
		t.Fatal("outsider bound a team folder ID to another team")
	}
	wantDenied(t, "team reader puts first MD", e.mdConn(&carol).PutMetadata(context.Background(), e.putArg(carol, id, w, nil, 1)))
	wantOK(t, "team writer puts first MD", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, nil, 1)))

	_, err = e.getMD(&eve, id)
	wantDenied(t, "outsider reads team MD", err)
	wantDenied(t, "outsider reads team block", e.getBlock(&eve, id))
	_, err = e.getMD(&carol, id)
	wantOK(t, "team reader reads MD", err)
	wantOK(t, "team reader reads block", e.getBlock(&carol, id))
	wantDenied(t, "team reader puts MD", e.mdConn(&carol).PutMetadata(context.Background(), e.putArg(carol, id, w, nil, 2)))

	e.teams.set(team, carol.uid, keybase1.TeamRole_NONE)
	wantDenied(t, "removed member reads block", e.getBlock(&carol, id))
	_, err = e.getMD(&carol, id)
	wantDenied(t, "removed member reads MD", err)

	e.teams.set(team, alice.uid, keybase1.TeamRole_READER)
	wantDenied(t, "demoted writer puts block", e.putBlock(&alice, id, aclBid))
	wantOK(t, "demoted writer still reads", e.getBlock(&alice, id))
}

// TestACLTeamFolderAllocatedByHandle: a team with no TLF ID yet. The
// daemon looks /keybase/team/t up by handle, this server mints a random
// single-team folder ID for it, and the team's writer puts the first MD
// there. That put was refused ("was not made from team") because only IDs
// made with tlf.MakeIDFromTeam were accepted, so a real daemon's first
// write to a team folder never landed.
func TestACLTeamFolderAllocatedByHandle(t *testing.T) {
	e := newACLEnv(t)
	alice, eve := newACLUser(1, "alice"), newACLUser(3, "eve")
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	other := keybase1.TeamID("fedcba9876543210fedcba9876543224")
	e.teams.set(team, alice.uid, keybase1.TeamRole_WRITER)
	e.teams.set(other, eve.uid, keybase1.TeamRole_OWNER)
	w := []keybase1.UserOrTeamID{team.AsUserOrTeam()}

	id, err := e.idForHandle(&alice, e.handle(w, nil))
	wantOK(t, "team writer looks the team folder up by handle", err)
	if tid, err := tlf.ParseID(id); err != nil || tid.Type() != tlf.SingleTeam {
		t.Fatalf("allocated folder %q is not a single-team folder (%v)", id, err)
	}
	// The ID is bound to team: eve's team may not take it over.
	if err := e.mdConn(&eve).PutMetadata(context.Background(), e.putArg(eve, id, []keybase1.UserOrTeamID{other.AsUserOrTeam()}, nil, 1)); err == nil {
		t.Fatal("another team's owner bound a folder allocated for team")
	}
	wantOK(t, "team writer puts first MD in the allocated folder", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, nil, 1)))
	wantOK(t, "team writer puts the next MD", e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, w, nil, 2)))
}

// TestACLUnknownFolder: a folder ID nobody allocated (no MD, no handle, no
// team) can be read (it is empty) but not written.
func TestACLUnknownFolder(t *testing.T) {
	e := newACLEnv(t)
	alice := newACLUser(1, "alice")
	id := "0123456789abcdef0123456789abcd16"
	wantDenied(t, "put block into unallocated folder", e.putBlock(&alice, id, aclBid))
	if blocks, err := e.getMD(&alice, id); err != nil || len(blocks) != 0 {
		t.Fatalf("read unallocated folder: %v, %v", blocks, err)
	}
	err := e.mdConn(&alice).PutMetadata(context.Background(), e.putArg(alice, id, []keybase1.UserOrTeamID{alice.uid.AsUserOrTeam()}, nil, 1))
	if err == nil {
		t.Fatal("first MD into a folder the server never allocated was accepted")
	}
}

// TestACLOffWithoutAPI: without -api-url (acl nil) any authenticated
// connection may use any folder, as before.
func TestACLOffWithoutAPI(t *testing.T) {
	bs := &blockServer{store: NewStore(), auth: &authSession{uid: keybase1.MakeTestUID(9)}}
	if err := bs.PutBlock(context.Background(), keybase1.PutBlockArg{Bid: aclBid, Folder: "anything", BlockKey: "k", Buf: []byte("x")}); err != nil {
		t.Fatal(err)
	}
}

// TestRequireAuthAnonymousReads: with checks on, the read methods run
// before authentication (the handler then checks the folder); everything
// else still needs a session.
func TestRequireAuthAnonymousReads(t *testing.T) {
	bs := &blockServer{store: NewStore(), auth: &authSession{}, acl: newACLEnv(t).acl}
	p := requireAuth(keybase1.BlockProtocol(bs), bs.auth, anonReadMethods)
	_, err := p.Methods["putBlock"].Handler(context.Background(), &[1]keybase1.PutBlockArg{{Folder: "f"}})
	if err == nil || !strings.Contains(err.Error(), "not authenticated") {
		t.Fatalf("putBlock before auth: %v", err)
	}
	_, err = p.Methods["getBlock"].Handler(context.Background(), &[1]keybase1.GetBlockArg{{Folder: "f", Bid: aclBid}})
	if err == nil || strings.Contains(err.Error(), "not authenticated") {
		t.Fatalf("getBlock before auth should reach the handler, got %v", err)
	}
	if st, ok := wrapStatusError(kbfsblock.ServerErrorNoPermission{Msg: "x"}).(*keybase1.Status); !ok || st.Code != kbfsblock.StatusCodeServerErrorNoPermission {
		t.Fatalf("status errors not sent as keybase1.Status: %#v", st)
	}
}

// TestAPITeamRolesRevocation: the api-backed role source sees a removal
// within its cache lifetime.
func TestAPITeamRolesRevocation(t *testing.T) {
	var mu sync.Mutex
	body := `{"status":"ok","team_id":"0123456789abcdef0123456789abcd24","roles":{"` + string(keybase1.MakeTestUID(4)) + `":1}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__emulator/team_members" || r.URL.Query().Get("team_id") == "" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	a, err := newAPITeamRoles(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	a.ttl = 20 * time.Millisecond
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	roles, err := a.rolesForTeam(team)
	if err != nil || roles[keybase1.MakeTestUID(4)] != keybase1.TeamRole_READER {
		t.Fatalf("roles: %v, %v", roles, err)
	}
	mu.Lock()
	body = `{"status":"ok","team_id":"0123456789abcdef0123456789abcd24","roles":{}}`
	mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	if roles, err = a.rolesForTeam(team); err != nil || len(roles) != 0 {
		t.Fatalf("after removal: %v, %v", roles, err)
	}
}
