// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	"github.com/keybase/client/go/libkb"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	merkle "github.com/keybase/go-merkle-tree"
)

// merkleChecker and verifyMerkleNodes are upstream's
// kbfs/libkbfs/merkle_checker.go (BSD-3-Clause, Keybase Inc.), copied
// because they are unexported: what the daemon runs on findNextMD's nodes.
type merkleChecker struct {
	root     *kbfsmd.MerkleRoot
	nodes    [][]byte
	nextNode int
}

func (mc *merkleChecker) StoreNode(context.Context, merkle.Hash, []byte) error {
	return fmt.Errorf("merkleChecker can't store nodes")
}

func (mc *merkleChecker) CommitRoot(context.Context, merkle.Hash, merkle.Hash, merkle.TxInfo) error {
	return fmt.Errorf("merkleChecker can't commit roots")
}

func (mc *merkleChecker) LookupNode(context.Context, merkle.Hash) ([]byte, error) {
	if mc.nextNode >= len(mc.nodes) {
		return nil, fmt.Errorf("can't lookup node %d when there are only %d nodes", mc.nextNode, len(mc.nodes))
	}
	n := mc.nodes[mc.nextNode]
	mc.nextNode++
	return n, nil
}

func (mc *merkleChecker) LookupRoot(context.Context) (merkle.Hash, error) {
	return mc.root.Hash, nil
}

func verifyMerkleNodes(ctx context.Context, kbfsRoot *kbfsmd.MerkleRoot, nodes [][]byte, tlfID tlf.ID) error {
	mc := &merkleChecker{kbfsRoot, nodes, 0}
	config := merkle.NewConfig(merkle.SHA512Hasher{}, 256, 512, kbfsmd.MerkleLeaf{})
	tree := merkle.NewTree(mc, config)
	foundLeaf, rootHash, err := tree.Find(ctx, merkle.Hash(tlfID.Bytes()))
	if err != nil {
		return err
	}
	if !rootHash.Eq(kbfsRoot.Hash) {
		return fmt.Errorf("root hashes don't match")
	}
	if mc.nextNode != len(nodes)-1 {
		return fmt.Errorf("we checked %d nodes instead of %d", mc.nextNode, len(nodes))
	}
	leafBytes, ok := foundLeaf.(*[]byte)
	if !ok {
		return fmt.Errorf("found merkle leaf isn't a byte slice pointer: %T", foundLeaf)
	}
	if !bytes.Equal(*leafBytes, nodes[len(nodes)-1]) {
		return fmt.Errorf("expected leaf didn't match found leaf")
	}
	return nil
}

// merkleEnv is an md store without access checks, merkle trees over it
// committed to a fake main merkle tree, and a fake team key.
type merkleEnv struct {
	t       *testing.T
	md      *MDStore
	trees   *merkleTrees
	codec   kbfscodec.Codec
	conn    *mdServer
	alice   aclUser
	mainSeq int64
	commits []map[string]kbfsRootCommit
	clock   time.Time
	teamKP  libkb.NaclDHKeyPair
}

func newMerkleEnv(t *testing.T) *merkleEnv {
	e := &merkleEnv{t: t, md: NewMDStore(), codec: kbfscodec.NewMsgpack(), alice: newACLUser(1, "alice"), clock: time.Unix(1_800_000_000, 0)}
	kp, err := libkb.GenerateNaclDHKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	e.teamKP = kp
	e.trees = newMerkleTrees(e.md)
	e.trees.now = func() time.Time { return e.clock }
	e.trees.commit = func(roots map[string]kbfsRootCommit) (int64, []byte, error) {
		e.mainSeq += 3 // other mutations happen in between
		e.commits = append(e.commits, roots)
		return e.mainSeq, mainHashMeta(e.mainSeq), nil
	}
	e.trees.teamKey = func(keybase1.TeamID) (kbfscrypto.TLFPublicKey, error) {
		return kbfscrypto.MakeTLFPublicKey(e.teamKP.Public), nil
	}
	e.conn = newMDServer(e.md, NewKeyHalfStore())
	e.conn.merkle = e.trees
	return e
}

func mainHashMeta(seq int64) []byte {
	h := sha512.Sum512([]byte(fmt.Sprint("main root ", seq)))
	return h[:32]
}

// put stores revision rev of folder id (writers w, readers r); private
// folders get a key bundle with TLF public key pub.
func (e *merkleEnv) put(id string, w, r []keybase1.UserOrTeamID, rev int, pub kbfscrypto.TLFPublicKey) {
	e.t.Helper()
	tid, err := tlf.ParseID(id)
	if err != nil {
		e.t.Fatal(err)
	}
	h, err := tlf.MakeHandle(w, r, nil, nil, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	md, err := kbfsmd.MakeInitialRootMetadata(kbfsmd.SegregatedKeyBundlesVer, tid, h)
	if err != nil {
		e.t.Fatal(err)
	}
	var extra kbfsmd.ExtraMetadata
	if md.TypeForKeying() == tlf.PrivateKeying {
		extra = kbfsmd.FakeInitialRekey(md, h, pub)
	}
	md.SetLastModifyingWriter(e.alice.uid)
	md.SetLastModifyingUser(e.alice.uid)
	md.SetRevision(kbfsmd.Revision(rev))
	md.SetSerializedPrivateMetadata([]byte(fmt.Sprint("private metadata ", rev)))
	signer := kbfscrypto.SigningKeySigner{Key: e.alice.key}
	rmds, err := kbfsmd.SignRootMetadata(context.Background(), e.codec, signer, signer, md)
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
	if err := e.conn.PutMetadata(context.Background(), arg); err != nil {
		e.t.Fatal(err)
	}
}

func (e *merkleEnv) update() {
	e.t.Helper()
	e.clock = e.clock.Add(time.Minute)
	if err := e.trees.update(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *merkleEnv) latest(tree keybase1.MerkleTreeID) kbfsmd.MerkleRoot {
	e.t.Helper()
	res, err := e.conn.GetMerkleRootLatest(context.Background(), tree)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.decodeRoot(res)
}

func (e *merkleEnv) decodeRoot(res keybase1.MerkleRoot) kbfsmd.MerkleRoot {
	e.t.Helper()
	if res.Version != 1 {
		e.t.Fatalf("root version %d", res.Version)
	}
	var r kbfsmd.MerkleRoot
	if err := e.codec.Decode(res.Root, &r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

// findNext is what MDServerRemote.FindNextMD does with the answer, short
// of the main root check: decode the root and verify the nodes.
func (e *merkleEnv) findNext(id tlf.ID, seq int64) (keybase1.FindNextMDResponse, *kbfsmd.MerkleRoot) {
	e.t.Helper()
	res, err := e.conn.FindNextMD(context.Background(), keybase1.FindNextMDArg{FolderID: id.String(), Seqno: keybase1.Seqno(seq)})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(res.MerkleNodes) == 0 {
		return res, nil
	}
	r := e.decodeRoot(res.KbfsRoot)
	if err := verifyMerkleNodes(context.Background(), &r, res.MerkleNodes, id); err != nil {
		e.t.Fatalf("upstream node verification: %v", err)
	}
	return res, &r
}

func (e *merkleEnv) publicLeaf(res keybase1.FindNextMDResponse) kbfsmd.MerkleLeaf {
	e.t.Helper()
	var l kbfsmd.MerkleLeaf
	if err := e.codec.Decode(res.MerkleNodes[len(res.MerkleNodes)-1], &l); err != nil {
		e.t.Fatal(err)
	}
	return l
}

func makeTLFID(t *testing.T, ty tlf.Type) tlf.ID {
	t.Helper()
	id, err := tlf.MakeRandomID(ty)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestMerkleRootChangesAfterPut: a merged put gives the folder's tree a new
// root chained to the previous one; nothing new is built without changes.
func TestMerkleRootChangesAfterPut(t *testing.T) {
	e := newMerkleEnv(t)
	w := []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}
	pub := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	id := makeTLFID(t, tlf.Public)

	e.update() // empty trees get a first root
	r0 := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
	if r0.SeqNo != 1 || r0.TreeID != keybase1.MerkleTreeID_KBFS_PUBLIC || r0.EPubKey != nil {
		t.Fatalf("first public root: %+v", r0)
	}
	e.put(id.String(), w, pub, 1, kbfscrypto.TLFPublicKey{})
	e.update()
	r1 := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
	if r1.SeqNo != 2 || !r1.PrevRoot.Eq(r0.Hash) || r1.Hash.Eq(r0.Hash) {
		t.Fatalf("root after put: %+v (previous %+v)", r1, r0)
	}
	if p := e.latest(keybase1.MerkleTreeID_KBFS_PRIVATE); p.SeqNo != 1 {
		t.Fatalf("a public put rebuilt the private tree: %+v", p)
	}
	e.update()
	if again := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC); again.SeqNo != 2 {
		t.Fatalf("rebuilt without a change: %+v", again)
	}
	e.put(id.String(), w, pub, 2, kbfscrypto.TLFPublicKey{})
	e.update()
	r2 := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
	if r2.SeqNo != 3 || !r2.PrevRoot.Eq(r1.Hash) || r2.Hash.Eq(r1.Hash) {
		t.Fatalf("root after second put: %+v", r2)
	}
	// The root node is served by hash and hashes to the root.
	n, err := e.conn.GetMerkleNode(context.Background(), hex.EncodeToString(r2.Hash))
	if err != nil {
		t.Fatal(err)
	}
	if got := sha512.Sum512(n); !bytes.Equal(got[:], r2.Hash) {
		t.Fatal("root node does not hash to the root")
	}
	got, err := e.conn.GetMerkleRoot(context.Background(), keybase1.GetMerkleRootArg{TreeID: keybase1.MerkleTreeID_KBFS_PUBLIC, SeqNo: 2})
	if err != nil || !e.decodeRoot(got).Hash.Eq(r1.Hash) {
		t.Fatalf("getMerkleRoot 2: %v", err)
	}
	since, err := e.conn.GetMerkleRootSince(context.Background(), keybase1.GetMerkleRootSinceArg{TreeID: keybase1.MerkleTreeID_KBFS_PUBLIC, When: keybase1.ToTime(time.Unix(r1.Timestamp, 0))})
	if err != nil || e.decodeRoot(since).SeqNo != 2 {
		t.Fatalf("getMerkleRootSince: %v", err)
	}
	// Every root was committed to the main tree as hex of what is served.
	last := e.commits[len(e.commits)-1]["public"]
	res, _ := e.conn.GetMerkleRootLatest(context.Background(), keybase1.MerkleTreeID_KBFS_PUBLIC)
	if last.Root != hex.EncodeToString(res.Root) || last.Version != 3 {
		t.Fatalf("committed %+v", last)
	}
}

// TestFindNextMD: findNextMD returns K2, the second KBFS root committed
// after the main root asked about, with nodes upstream's checker accepts
// and a leaf naming the folder's revision in that root; private leaves
// open with the folder's TLF key and team leaves with the team key.
func TestFindNextMD(t *testing.T) {
	e := newMerkleEnv(t)
	alice := e.alice.uid.AsUserOrTeam()
	pubR := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	pubID := makeTLFID(t, tlf.Public)
	privID := makeTLFID(t, tlf.Private)
	kp, err := libkb.GenerateNaclDHKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tlfPub, tlfPriv := kbfscrypto.MakeTLFPublicKey(kp.Public), kbfscrypto.MakeTLFPrivateKey(*kp.Private)
	team := keybase1.TeamID("0123456789abcdef0123456789abcd24")
	teamID, err := tlf.MakeIDFromTeam(tlf.SingleTeam, team, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A few unrelated folders so the trees are not single leaves.
	for i := 0; i < 5; i++ {
		e.put(makeTLFID(t, tlf.Public).String(), []keybase1.UserOrTeamID{alice}, pubR, 1, kbfscrypto.TLFPublicKey{})
	}

	e.put(pubID.String(), []keybase1.UserOrTeamID{alice}, pubR, 1, kbfscrypto.TLFPublicKey{})
	e.put(privID.String(), []keybase1.UserOrTeamID{alice}, nil, 1, tlfPub)
	e.put(teamID.String(), []keybase1.UserOrTeamID{team.AsUserOrTeam()}, nil, 1, kbfscrypto.TLFPublicKey{})
	e.update() // K1 everywhere, main seqno 3
	revoke := e.mainSeq

	if res, _ := e.findNext(pubID, revoke); len(res.MerkleNodes) != 0 {
		t.Fatal("findNextMD answered before K2 existed")
	}
	e.put(pubID.String(), []keybase1.UserOrTeamID{alice}, pubR, 2, kbfscrypto.TLFPublicKey{})
	e.put(privID.String(), []keybase1.UserOrTeamID{alice}, nil, 2, tlfPub)
	e.put(teamID.String(), []keybase1.UserOrTeamID{team.AsUserOrTeam()}, nil, 2, kbfscrypto.TLFPublicKey{})
	e.update() // K2, main seqno 6
	k2Main := e.mainSeq
	e.put(pubID.String(), []keybase1.UserOrTeamID{alice}, pubR, 3, kbfscrypto.TLFPublicKey{})
	e.put(privID.String(), []keybase1.UserOrTeamID{alice}, nil, 3, tlfPub)
	e.put(teamID.String(), []keybase1.UserOrTeamID{team.AsUserOrTeam()}, nil, 3, kbfscrypto.TLFPublicKey{})
	e.update() // K3, main seqno 9

	// Main root `revoke` carries K1 (seqno 1 of the tree... built before
	// it); K2 is the KBFS root after the one right after it. K1 is the
	// first root, so the answer is the third: revision 3.
	res, root := e.findNext(pubID, revoke)
	if root == nil {
		t.Fatal("no answer")
	}
	if l := e.publicLeaf(res); l.Revision != 3 {
		t.Fatalf("public leaf revision %d, want 3 (K2 after K1)", l.Revision)
	}
	if int64(res.RootSeqno) != e.mainSeq || !bytes.Equal(res.RootHash, mainHashMeta(e.mainSeq)) {
		t.Fatalf("main root %d %x, want %d", res.RootSeqno, res.RootHash, e.mainSeq)
	}
	// A main root before any KBFS root: K1 is the first, K2 the second.
	res, root = e.findNext(pubID, 1)
	if root == nil || e.publicLeaf(res).Revision != 2 || int64(res.RootSeqno) != k2Main {
		t.Fatalf("from main root 1: %+v", res)
	}
	if root.TreeID != keybase1.MerkleTreeID_KBFS_PUBLIC {
		t.Fatalf("tree %v", root.TreeID)
	}

	res, root = e.findNext(privID, 1)
	if root == nil || root.EPubKey == nil || root.Nonce == nil {
		t.Fatal("private: no encrypted answer")
	}
	var eLeaf kbfsmd.EncryptedMerkleLeaf
	if err := e.codec.Decode(res.MerkleNodes[len(res.MerkleNodes)-1], &eLeaf); err != nil {
		t.Fatal(err)
	}
	leaf, err := eLeaf.Decrypt(e.codec, tlfPriv, root.Nonce, *root.EPubKey)
	if err != nil || leaf.Revision != 2 {
		t.Fatalf("private leaf: %+v, %v", leaf, err)
	}
	rev2 := e.md.Range(privID.String(), 2, 2)
	rmds, err := e.trees.acl.decodeMD(rev2[0])
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := kbfsmd.MakeMerkleHash(e.codec, rmds); !bytes.Equal(leaf.Hash.Bytes(), want.Bytes()) {
		t.Fatal("private leaf does not carry revision 2's hash")
	}

	res, root = e.findNext(teamID, 1)
	if root == nil {
		t.Fatal("team: no answer")
	}
	if err := e.codec.Decode(res.MerkleNodes[len(res.MerkleNodes)-1], &eLeaf); err != nil {
		t.Fatal(err)
	}
	// What the service's TryDecryptWithTeamKey does with the team's key.
	clear, err := kbfscrypto.DecryptMerkleLeaf(kbfscrypto.MakeTLFPrivateKey(*e.teamKP.Private), *root.EPubKey,
		kbfscrypto.MakeEncryptedMerkleLeaf(eLeaf.Version, eLeaf.EncryptedData, root.Nonce))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.codec.Decode(clear, &leaf); err != nil || leaf.Revision != 2 {
		t.Fatalf("team leaf: %+v, %v", leaf, err)
	}

	// A folder not in the tree, and an unknown future main root.
	if res, _ := e.findNext(makeTLFID(t, tlf.Public), 1); len(res.MerkleNodes) != 0 {
		t.Fatal("answer for a folder not in the tree")
	}
	if res, _ := e.findNext(pubID, e.mainSeq); len(res.MerkleNodes) != 0 {
		t.Fatal("answer past the newest root")
	}
}

// TestMerkleUncommittedRoots: while the api cannot be reached roots stay
// uncommitted, findNextMD does not use them, and no newer root is built
// until the pending one is committed.
func TestMerkleUncommittedRoots(t *testing.T) {
	e := newMerkleEnv(t)
	commit := e.trees.commit
	down := true
	e.trees.commit = func(r map[string]kbfsRootCommit) (int64, []byte, error) {
		if down {
			return 0, nil, fmt.Errorf("api down")
		}
		return commit(r)
	}
	pubR := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	id := makeTLFID(t, tlf.Public)
	e.put(id.String(), []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}, pubR, 1, kbfscrypto.TLFPublicKey{})
	if err := e.trees.update(context.Background()); err == nil {
		t.Fatal("no commit error")
	}
	e.put(id.String(), []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}, pubR, 2, kbfscrypto.TLFPublicKey{})
	_ = e.trees.update(context.Background())
	if r := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC); r.SeqNo != 1 {
		t.Fatalf("built root %d over an uncommitted one", r.SeqNo)
	}
	down = false
	e.update() // commits root 1
	e.update() // builds and commits root 2
	if r := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC); r.SeqNo != 2 {
		t.Fatalf("latest root %d, want 2", r.SeqNo)
	}
}

// TestMerklePersistence: roots, nodes and commits survive a restart, and
// the next root continues the chain.
func TestMerklePersistence(t *testing.T) {
	e := newMerkleEnv(t)
	pubR := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	w := []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}
	id := makeTLFID(t, tlf.Public)
	for rev := 1; rev <= 3; rev++ {
		e.put(id.String(), w, pubR, rev, kbfscrypto.TLFPublicKey{})
		e.update()
	}
	before, _ := e.findNext(id, 1)

	mdSnap, err := e.md.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := e.trees.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(snap) {
		t.Fatal("snapshot is not JSON")
	}
	md := NewMDStore()
	if err := md.Restore(mdSnap); err != nil {
		t.Fatal(err)
	}
	restored := newMerkleTrees(md)
	if err := restored.Restore(snap); err != nil {
		t.Fatal(err)
	}
	restored.now, restored.commit, restored.teamKey = e.trees.now, e.trees.commit, e.trees.teamKey
	e.md, e.trees = md, restored
	e.conn = newMDServer(md, NewKeyHalfStore())
	e.conn.merkle = restored

	after, root := e.findNext(id, 1)
	if root == nil || !bytes.Equal(after.KbfsRoot.Root, before.KbfsRoot.Root) || after.RootSeqno != before.RootSeqno {
		t.Fatal("findNextMD changed across a restart")
	}
	prev := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
	e.update()
	if r := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC); r.SeqNo != prev.SeqNo {
		t.Fatal("a restart alone rebuilt the tree")
	}
	e.put(id.String(), w, pubR, 4, kbfscrypto.TLFPublicKey{})
	e.update()
	if r := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC); r.SeqNo != prev.SeqNo+1 || !r.PrevRoot.Eq(prev.Hash) {
		t.Fatalf("root after restart: %+v, previous %+v", r, prev)
	}
}

// TestMerkleRootPruning: old roots and the nodes only they reach go.
func TestMerkleRootPruning(t *testing.T) {
	e := newMerkleEnv(t)
	pubR := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	w := []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}
	id := makeTLFID(t, tlf.Public)
	var first kbfsmd.MerkleRoot
	for rev := 1; rev <= merkleRootsKept+2; rev++ {
		e.put(id.String(), w, pubR, rev, kbfscrypto.TLFPublicKey{})
		e.update()
		if rev == 1 {
			first = e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
		}
	}
	if _, err := e.conn.GetMerkleNode(context.Background(), hex.EncodeToString(first.Hash)); err == nil {
		t.Fatal("pruned root's node still served")
	}
	r := e.latest(keybase1.MerkleTreeID_KBFS_PUBLIC)
	if _, err := e.conn.GetMerkleNode(context.Background(), hex.EncodeToString(r.Hash)); err != nil {
		t.Fatal(err)
	}
	if res, root := e.findNext(id, 1); root == nil || len(res.MerkleNodes) == 0 {
		t.Fatal("no answer from kept roots")
	}
}

// TestAPIMerkleClient: the kbfs side of the api's /__emulator/kbfs_roots
// and team_members routes.
func TestAPIMerkleClient(t *testing.T) {
	kp, err := libkb.GenerateNaclDHKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]kbfsRootCommit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__emulator/kbfs_roots":
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"status":"ok","seqno":42,"hash_meta":"` + hex.EncodeToString(mainHashMeta(42)) + `"}`))
		case "/__emulator/team_members":
			_, _ = w.Write([]byte(`{"status":"ok","ptk_encryption_kid":"` + kp.GetKID().String() + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	api := apiMerkleClient{base: srv.URL + "/__emulator", client: srv.Client()}
	seq, hm, err := api.commit(map[string]kbfsRootCommit{"private": {Root: "abcd", Version: 7}})
	if err != nil || seq != 42 || !bytes.Equal(hm, mainHashMeta(42)) || got["private"].Root != "abcd" || got["private"].Version != 7 {
		t.Fatalf("commit: %d %x %v %+v", seq, hm, err, got)
	}
	key, err := api.teamKey("0123456789abcdef0123456789abcd24")
	if err != nil || key != kbfscrypto.MakeTLFPublicKey(kp.Public) {
		t.Fatalf("team key: %v", err)
	}
}

// TestFindNextMDDeepTree: past 512 folders the tree splits, and the path
// findNextMD returns walks the inner nodes down to the folder's leaf.
func TestFindNextMDDeepTree(t *testing.T) {
	e := newMerkleEnv(t)
	pubR := []keybase1.UserOrTeamID{keybase1.PublicUID.AsUserOrTeam()}
	w := []keybase1.UserOrTeamID{e.alice.uid.AsUserOrTeam()}
	var ids []tlf.ID
	for i := 0; i < 600; i++ {
		id := makeTLFID(t, tlf.Public)
		ids = append(ids, id)
		e.put(id.String(), w, pubR, 1, kbfscrypto.TLFPublicKey{})
	}
	e.update()
	for _, id := range ids[:3] {
		e.put(id.String(), w, pubR, 2, kbfscrypto.TLFPublicKey{})
	}
	e.update()
	for _, id := range ids[:3] {
		res, root := e.findNext(id, 1)
		if root == nil || len(res.MerkleNodes) < 3 || e.publicLeaf(res).Revision != 2 {
			t.Fatalf("%s: %d nodes", id, len(res.MerkleNodes))
		}
	}
	res, _ := e.findNext(ids[500], 1)
	if e.publicLeaf(res).Revision != 1 {
		t.Fatal("unchanged folder's leaf")
	}
}
