// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	"github.com/keybase/client/go/libkb"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	merkle "github.com/keybase/go-merkle-tree"
)

// KBFS merkle trees, as upstream's mdmerkle builds them and the daemon
// checks them (kbfs/libkbfs/md_ops.go checkRevisionCameBeforeMerkle,
// mdserver_remote.go FindNextMD, merkle_checker.go verifyMerkleNodes).
//
// There is one tree per keybase1.MerkleTreeID (public, private, team TLF
// IDs). A tree maps TLF ID bytes to the folder's merged head as a
// kbfsmd.MerkleLeaf {revision, hash of the signed MD, timestamp}: in the
// clear for public folders, otherwise a kbfsmd.EncryptedMerkleLeaf sealed to
// the folder's current TLF public key (MD key bundles) or, for team-keyed
// folders, to the team's latest per-team-key encryption key, with the
// ephemeral key and nonce in the root. Nodes are go-merkle-tree nodes with
// the daemon's own config (SHA512, 256 children, 512 leaves per node).
//
// A root is a msgpack kbfsmd.MerkleRoot. Each one built is committed into
// the api's signed main merkle root (body.kbfs.<tree>, POST
// /__emulator/kbfs_roots), which answers with the main seqno and hash_meta
// that carry it: FindNextMD returns those so the daemon can check the KBFS
// root against the main root (libkb VerifyMerkleRootAndKBFS).
//
// Trees are rebuilt from the folder heads every -merkle-interval when a
// folder of that type changed, and every merkleRefresh regardless, so the
// daemon's 4-day freshness window (md_ops.go maxAllowedMerkleGap) holds.

const (
	merkleRootsKept = 256 // per tree; FindNextMD past them answers "none yet"
	merkleRefresh   = 6 * time.Hour
)

var merkleTreeIDs = []keybase1.MerkleTreeID{
	keybase1.MerkleTreeID_KBFS_PUBLIC,
	keybase1.MerkleTreeID_KBFS_PRIVATE,
	keybase1.MerkleTreeID_KBFS_PRIVATETEAM,
}

// merkleConfig is the tree shape libkbfs verifyMerkleNodes walks.
func merkleConfig() merkle.Config {
	return merkle.NewConfig(merkle.SHA512Hasher{}, 256, 512, kbfsmd.MerkleLeaf{})
}

func treeForTLF(id tlf.ID) (keybase1.MerkleTreeID, bool) {
	switch id.Type() {
	case tlf.Public:
		return keybase1.MerkleTreeID_KBFS_PUBLIC, true
	case tlf.Private:
		return keybase1.MerkleTreeID_KBFS_PRIVATE, true
	case tlf.SingleTeam:
		return keybase1.MerkleTreeID_KBFS_PRIVATETEAM, true
	}
	return 0, false
}

// kbfsRoot is one built root of one tree.
type kbfsRoot struct {
	Root      []byte `json:"root"` // msgpack kbfsmd.MerkleRoot, as served
	SeqNo     int64  `json:"seqno"`
	Timestamp int64  `json:"ts"` // seconds
	Hash      []byte `json:"hash"`
	// MainSeqno/MainHashMeta name the first api main merkle root that
	// carries Root; 0 while not committed.
	MainSeqno    int64  `json:"main_seqno,omitempty"`
	MainHashMeta []byte `json:"main_hash_meta,omitempty"`
}

type kbfsTree struct {
	Roots []kbfsRoot `json:"roots"`
	// Built is each folder's merged revision count at the last build, to
	// tell whether the tree changed.
	Built map[string]int `json:"built"`
}

// kbfsRootCommit is what the api is told for one tree.
type kbfsRootCommit struct {
	Root    string `json:"root"` // hex of the encoded kbfsmd.MerkleRoot
	Version int64  `json:"version"`
}

// merkleTrees holds the three trees and their nodes.
type merkleTrees struct {
	md    *MDStore
	acl   *folderACL // decodeMD and key bundles only
	codec kbfscodec.Codec
	// teamKey is the team's latest per-team-key encryption public key; nil
	// leaves team-keyed folders out of the trees.
	teamKey func(keybase1.TeamID) (kbfscrypto.TLFPublicKey, error)
	// commit records the roots in the api's main merkle root and returns
	// that root's seqno and hash_meta; nil leaves roots uncommitted.
	commit func(map[string]kbfsRootCommit) (int64, []byte, error)
	now    func() time.Time

	buildMu sync.Mutex // one build at a time
	mu      sync.Mutex
	trees   map[keybase1.MerkleTreeID]*kbfsTree
	nodes   map[string][]byte // hex node hash -> encoded node
}

func newMerkleTrees(md *MDStore) *merkleTrees {
	return &merkleTrees{
		md: md, acl: newFolderACL(md, nil), codec: kbfscodec.NewMsgpack(), now: time.Now,
		trees: map[keybase1.MerkleTreeID]*kbfsTree{}, nodes: map[string][]byte{},
	}
}

// run builds and commits on every tick until ctx ends.
func (t *merkleTrees) run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := t.update(ctx); err != nil {
			log.Printf("md/merkle: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// update rebuilds every tree that changed (or is due for a refresh, or has
// no root yet) and commits uncommitted latest roots to the api.
func (t *merkleTrees) update(ctx context.Context) error {
	t.buildMu.Lock()
	defer t.buildMu.Unlock()
	heads := t.md.mergedHeads()
	now := t.now()
	for _, tree := range merkleTreeIDs {
		counts := map[string]int{}
		for id, h := range heads {
			if tid, err := tlf.ParseID(id); err == nil {
				if tt, ok := treeForTLF(tid); ok && tt == tree {
					counts[id] = h.count
				}
			}
		}
		t.mu.Lock()
		st := t.trees[tree]
		due := st == nil || len(st.Roots) == 0 ||
			!equalCounts(st.Built, counts) ||
			now.Sub(time.Unix(st.Roots[len(st.Roots)-1].Timestamp, 0)) >= merkleRefresh
		uncommitted := st != nil && len(st.Roots) > 0 && st.Roots[len(st.Roots)-1].MainSeqno == 0 && t.commit != nil
		t.mu.Unlock()
		if !due || uncommitted { // commit what we have before building more
			continue
		}
		if err := t.build(ctx, tree, heads, counts); err != nil {
			return fmt.Errorf("build %s tree: %w", tree, err)
		}
	}
	return t.commitPending()
}

func equalCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

type folderHead struct {
	block keybase1.MDBlock
	count int
}

// mergedHeads is every folder's merged head MD.
func (s *MDStore) mergedHeads() map[string]folderHead {
	s.mu.RLock()
	ids := make([]string, 0, len(s.folders))
	for id := range s.folders {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	out := map[string]folderHead{}
	for _, id := range ids {
		if b, n, ok := s.Head(id); ok {
			out[id] = folderHead{b, n}
		}
	}
	return out
}

// build makes the next root of tree from the folder heads named in counts.
func (t *merkleTrees) build(ctx context.Context, tree keybase1.MerkleTreeID, heads map[string]folderHead, counts map[string]int) error {
	now := t.now()
	root := kbfsmd.MerkleRoot{Version: kbfsmd.MerkleRootVersion, TreeID: tree, Timestamp: now.Unix()}
	var ePriv kbfscrypto.TLFEphemeralPrivateKey
	var nonce [24]byte
	if tree != keybase1.MerkleTreeID_KBFS_PUBLIC {
		ePub, priv, err := kbfscrypto.MakeRandomTLFEphemeralKeys()
		if err != nil {
			return err
		}
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		ePriv = priv
		root.EPubKey = &ePub
		root.Nonce = &nonce
	}
	var kvs []merkle.KeyValuePair
	for id := range counts {
		val, err := t.leafValue(id, heads[id].block, now, root.TreeID, &nonce, ePriv)
		if err != nil {
			log.Printf("md/merkle: %s left out of the %s tree: %v", id, tree, err)
			continue
		}
		tid, _ := tlf.ParseID(id)
		kvs = append(kvs, merkle.KeyValuePair{Key: merkle.Hash(tid.Bytes()), Value: val})
	}

	t.mu.Lock()
	st := t.trees[tree]
	if st == nil {
		st = &kbfsTree{}
		t.trees[tree] = st
	}
	var prev merkle.Hash
	if n := len(st.Roots); n > 0 {
		prev = st.Roots[n-1].Hash
		root.SeqNo = st.Roots[n-1].SeqNo
	}
	t.mu.Unlock()
	root.SeqNo++
	root.PrevRoot = prev

	eng := &buildEngine{prev: prev, nodes: map[string][]byte{}}
	if err := merkle.NewTree(eng, merkleConfig()).Build(ctx, merkle.NewSortedMapFromList(kvs), nil); err != nil {
		return err
	}
	root.Hash = eng.root
	enc, err := t.codec.Encode(root)
	if err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	for h, b := range eng.nodes {
		t.nodes[h] = b
	}
	st.Roots = append(st.Roots, kbfsRoot{Root: enc, SeqNo: root.SeqNo, Timestamp: root.Timestamp, Hash: root.Hash})
	st.Built = counts
	if len(st.Roots) > merkleRootsKept {
		st.Roots = append([]kbfsRoot(nil), st.Roots[len(st.Roots)-merkleRootsKept:]...)
		t.gcLocked()
	}
	log.Printf("md/merkle: %s tree root %d over %d folder(s): %x", tree, root.SeqNo, len(kvs), root.Hash[:8])
	return nil
}

// leafValue is the tree value for folder id: its encoded MerkleLeaf, or
// for non-public trees the encoded EncryptedMerkleLeaf.
func (t *merkleTrees) leafValue(id string, block keybase1.MDBlock, now time.Time, tree keybase1.MerkleTreeID, nonce *[24]byte, ePriv kbfscrypto.TLFEphemeralPrivateKey) ([]byte, error) {
	rmds, err := t.acl.decodeMD(block)
	if err != nil {
		return nil, err
	}
	h, err := kbfsmd.MakeMerkleHash(t.codec, rmds)
	if err != nil {
		return nil, err
	}
	leaf := kbfsmd.MerkleLeaf{Revision: rmds.MD.RevisionNumber(), Hash: h, Timestamp: now.Unix()}
	if tree == keybase1.MerkleTreeID_KBFS_PUBLIC {
		return t.codec.Encode(leaf)
	}
	pub, err := t.leafKey(id, rmds.MD)
	if err != nil {
		return nil, err
	}
	eLeaf, err := leaf.Encrypt(t.codec, pub, nonce, ePriv)
	if err != nil {
		return nil, err
	}
	return t.codec.Encode(eLeaf)
}

// leafKey is the key a non-public folder's leaf is sealed to, the one
// libkbfs md_ops.go decryptMerkleLeaf opens it with: the team's per-team
// key for team-keyed folders, else the folder's current TLF key pair.
func (t *merkleTrees) leafKey(id string, md kbfsmd.RootMetadata) (kbfscrypto.TLFPublicKey, error) {
	if md.TypeForKeying() == tlf.TeamKeying {
		h, err := md.MakeBareTlfHandle(nil)
		if err != nil {
			return kbfscrypto.TLFPublicKey{}, err
		}
		if len(h.Writers) != 1 || !h.Writers[0].IsTeamOrSubteam() {
			return kbfscrypto.TLFPublicKey{}, errors.New("team-keyed folder without a team writer")
		}
		if t.teamKey == nil {
			return kbfscrypto.TLFPublicKey{}, errors.New("no team keys without -api-url")
		}
		return t.teamKey(h.Writers[0].AsTeamOrBust())
	}
	extra, err := t.acl.extra(id, md, keybase1.KeyBundle{}, keybase1.KeyBundle{})
	if err != nil {
		return kbfscrypto.TLFPublicKey{}, err
	}
	return md.GetCurrentTLFPublicKey(extra)
}

// buildEngine collects the nodes of one Build.
type buildEngine struct {
	prev  merkle.Hash
	root  merkle.Hash
	nodes map[string][]byte
}

func (e *buildEngine) StoreNode(_ context.Context, h merkle.Hash, b []byte) error {
	e.nodes[hex.EncodeToString(h)] = append([]byte(nil), b...)
	return nil
}

func (e *buildEngine) CommitRoot(_ context.Context, _, curr merkle.Hash, _ merkle.TxInfo) error {
	e.root = curr
	return nil
}

func (e *buildEngine) LookupNode(_ context.Context, h merkle.Hash) ([]byte, error) {
	return e.nodes[hex.EncodeToString(h)], nil
}

func (e *buildEngine) LookupRoot(context.Context) (merkle.Hash, error) { return e.prev, nil }

// pathEngine serves stored nodes under a fixed root and records the ones a
// lookup walks, root first: the merkle nodes FindNextMD returns.
type pathEngine struct {
	root  merkle.Hash
	nodes map[string][]byte
	path  [][]byte
}

func (e *pathEngine) StoreNode(context.Context, merkle.Hash, []byte) error {
	return errors.New("read only")
}

func (e *pathEngine) CommitRoot(context.Context, merkle.Hash, merkle.Hash, merkle.TxInfo) error {
	return errors.New("read only")
}

func (e *pathEngine) LookupNode(_ context.Context, h merkle.Hash) ([]byte, error) {
	b := e.nodes[hex.EncodeToString(h)]
	if b != nil {
		e.path = append(e.path, b)
	}
	return b, nil
}

func (e *pathEngine) LookupRoot(context.Context) (merkle.Hash, error) { return e.root, nil }

// gcLocked drops nodes no kept root reaches.
func (t *merkleTrees) gcLocked() {
	keep := map[string][]byte{}
	var walk func(h merkle.Hash)
	walk = func(h merkle.Hash) {
		k := hex.EncodeToString(h)
		b, ok := t.nodes[k]
		if !ok || keep[k] != nil {
			return
		}
		keep[k] = b
		var n merkle.Node
		if t.codec.Decode(b, &n) != nil {
			return
		}
		for _, c := range n.INodes {
			if len(c) > 0 {
				walk(c)
			}
		}
	}
	for _, st := range t.trees {
		for _, r := range st.Roots {
			walk(r.Hash)
		}
	}
	t.nodes = keep
}

// commitPending sends every tree's uncommitted latest root to the api in
// one main merkle root.
func (t *merkleTrees) commitPending() error {
	if t.commit == nil {
		return nil
	}
	t.mu.Lock()
	pending := map[string]kbfsRootCommit{}
	for tree, st := range t.trees {
		if n := len(st.Roots); n > 0 && st.Roots[n-1].MainSeqno == 0 {
			r := st.Roots[n-1]
			pending[apiTreeName(tree)] = kbfsRootCommit{Root: hex.EncodeToString(r.Root), Version: r.SeqNo}
		}
	}
	t.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	seqno, hashMeta, err := t.commit(pending)
	if err != nil {
		return fmt.Errorf("commit roots to the main merkle tree: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for tree, st := range t.trees {
		c, ok := pending[apiTreeName(tree)]
		if n := len(st.Roots); ok && n > 0 && st.Roots[n-1].SeqNo == c.Version {
			st.Roots[n-1].MainSeqno = seqno
			st.Roots[n-1].MainHashMeta = hashMeta
		}
	}
	log.Printf("md/merkle: %d root(s) committed in main merkle root %d", len(pending), seqno)
	return nil
}

// apiTreeName is the main merkle root's body.kbfs key for tree
// (libkb MerkleRootPayloadUnpacked).
func apiTreeName(tree keybase1.MerkleTreeID) string {
	switch tree {
	case keybase1.MerkleTreeID_KBFS_PUBLIC:
		return "public"
	case keybase1.MerkleTreeID_KBFS_PRIVATE:
		return "private"
	}
	return "privateteam"
}

// latest is tree's newest root.
func (t *merkleTrees) latest(tree keybase1.MerkleTreeID) (kbfsRoot, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.trees[tree]
	if st == nil || len(st.Roots) == 0 {
		return kbfsRoot{}, false
	}
	return st.Roots[len(st.Roots)-1], true
}

// rootBySeqno is tree's root number seqno.
func (t *merkleTrees) rootBySeqno(tree keybase1.MerkleTreeID, seqno int64) (kbfsRoot, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.trees[tree]; st != nil {
		for _, r := range st.Roots {
			if r.SeqNo == seqno {
				return r, true
			}
		}
	}
	return kbfsRoot{}, false
}

// rootSince is tree's first root built at or after when.
func (t *merkleTrees) rootSince(tree keybase1.MerkleTreeID, when time.Time) (kbfsRoot, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.trees[tree]; st != nil {
		for _, r := range st.Roots {
			if r.Timestamp >= when.Unix() {
				return r, true
			}
		}
	}
	return kbfsRoot{}, false
}

func (t *merkleTrees) node(hash string) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.nodes[strings.ToLower(hash)]
	return b, ok
}

// findNext answers FindNextMD: K0 is the KBFS root of id's tree that main
// merkle root mainSeqno carries, and the answer is K2, the second committed
// root after it (md_ops.go checkRevisionCameBeforeMerkle explains why K2),
// with the nodes from its root down to id's leaf and the leaf value last.
// ok is false when K2 does not exist yet or id is not in it; the daemon
// then checks the latest roots' times instead.
func (t *merkleTrees) findNext(ctx context.Context, id tlf.ID, mainSeqno int64) (r kbfsRoot, nodes [][]byte, ok bool, err error) {
	tree, valid := treeForTLF(id)
	if !valid {
		return kbfsRoot{}, nil, false, fmt.Errorf("TLF %s has no merkle tree", id)
	}
	t.mu.Lock()
	var committed []kbfsRoot
	if st := t.trees[tree]; st != nil {
		for _, c := range st.Roots {
			if c.MainSeqno > 0 {
				committed = append(committed, c)
			}
		}
	}
	k0 := sort.Search(len(committed), func(i int) bool { return committed[i].MainSeqno > mainSeqno }) - 1
	if k0+2 >= len(committed) {
		t.mu.Unlock()
		return kbfsRoot{}, nil, false, nil
	}
	r = committed[k0+2]
	eng := &pathEngine{root: r.Hash, nodes: t.nodes}
	val, _, err := merkle.NewTree(eng, merkleConfig()).Find(ctx, merkle.Hash(id.Bytes()))
	t.mu.Unlock()
	if err != nil {
		return kbfsRoot{}, nil, false, err
	}
	leaf, isBytes := val.(*[]byte)
	if !isBytes || leaf == nil || len(*leaf) == 0 {
		return kbfsRoot{}, nil, false, nil
	}
	return r, append(eng.path, *leaf), true, nil
}

// On-disk shape (merkle.json).
type merkleSnapshot struct {
	Trees map[keybase1.MerkleTreeID]*kbfsTree `json:"trees"`
	Nodes map[string][]byte                   `json:"nodes"`
}

func (t *merkleTrees) Snapshot() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return json.Marshal(merkleSnapshot{Trees: t.trees, Nodes: t.nodes})
}

func (t *merkleTrees) Restore(data []byte) error {
	var s merkleSnapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("merkle snapshot: %w", err)
	}
	if s.Trees == nil {
		s.Trees = map[keybase1.MerkleTreeID]*kbfsTree{}
	}
	if s.Nodes == nil {
		s.Nodes = map[string][]byte{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.trees, t.nodes = s.Trees, s.Nodes
	return nil
}

// apiMerkleClient is the api side of the trees: committing roots (POST
// /__emulator/kbfs_roots) and team encryption keys (GET
// /__emulator/team_members, ptk_encryption_kid). Both are loopback-only
// routes of cmd/api/emulator_admin.go.
type apiMerkleClient struct {
	base   string // api URL + "/__emulator"
	client *http.Client
}

func (a apiMerkleClient) commit(roots map[string]kbfsRootCommit) (int64, []byte, error) {
	body, err := json.Marshal(roots)
	if err != nil {
		return 0, nil, err
	}
	resp, err := a.client.Post(a.base+"/kbfs_roots", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Seqno    int64  `json:"seqno"`
		HashMeta string `json:"hash_meta"`
		Error    string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, nil, fmt.Errorf("api answered %s: %w", resp.Status, err)
	}
	if resp.StatusCode != http.StatusOK || out.Seqno <= 0 {
		return 0, nil, fmt.Errorf("api answered %s: %s", resp.Status, out.Error)
	}
	hm, err := hex.DecodeString(out.HashMeta)
	if err != nil {
		return 0, nil, fmt.Errorf("api hash_meta: %w", err)
	}
	return out.Seqno, hm, nil
}

func (a apiMerkleClient) teamKey(team keybase1.TeamID) (kbfscrypto.TLFPublicKey, error) {
	resp, err := a.client.Get(a.base + "/team_members?team_id=" + url.QueryEscape(team.String()))
	if err != nil {
		return kbfscrypto.TLFPublicKey{}, err
	}
	defer resp.Body.Close()
	var out struct {
		KID string `json:"ptk_encryption_kid"`
	}
	if resp.StatusCode != http.StatusOK {
		return kbfscrypto.TLFPublicKey{}, fmt.Errorf("team %s: api answered %s", team, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return kbfscrypto.TLFPublicKey{}, err
	}
	if out.KID == "" {
		return kbfscrypto.TLFPublicKey{}, fmt.Errorf("team %s has no per-team key", team)
	}
	kp, err := libkb.ImportDHKeypairFromKID(keybase1.KIDFromString(out.KID))
	if err != nil {
		return kbfscrypto.TLFPublicKey{}, err
	}
	return kbfscrypto.MakeTLFPublicKey(kp.Public), nil
}

// Metadata RPCs over the trees.

func (m *mdServer) merkleTrees() (*merkleTrees, error) {
	if m.merkle == nil {
		return nil, kbfsmd.ServerError{Err: errors.New("no KBFS merkle trees on this server")}
	}
	return m.merkle, nil
}

func wireRoot(r kbfsRoot) keybase1.MerkleRoot {
	return keybase1.MerkleRoot{Version: kbfsmd.MerkleRootVersion, Root: r.Root}
}

func (m *mdServer) GetMerkleRoot(_ context.Context, arg keybase1.GetMerkleRootArg) (keybase1.MerkleRoot, error) {
	t, err := m.merkleTrees()
	if err != nil {
		return keybase1.MerkleRoot{}, err
	}
	r, ok := t.rootBySeqno(arg.TreeID, arg.SeqNo)
	if !ok {
		return keybase1.MerkleRoot{}, kbfsmd.ServerErrorBadRequest{Reason: fmt.Sprintf("no %s merkle root %d", arg.TreeID, arg.SeqNo)}
	}
	return wireRoot(r), nil
}

func (m *mdServer) GetMerkleRootLatest(_ context.Context, treeID keybase1.MerkleTreeID) (keybase1.MerkleRoot, error) {
	t, err := m.merkleTrees()
	if err != nil {
		return keybase1.MerkleRoot{}, err
	}
	r, ok := t.latest(treeID)
	if !ok {
		return keybase1.MerkleRoot{}, kbfsmd.ServerErrorBadRequest{Reason: fmt.Sprintf("no %s merkle root yet", treeID)}
	}
	return wireRoot(r), nil
}

func (m *mdServer) GetMerkleRootSince(_ context.Context, arg keybase1.GetMerkleRootSinceArg) (keybase1.MerkleRoot, error) {
	t, err := m.merkleTrees()
	if err != nil {
		return keybase1.MerkleRoot{}, err
	}
	r, ok := t.rootSince(arg.TreeID, arg.When.Time())
	if !ok {
		return keybase1.MerkleRoot{}, kbfsmd.ServerErrorBadRequest{Reason: fmt.Sprintf("no %s merkle root since %s", arg.TreeID, arg.When.Time())}
	}
	return wireRoot(r), nil
}

func (m *mdServer) GetMerkleNode(_ context.Context, hash string) ([]byte, error) {
	t, err := m.merkleTrees()
	if err != nil {
		return nil, err
	}
	b, ok := t.node(hash)
	if !ok {
		return nil, kbfsmd.ServerErrorBadRequest{Reason: "no merkle node " + hash}
	}
	return b, nil
}

// FindNextMD: see merkleTrees.findNext. An empty answer (no nodes) is what
// the daemon expects while the next roots are not built yet.
func (m *mdServer) FindNextMD(ctx context.Context, arg keybase1.FindNextMDArg) (keybase1.FindNextMDResponse, error) {
	if err := m.checkRead(arg.FolderID); err != nil {
		return keybase1.FindNextMDResponse{}, err
	}
	t, err := m.merkleTrees()
	if err != nil {
		return keybase1.FindNextMDResponse{}, err
	}
	id, err := tlf.ParseID(arg.FolderID)
	if err != nil {
		return keybase1.FindNextMDResponse{}, kbfsmd.ServerErrorBadRequest{Reason: err.Error()}
	}
	r, nodes, ok, err := t.findNext(ctx, id, int64(arg.Seqno))
	if err != nil {
		return keybase1.FindNextMDResponse{}, kbfsmd.ServerError{Err: err}
	}
	if !ok {
		return keybase1.FindNextMDResponse{}, nil
	}
	return keybase1.FindNextMDResponse{
		KbfsRoot:    wireRoot(r),
		MerkleNodes: nodes,
		RootSeqno:   keybase1.Seqno(r.MainSeqno),
		RootHash:    keybase1.HashMeta(r.MainHashMeta),
	}, nil
}
