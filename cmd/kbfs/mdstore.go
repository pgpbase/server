// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// mdEntry holds the MD blocks for one folder, ordered by revision.
// Real KBFS distinguishes merged vs unmerged branches and supports lock IDs;
// for v1 we keep a simple linear list of merged blocks and one lock per folder.
type mdEntry struct {
	mu        sync.Mutex
	revisions []keybase1.MDBlock
	keyBundle keybase1.KeyBundleResponse
	lockedBy  keybase1.LockID // 0 = unlocked
	handle    []byte          // GetFolderHandle / GetLatestFolderHandle result
	// bundles holds every key bundle ever posted for the folder, keyed by
	// its bundle ID (kbfsmd.MakeTLF{Writer,Reader}KeyBundleID). MD revisions
	// reference bundles by ID and getKeyBundles must answer exactly the
	// requested ones (libkbfs/mdserver_remote.go verifies the IDs).
	bundles map[string]keybase1.KeyBundle
	// branches holds unmerged MD histories by branch ID, and deviceBranch
	// each device's (session KID's) current branch, as MDServerMemory's
	// mdDb (bid != NullBranchID) and branchDb do.
	branches     map[string]*mdBranch
	deviceBranch map[string]string
}

// mdBranch is one unmerged history: revisions Initial, Initial+1, ...
type mdBranch struct {
	Initial int64              `json:"initial"`
	Blocks  []keybase1.MDBlock `json:"blocks"`
}

// MDStore is the in-memory metadata backing store for the emulator.
type MDStore struct {
	mu      sync.RWMutex
	folders map[string]*mdEntry
}

func NewMDStore() *MDStore {
	return &MDStore{folders: make(map[string]*mdEntry)}
}

func (s *MDStore) folder(folderID string) *mdEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.folders[folderID]
	if !ok {
		e = &mdEntry{}
		s.folders[folderID] = e
	}
	return e
}

func (s *MDStore) Put(folderID string, block keybase1.MDBlock, writer, reader keybase1.KeyBundle) {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.revisions = append(e.revisions, block)
	if writer.Bundle != nil {
		e.keyBundle.WriterBundle = writer
	}
	if reader.Bundle != nil {
		e.keyBundle.ReaderBundle = reader
	}
}

// PutChecked stores block as the next MD of folderID, as MDServerMemory.Put
// does: on the merged history when bid is "", else on branch bid. check
// sees the MD the new one must succeed (nil for a folder's first MD) and
// may refuse the put; it runs under the folder's lock, so two puts racing
// for the same revision cannot both pass. An unmerged MD that starts a
// branch succeeds merged revision rev-1 (errNoBranchBase if there is none),
// and the branch becomes device's current one. merged is the merged
// revision count afterwards.
func (s *MDStore) PutChecked(folderID, bid, device string, rev int64, block keybase1.MDBlock, writer, reader keybase1.KeyBundle, check func(head *keybase1.MDBlock) error) (merged int, err error) {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	var head *keybase1.MDBlock
	var br *mdBranch
	newBranch := false
	if bid == "" {
		if n := len(e.revisions); n > 0 {
			head = &e.revisions[n-1]
		}
	} else {
		br = e.branches[bid]
		if br != nil && len(br.Blocks) > 0 {
			head = &br.Blocks[len(br.Blocks)-1]
		} else {
			if rev < 2 || int64(len(e.revisions)) < rev-1 {
				return len(e.revisions), errNoBranchBase
			}
			head = &e.revisions[rev-2]
			newBranch = true
		}
	}
	if err := check(head); err != nil {
		return len(e.revisions), err
	}
	if bid == "" {
		e.revisions = append(e.revisions, block)
	} else {
		if br == nil {
			br = &mdBranch{Initial: rev}
			if e.branches == nil {
				e.branches = map[string]*mdBranch{}
			}
			e.branches[bid] = br
		}
		br.Blocks = append(br.Blocks, block)
		if newBranch {
			if e.deviceBranch == nil {
				e.deviceBranch = map[string]string{}
			}
			e.deviceBranch[device] = bid
		}
	}
	if writer.Bundle != nil {
		e.keyBundle.WriterBundle = writer
	}
	if reader.Bundle != nil {
		e.keyBundle.ReaderBundle = reader
	}
	return len(e.revisions), nil
}

var errNoBranchBase = errors.New("no merged revision for the branch to start from")

// DeviceBranch is device's current branch of folderID ("" for none).
func (s *MDStore) DeviceBranch(folderID, device string) string {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.deviceBranch[device]
}

// PruneDeviceBranch forgets that bid is device's current branch. Like
// MDServerMemory.PruneBranch it keeps the branch's history. It reports
// whether bid was device's branch.
func (s *MDStore) PruneDeviceBranch(folderID, device, bid string) bool {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if bid == "" || e.deviceBranch[device] != bid {
		return false
	}
	delete(e.deviceBranch, device)
	return true
}

// BranchRange is Range over branch bid's unmerged history.
func (s *MDStore) BranchRange(folderID, bid string, startRev, stopRev int64) []keybase1.MDBlock {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	br := e.branches[bid]
	if br == nil || len(br.Blocks) == 0 {
		return nil
	}
	if startRev == 0 && stopRev == 0 {
		return []keybase1.MDBlock{br.Blocks[len(br.Blocks)-1]}
	}
	last := br.Initial + int64(len(br.Blocks)) - 1
	lo, hi := startRev, stopRev
	if lo < br.Initial {
		lo = br.Initial
	}
	if hi < 1 || last < hi {
		hi = last
	}
	if lo > hi {
		return nil
	}
	return append([]keybase1.MDBlock(nil), br.Blocks[lo-br.Initial:hi-br.Initial+1]...)
}

// Range returns the MDBlocks for folderID in the inclusive revision interval
// [startRev, stopRev]. Use 0 for either endpoint to mean "unbounded on that
// side"; if both are 0 the latest block alone is returned.
func (s *MDStore) Range(folderID string, startRev, stopRev int64) []keybase1.MDBlock {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.revisions) == 0 {
		return nil
	}
	if startRev == 0 && stopRev == 0 {
		return []keybase1.MDBlock{e.revisions[len(e.revisions)-1]}
	}
	lo, hi := startRev, stopRev
	if lo < 1 {
		lo = 1
	}
	if hi < 1 || int64(len(e.revisions)) < hi {
		hi = int64(len(e.revisions))
	}
	if lo > hi {
		return nil
	}
	return append([]keybase1.MDBlock(nil), e.revisions[lo-1:hi]...)
}

// Head returns the folder's latest MD block and its revision count (0 and
// false when the folder has no revisions). Unlike Range it does not create
// an entry for an unknown folder.
func (s *MDStore) Head(folderID string) (keybase1.MDBlock, int, bool) {
	s.mu.RLock()
	e, ok := s.folders[folderID]
	s.mu.RUnlock()
	if !ok {
		return keybase1.MDBlock{}, 0, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.revisions) == 0 {
		return keybase1.MDBlock{}, 0, false
	}
	return e.revisions[len(e.revisions)-1], len(e.revisions), true
}

// HandleIfKnown is Handle without creating an entry for an unknown folder.
func (s *MDStore) HandleIfKnown(folderID string) []byte {
	s.mu.RLock()
	e, ok := s.folders[folderID]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]byte(nil), e.handle...)
}

func (s *MDStore) KeyBundle(folderID string) keybase1.KeyBundleResponse {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.keyBundle
}

func (s *MDStore) Lock(folderID string, id keybase1.LockID) bool {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lockedBy != 0 && e.lockedBy != id {
		return false
	}
	e.lockedBy = id
	return true
}

func (s *MDStore) Unlock(folderID string, id keybase1.LockID) {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lockedBy == id {
		e.lockedBy = 0
	}
}

func (s *MDStore) SetHandle(folderID string, handle []byte) {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handle = append([]byte(nil), handle...)
}

func (s *MDStore) Handle(folderID string) []byte {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]byte(nil), e.handle...)
}

func (s *MDStore) FolderCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.folders)
}

// On-disk shape for JSON snapshots.
type mdSnapshotEntry struct {
	FolderID  string                        `json:"folderID"`
	Revisions []keybase1.MDBlock            `json:"revisions"`
	KeyBundle keybase1.KeyBundleResponse    `json:"keyBundle"`
	LockedBy  keybase1.LockID               `json:"lockedBy"`
	Handle    []byte                        `json:"handle,omitempty"`
	Bundles   map[string]keybase1.KeyBundle `json:"bundles,omitempty"`
	Branches  map[string]*mdBranch          `json:"branches,omitempty"`
	DevBranch map[string]string             `json:"deviceBranch,omitempty"`
}

// Snapshot serializes the entire MD store as JSON.
func (s *MDStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]mdSnapshotEntry, 0, len(s.folders))
	for id, e := range s.folders {
		e.mu.Lock()
		out = append(out, mdSnapshotEntry{
			FolderID: id, Revisions: e.revisions,
			KeyBundle: e.keyBundle, LockedBy: e.lockedBy, Handle: e.handle,
			Bundles: e.bundles, Branches: copyBranches(e.branches), DevBranch: copyStrings(e.deviceBranch),
		})
		e.mu.Unlock()
	}
	return json.MarshalIndent(out, "", "  ")
}

// copyBranches copies the branch map so Snapshot can encode it unlocked.
func copyBranches(in map[string]*mdBranch) map[string]*mdBranch {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*mdBranch, len(in))
	for k, b := range in {
		out[k] = &mdBranch{Initial: b.Initial, Blocks: append([]keybase1.MDBlock(nil), b.Blocks...)}
	}
	return out
}

func copyStrings(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Restore replaces the MD store's contents from a JSON snapshot.
func (s *MDStore) Restore(data []byte) error {
	var snap []mdSnapshotEntry
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("mdstore snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.folders = make(map[string]*mdEntry, len(snap))
	for _, r := range snap {
		s.folders[r.FolderID] = &mdEntry{
			revisions:    r.Revisions,
			keyBundle:    r.KeyBundle,
			lockedBy:     r.LockedBy,
			handle:       r.Handle,
			bundles:      r.Bundles,
			branches:     r.Branches,
			deviceBranch: r.DevBranch,
		}
	}
	return nil
}

// FolderIDForHandle returns the TLF ID registered for a folder handle,
// calling alloc to mint and register one the first time the handle is seen.
// That is what the real mdserver does for getMetadata by handle: a brand-new
// TLF (first write to /keybase/private/alice) gets its ID from the server
// (libkbfs/md_ops.go::getForHandle), so the reply must carry a valid ID even
// when there are no revisions yet.
func (s *MDStore) FolderIDForHandle(handle []byte, alloc func() (string, error)) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.folders {
		e.mu.Lock()
		same := bytes.Equal(e.handle, handle)
		e.mu.Unlock()
		if same {
			return id, nil
		}
	}
	id, err := alloc()
	if err != nil {
		return "", err
	}
	s.folders[id] = &mdEntry{handle: append([]byte(nil), handle...)}
	return id, nil
}

// PutBundle records a posted key bundle under its ID.
func (s *MDStore) PutBundle(folderID, id string, b keybase1.KeyBundle) {
	if id == "" || b.Bundle == nil {
		return
	}
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bundles == nil {
		e.bundles = map[string]keybase1.KeyBundle{}
	}
	e.bundles[id] = b
}

// BundlesByID answers getKeyBundles: the writer and reader bundles with the
// requested IDs; an empty or unknown ID leaves that side empty.
func (s *MDStore) BundlesByID(folderID, writerID, readerID string) keybase1.KeyBundleResponse {
	e := s.folder(folderID)
	e.mu.Lock()
	defer e.mu.Unlock()
	var res keybase1.KeyBundleResponse
	if writerID != "" {
		res.WriterBundle = e.bundles[writerID]
	}
	if readerID != "" {
		res.ReaderBundle = e.bundles[readerID]
	}
	return res
}
