// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"sync"
	"time"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"

	"github.com/pgpbase/server/internal/blobstore"
)

// blockKey identifies one stored block by folder + content hash. Matches the
// natural identity used by the upstream BlockServerMemory.
type blockKey struct {
	folder string
	bidHex string
}

func key(folder string, bid keybase1.BlockIdCombo) blockKey {
	return blockKey{folder: folder, bidHex: fmt.Sprintf("%x", []byte(bid.BlockHash))}
}

// storedBlock holds one block's metadata plus, when the store has no blob
// backend, its payload. Real KBFS tracks (refNonce → context); here a ref is
// just its nonce hex. The first reference of a block carries the zero nonce
// (kbfsblock.ZeroRefNonce).
type storedBlock struct {
	blockKey string
	buf      []byte // nil when the payload lives in the blob store
	size     int
	refs     map[string]bool // refNonceHex → live
	archived map[string]bool // refNonceHex → archived
}

// zeroNonceHex is the reference a fresh PutBlock creates.
var zeroNonceHex = nonceHex(keybase1.BlockRefNonce{})

func nonceHex(n keybase1.BlockRefNonce) string { return fmt.Sprintf("%x", n[:]) }

// Store is the block backing store. Reference counts and block keys live in
// memory (saved by the JSON snapshot); payloads live in blobs when it is set,
// else inline. Thread-safe.
type Store struct {
	mu     sync.RWMutex
	blocks map[blockKey]*storedBlock
	blobs  blobstore.Store

	// stripes serialise the put/delete of one block's payload against each
	// other, so a block whose last ref is dropped while it is being put again
	// never ends up recorded without its payload.
	stripes [64]sync.Mutex
}

func NewStore() *Store {
	return &Store{blocks: make(map[blockKey]*storedBlock)}
}

// NewStoreWithBlobs keeps block payloads in blobs (nil = inline).
func NewStoreWithBlobs(blobs blobstore.Store) *Store {
	s := NewStore()
	s.blobs = blobs
	return s
}

func (s *Store) stripe(k blockKey) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(k.folder))
	h.Write([]byte(k.bidHex))
	return &s.stripes[h.Sum32()%uint32(len(s.stripes))]
}

// blobKey is where a block's payload lives: blocks/<folder>/<id>.
func blobKey(k blockKey) (string, error) {
	bk := "blocks/" + k.folder + "/" + k.bidHex
	if !blobstore.ValidKey(bk) {
		return "", fmt.Errorf("unusable folder or block id for storage")
	}
	return bk, nil
}

func blobCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// Put stores a block under reference nonce (zero for a fresh PutBlock). A
// block that is already stored only gains the reference.
func (s *Store) Put(folder string, bid keybase1.BlockIdCombo, blockKey string, nonce keybase1.BlockRefNonce, buf []byte) error {
	k := key(folder, bid)
	st := s.stripe(k)
	st.Lock()
	defer st.Unlock()

	s.mu.Lock()
	if existing, ok := s.blocks[k]; ok {
		existing.refs[nonceHex(nonce)] = true
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	b := &storedBlock{
		blockKey: blockKey,
		size:     len(buf),
		refs:     map[string]bool{nonceHex(nonce): true},
		archived: map[string]bool{},
	}
	if s.blobs == nil {
		b.buf = append([]byte{}, buf...)
	} else {
		bk, err := blobKey(k)
		if err != nil {
			return err
		}
		ctx, cancel := blobCtx()
		defer cancel()
		if err := s.blobs.Put(ctx, bk, buf); err != nil {
			log.Printf("kbfs: storing block %s: %v", bk, err)
			return fmt.Errorf("block storage unavailable")
		}
	}
	s.mu.Lock()
	s.blocks[k] = b
	s.mu.Unlock()
	return nil
}

func status(b *storedBlock) keybase1.BlockStatus {
	if len(b.refs) == 0 && len(b.archived) > 0 {
		return keybase1.BlockStatus_ARCHIVED
	}
	return keybase1.BlockStatus_LIVE
}

// Get returns the block data + key + status. ok is false when the block is
// unknown; err is set when it is known but its payload cannot be read.
func (s *Store) Get(folder string, bid keybase1.BlockIdCombo) (res keybase1.GetBlockRes, ok bool, err error) {
	k := key(folder, bid)
	s.mu.RLock()
	b, ok := s.blocks[k]
	if ok {
		res = keybase1.GetBlockRes{BlockKey: b.blockKey, Size: b.size, Status: status(b)}
		if b.buf != nil {
			res.Buf = append([]byte{}, b.buf...)
		}
	}
	inline := ok && b.buf != nil
	s.mu.RUnlock()
	if !ok || inline {
		return res, ok, nil
	}
	if s.blobs == nil {
		return res, true, fmt.Errorf("block payload is in an external blob store, but -blob-store is not set")
	}
	bk, err := blobKey(k)
	if err != nil {
		return res, true, err
	}
	ctx, cancel := blobCtx()
	defer cancel()
	data, err := s.blobs.Get(ctx, bk)
	if errors.Is(err, blobstore.ErrNotFound) {
		// Deleted between the lookup and the read, or lost by the backend.
		log.Printf("kbfs: block %s is recorded but its payload is missing", bk)
		return keybase1.GetBlockRes{}, false, nil
	}
	if err != nil {
		log.Printf("kbfs: reading block %s: %v", bk, err)
		return res, true, fmt.Errorf("block storage unavailable")
	}
	res.Buf = data
	return res, true, nil
}

// Sizes returns the encoded size + status for a batch of block IDs.
func (s *Store) Sizes(folder string, bids []keybase1.BlockIdCombo) ([]int, []keybase1.BlockStatus) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sizes := make([]int, len(bids))
	statuses := make([]keybase1.BlockStatus, len(bids))
	for i, bid := range bids {
		b, ok := s.blocks[key(folder, bid)]
		if !ok {
			sizes[i] = 0
			statuses[i] = keybase1.BlockStatus_UNKNOWN
			continue
		}
		sizes[i] = b.size
		if len(b.refs) > 0 {
			statuses[i] = keybase1.BlockStatus_LIVE
		} else {
			statuses[i] = keybase1.BlockStatus_ARCHIVED
		}
	}
	return sizes, statuses
}

// AddRef adds an additional reference to an existing block.
func (s *Store) AddRef(folder string, ref keybase1.BlockReference) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blocks[key(folder, ref.Bid)]
	if !ok {
		return fmt.Errorf("block not found")
	}
	b.refs[nonceHex(ref.Nonce)] = true
	return nil
}

// DelRef removes a reference, live or archived, and returns the live count
// left. A block with no references left is deleted, payload included, as the
// real block server does.
func (s *Store) DelRef(folder string, ref keybase1.BlockReference) int {
	k := key(folder, ref.Bid)
	st := s.stripe(k)
	st.Lock()
	defer st.Unlock()

	s.mu.Lock()
	b, ok := s.blocks[k]
	if !ok {
		s.mu.Unlock()
		return 0
	}
	n := nonceHex(ref.Nonce)
	delete(b.refs, n)
	delete(b.archived, n)
	live := len(b.refs)
	gone := live == 0 && len(b.archived) == 0
	if gone {
		delete(s.blocks, k)
	}
	s.mu.Unlock()

	if gone && s.blobs != nil && b.buf == nil {
		if bk, err := blobKey(k); err == nil {
			ctx, cancel := blobCtx()
			defer cancel()
			if err := s.blobs.Delete(ctx, bk); err != nil {
				log.Printf("kbfs: deleting block %s: %v (left as an orphan)", bk, err)
			}
		}
	}
	return live
}

// ArchiveRef marks a reference archived.
func (s *Store) ArchiveRef(folder string, ref keybase1.BlockReference) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blocks[key(folder, ref.Bid)]
	if !ok {
		return
	}
	n := nonceHex(ref.Nonce)
	delete(b.refs, n)
	b.archived[n] = true
}

// RefCount returns the number of references to a block matching the requested
// status: a LIVE (or UNKNOWN) query counts live refs, an ARCHIVED query counts
// archived refs. Returns 0 when the block is absent. Read-only — used by the
// block server's GetReferenceCount so a daemon auditing/GCing references sees
// real counts (e.g. 0 once the last live ref is deleted) instead of a sentinel.
func (s *Store) RefCount(folder string, bid keybase1.BlockIdCombo, status keybase1.BlockStatus) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.blocks[key(folder, bid)]
	if !ok {
		return 0
	}
	if status == keybase1.BlockStatus_ARCHIVED {
		return len(b.archived)
	}
	return len(b.refs)
}

// LiveBytes returns the total size in bytes of every block that still has at
// least one live reference. Used by the block server's quota endpoints to
// report real usage instead of a hardcoded 0 — the value is non-zero once any
// KBFS write lands. NOTE: the emulator does not partition usage by charged-to
// user/team (blocks are keyed by folder+id, with no owner map), so this is the
// whole store's live footprint rather than a per-principal figure — acceptable
// for a single-tenant test environment, and well under the generous limit.
func (s *Store) LiveBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total int64
	for _, b := range s.blocks {
		if len(b.refs) > 0 {
			total += int64(b.size)
		}
	}
	return total
}

// Count returns the total number of distinct blocks held.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.blocks)
}

// On-disk shape for JSON snapshots. Flat list of records since blockKey
// is a struct and can't be a JSON object key directly. Buf is only present
// for blocks kept inline (no blob store).
type blockSnapshot struct {
	Folder   string          `json:"folder"`
	BidHex   string          `json:"bidHex"`
	BlockKey string          `json:"blockKey"`
	Buf      []byte          `json:"buf,omitempty"`
	Size     *int            `json:"size,omitempty"`
	Refs     map[string]bool `json:"refs"`
	Archived map[string]bool `json:"archived"`
}

// Snapshot serializes the entire store as JSON.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]blockSnapshot, 0, len(s.blocks))
	for k, b := range s.blocks {
		size := b.size
		out = append(out, blockSnapshot{
			Folder: k.folder, BidHex: k.bidHex, BlockKey: b.blockKey,
			Buf: b.buf, Size: &size, Refs: b.refs, Archived: b.archived,
		})
	}
	return json.MarshalIndent(out, "", "  ")
}

// Restore replaces the store's contents from a JSON snapshot produced by
// Snapshot. Pre-existing entries are dropped. With a blob store, inline
// payloads from an older snapshot are moved into it (one that fails to move
// stays inline). Without one, a snapshot that refers to external payloads is
// refused, so the process doesn't start and overwrite it.
func (s *Store) Restore(data []byte) error {
	var snap []blockSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("blockstore snapshot: %w", err)
	}
	blocks := make(map[blockKey]*storedBlock, len(snap))
	moved, external := 0, 0
	for _, r := range snap {
		k := blockKey{folder: r.Folder, bidHex: r.BidHex}
		b := &storedBlock{blockKey: r.BlockKey, buf: r.Buf, refs: r.Refs, archived: r.Archived}
		if r.Size != nil {
			b.size = *r.Size
		} else {
			b.size = len(r.Buf)
		}
		if b.buf == nil && r.Size == nil {
			b.buf = []byte{} // legacy record of an empty block
		}
		if b.refs == nil {
			b.refs = map[string]bool{}
		}
		if b.archived == nil {
			b.archived = map[string]bool{}
		}
		// Snapshots before the zero-nonce fix keyed a fresh put's ref as "".
		if b.refs[""] {
			delete(b.refs, "")
			b.refs[zeroNonceHex] = true
		}
		if b.buf == nil {
			external++
		} else if s.blobs != nil {
			if bk, err := blobKey(k); err == nil {
				ctx, cancel := blobCtx()
				err = s.blobs.Put(ctx, bk, b.buf)
				cancel()
				if err == nil {
					b.buf = nil
					moved++
				} else {
					log.Printf("kbfs: moving block %s to %s: %v (kept inline)", bk, s.blobs, err)
				}
			}
		}
		blocks[k] = b
	}
	if external > 0 && s.blobs == nil {
		return fmt.Errorf("blockstore snapshot: %d blocks are stored in an external blob store; start with the same -blob-store", external)
	}
	if moved > 0 {
		log.Printf("kbfs: moved %d inline blocks to %s", moved, s.blobs)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocks = blocks
	return nil
}
