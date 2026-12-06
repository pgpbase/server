// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	gregor1 "github.com/keybase/client/go/protocol/gregor1"
)

// GregorStore holds per-UID in-band gregor state: the items a user has (each a
// category + body + metadata), minus the ones dismissed. The daemon rebuilds
// its local gregor state by replaying Sync results and surfaces it via
// `keybase dump-push-notifications`; `keybase dismiss <category>` posts a
// Dismissal through ConsumeMessage that removes matching items here.
//
// Items are keyed per UID by their msgID hex. Dismissal removes them outright —
// the emulator doesn't model dtime tombstones, so a removed item simply stops
// appearing in Sync/State.
type GregorStore struct {
	mu sync.Mutex
	// items[uidHex][msgIDHex] = stored item
	items map[string]map[string]storedGregorItem
}

type storedGregorItem struct {
	Md   gregor1.Metadata `json:"md"`
	Item gregor1.Item     `json:"item"`
	// Key is the replacement key of a server-originated item (e.g. the
	// team ID of a team.change): a newer item with the same category and
	// key replaces it. Empty for items the daemon created.
	Key string `json:"key,omitempty"`
}

func NewGregorStore() *GregorStore {
	return &GregorStore{items: make(map[string]map[string]storedGregorItem)}
}

func uidKey(u gregor1.UID) string { return hex.EncodeToString(u) }

// Add stores (or overwrites) an item under its owning UID + msgID.
func (s *GregorStore) Add(md gregor1.Metadata, item gregor1.Item) {
	s.AddKeyed(md, item, "")
}

// AddKeyed is Add for a server-originated item with a replacement key (see
// storedGregorItem.Key).
func (s *GregorStore) AddKeyed(md gregor1.Metadata, item gregor1.Item, key string) {
	id := hex.EncodeToString(md.MsgID_)
	if id == "" {
		return
	}
	uid := uidKey(md.Uid_)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.items[uid]
	if m == nil {
		m = make(map[string]storedGregorItem)
		s.items[uid] = m
	}
	m[id] = storedGregorItem{Md: md, Item: item, Key: key}
}

// DropCategory removes uidHex's items in category. Server-originated
// notifications that daemons only dismiss locally use it so they don't pile
// up: the latest one is all a daemon needs.
func (s *GregorStore) DropCategory(uidHex string, category gregor1.Category) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, it := range s.items[uidHex] {
		if it.Item.Category_ == category {
			delete(s.items[uidHex], id)
		}
	}
}

// DropCategoryKey removes uidHex's items in category stored with key: a
// newer per-team notification (team.change for one team) replaces the older
// one for that team without touching the other teams'.
func (s *GregorStore) DropCategoryKey(uidHex string, category gregor1.Category, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, it := range s.items[uidHex] {
		if it.Item.Category_ == category && it.Key == key {
			delete(s.items[uidHex], id)
		}
	}
}

// ApplyDismissal removes items matching a Dismissal for uidHex: exact MsgIDs,
// and category ranges (the emulator dismisses the whole category, honoring
// SkipMsgIDs — it doesn't enforce the exact endTime bound, which matches how
// `keybase dismiss <category>` is used).
func (s *GregorStore) ApplyDismissal(uidHex string, d *gregor1.Dismissal) {
	if d == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.items[uidHex]
	if m == nil {
		return
	}
	for _, id := range d.MsgIDs_ {
		delete(m, hex.EncodeToString(id))
	}
	for _, r := range d.Ranges_ {
		skip := make(map[string]bool, len(r.SkipMsgIDs_))
		for _, sk := range r.SkipMsgIDs_ {
			skip[hex.EncodeToString(sk)] = true
		}
		for id, it := range m {
			if it.Item.Category_ == r.Category_ && !skip[id] {
				delete(m, id)
			}
		}
	}
}

// SyncSince returns the live items for uidHex with ctime > since, as in-band
// StateUpdate creation messages — the form the daemon replays to rebuild state.
func (s *GregorStore) SyncSince(uidHex string, since gregor1.Time) []gregor1.InBandMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []gregor1.InBandMessage
	for _, it := range s.items[uidHex] {
		if it.Md.Ctime_ <= since {
			continue
		}
		md, item := it.Md, it.Item
		out = append(out, gregor1.InBandMessage{
			StateUpdate_: &gregor1.StateUpdateMessage{Md_: md, Creation_: &item},
		})
	}
	return out
}

// State returns the live items for uidHex as a gregor1.State.
func (s *GregorStore) State(uidHex string) gregor1.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	var items []gregor1.ItemAndMetadata
	for _, it := range s.items[uidHex] {
		md, item := it.Md, it.Item
		items = append(items, gregor1.ItemAndMetadata{Md_: &md, Item_: &item})
	}
	return gregor1.State{Items_: items}
}

type gregorSnapshotEntry struct {
	UID   string             `json:"uid"`
	Items []storedGregorItem `json:"items"`
}

// Snapshot serializes the store as JSON for -state-dir persistence.
func (s *GregorStore) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]gregorSnapshotEntry, 0, len(s.items))
	for uid, m := range s.items {
		e := gregorSnapshotEntry{UID: uid}
		for _, it := range m {
			e.Items = append(e.Items, it)
		}
		out = append(out, e)
	}
	return json.MarshalIndent(out, "", "  ")
}

// Restore replaces the store from a Snapshot.
func (s *GregorStore) Restore(data []byte) error {
	var snap []gregorSnapshotEntry
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("gregorstore snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = make(map[string]map[string]storedGregorItem, len(snap))
	for _, e := range snap {
		m := make(map[string]storedGregorItem, len(e.Items))
		for _, it := range e.Items {
			m[hex.EncodeToString(it.Md.MsgID_)] = it
		}
		s.items[e.UID] = m
	}
	return nil
}
