// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// pubsubEvent is one cache-invalidation event on a feed: a per-feed monotonic
// sequence number (the daemon's cursor) and the UID whose keys changed.
type pubsubEvent struct {
	Seq int
	UID string
}

// PubsubEventBus backs the pubsub/poll long-poll endpoint. The daemon's
// auth.userKeyAPI.PollForChanges subscribes to a feed (e.g. "user.key_change")
// with a last_sync_stamp cursor and receives the events newer than it, each
// carrying a UID, plus the new high-water cursor. Real keybase.io emits these
// from server-side key mutations; the emulator has no such pipeline, so the
// harness injects events via /__emulator/seed_pubsub_event.
//
// Per-feed monotonic sequencing so two feeds advance independently. Package
// singleton, reset-wired through resetAuxiliaryStores. Not persisted.
type PubsubEventBus struct {
	mu      sync.Mutex
	feeds   map[string][]pubsubEvent
	nextSeq map[string]int
}

func newPubsubEventBus() *PubsubEventBus {
	return &PubsubEventBus{
		feeds:   map[string][]pubsubEvent{},
		nextSeq: map[string]int{},
	}
}

// Add appends an event to the feed with the next per-feed sequence number and
// returns that seq. Empty feed is a no-op (returns 0).
func (b *PubsubEventBus) Add(feed, uid string) int {
	if feed == "" {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextSeq[feed]++
	seq := b.nextSeq[feed]
	b.feeds[feed] = append(b.feeds[feed], pubsubEvent{Seq: seq, UID: uid})
	return seq
}

// Poll returns the events on the feed with Seq strictly greater than `since`,
// plus the feed's current high-water seq (what the daemon should adopt as its
// next cursor). The high-water never regresses below `since`.
func (b *PubsubEventBus) Poll(feed string, since int) ([]pubsubEvent, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	high := b.nextSeq[feed]
	if high < since {
		high = since
	}
	var out []pubsubEvent
	for _, e := range b.feeds[feed] {
		if e.Seq > since {
			out = append(out, e)
		}
	}
	return out, high
}

// pubsubBus is the package-level singleton. Reset by resetAuxiliaryStores.
var pubsubBus = newPubsubEventBus()
