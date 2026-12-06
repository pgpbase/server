// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"log"
	"sync"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// mdUpdateClient is the subset of the server->client MetadataUpdate RPC the
// broker needs. keybase1.MetadataUpdateClient satisfies it; tests use a fake.
type mdUpdateClient interface {
	MetadataUpdate(context.Context, keybase1.MetadataUpdateArg) error
}

// mdSubscriber is one connected daemon: its server->client callback plus the
// set of folder IDs it has registered for updates.
type mdSubscriber struct {
	client  mdUpdateClient
	folders map[string]bool
	// mayRead re-checks, before each push, that the connection may still
	// read the folder (mdServer.checkRead); nil: no check.
	mayRead func(folderID string) error
}

// MDBroker tracks per-connection MetadataUpdate subscribers and fans out a
// folder's new revision to every connection registered for it. This is the
// metadata-server side of KBFS v1's bidirectional RPC (the daemon registers a
// MetadataUpdateProtocol handler on the same connection; the server calls back
// MetadataUpdate when a folder changes), mirroring the chat server broker.
type MDBroker struct {
	mu          sync.Mutex
	nextID      int
	subscribers map[int]*mdSubscriber
}

func NewMDBroker() *MDBroker {
	return &MDBroker{subscribers: make(map[int]*mdSubscriber)}
}

// Register adds a connection's outgoing MetadataUpdate client and returns its
// subscriber ID. Unregister it when the connection closes.
func (b *MDBroker) Register(c mdUpdateClient) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	id := b.nextID
	b.subscribers[id] = &mdSubscriber{client: c, folders: make(map[string]bool)}
	return id
}

func (b *MDBroker) Unregister(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.subscribers, id)
}

// Subscribe records that subscriber id wants updates for folderID (the real TLF
// ID). Idempotent.
func (b *MDBroker) Subscribe(id int, folderID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.subscribers[id]; s != nil {
		s.folders[folderID] = true
	}
}

// SetReadCheck installs the access re-check Broadcast runs for subscriber id.
func (b *MDBroker) SetReadCheck(id int, mayRead func(folderID string) error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.subscribers[id]; s != nil {
		s.mayRead = mayRead
	}
}

// Broadcast pushes MetadataUpdate(folderID, revision) to every subscriber
// registered for folderID that may still read it; a subscriber that may not
// (removed from the team, ...) is unsubscribed from the folder instead.
// Best-effort: a failing callback is logged, not fatal.
func (b *MDBroker) Broadcast(folderID string, revision int64) {
	type target struct {
		id      int
		client  mdUpdateClient
		mayRead func(string) error
	}
	b.mu.Lock()
	targets := make([]target, 0)
	for id, s := range b.subscribers {
		if s.folders[folderID] {
			targets = append(targets, target{id, s.client, s.mayRead})
		}
	}
	b.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	arg := keybase1.MetadataUpdateArg{FolderID: folderID, Revision: revision}
	sent := 0
	for _, t := range targets {
		// Checked outside the lock: team roles may need the api.
		if t.mayRead != nil {
			if err := t.mayRead(folderID); err != nil {
				log.Printf("md: subscriber %d may no longer read folder %s, dropping its subscription: %v", t.id, folderID, err)
				b.mu.Lock()
				if s := b.subscribers[t.id]; s != nil {
					delete(s.folders, folderID)
				}
				b.mu.Unlock()
				continue
			}
		}
		if err := t.client.MetadataUpdate(context.Background(), arg); err != nil {
			log.Printf("md: MetadataUpdate push to a subscriber failed: %v", err)
		}
		sent++
	}
	log.Printf("md: broadcast folder=%s revision=%d → %d subscriber(s)", folderID, revision, sent)
}
