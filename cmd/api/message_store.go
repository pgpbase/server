// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// storedMessage is one message dropped into a recipient's inbox by the website's
// compose dialog (msg/compose → msg/post). Real keybase.io encrypts the body to
// the recipient's PGP key and emails it; the lab records it verbatim — there's
// no mail transport and the encryption is the (absent) mail server's job. The
// flow, recipient validation, and round trip are faithful; the at-rest
// encryption is approximated (stored plaintext).
type storedMessage struct {
	from  string
	body  string
	ctime int64
}

// MessageStore holds per-recipient inboxes keyed by UID. Package singleton,
// reset-wired through resetAuxiliaryStores, not persisted (matching the avatar/
// subscription/private-key stores).
type MessageStore struct {
	mu    sync.RWMutex
	byUID map[string][]storedMessage
}

func newMessageStore() *MessageStore { return &MessageStore{byUID: map[string][]storedMessage{}} }

// Append drops a message into a recipient's inbox.
func (s *MessageStore) Append(toUID, from, body string, ctime int64) {
	if toUID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byUID[toUID] = append(s.byUID[toUID], storedMessage{from: from, body: body, ctime: ctime})
}

// Get returns a copy of a recipient's inbox.
func (s *MessageStore) Get(toUID string) []storedMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	in := s.byUID[toUID]
	out := make([]storedMessage, len(in))
	copy(out, in)
	return out
}

// messages is the package-level singleton. Reset by resetAuxiliaryStores.
var messages = newMessageStore()
