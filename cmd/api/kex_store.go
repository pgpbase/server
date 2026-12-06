// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"sync"
	"time"
)

// kexEnvelope is one message posted to the kex2 mailbox. Real Keybase tracks
// per-(sender, seqno) so the server can reject duplicate seqnos; the emulator
// uses an append-only log.
type kexEnvelope struct {
	Sender string
	Seqno  int
	Msg    []byte
}

// kexMailbox holds the messages for one kex session, plus a condition var
// used to wake long-poll waiters when a new message arrives.
type kexMailbox struct {
	mu       sync.Mutex
	cond     *sync.Cond
	messages []kexEnvelope
}

func newKexMailbox() *kexMailbox {
	m := &kexMailbox{}
	m.cond = sync.NewCond(&m.mu)
	return m
}

// KexStore is the emulator's in-memory kex2 mailbox, keyed by session ID hex.
// Sessions never expire here; real Keybase TTLs them after a few minutes.
type KexStore struct {
	mu       sync.Mutex
	sessions map[string]*kexMailbox
}

func NewKexStore() *KexStore {
	return &KexStore{sessions: make(map[string]*kexMailbox)}
}

func (s *KexStore) session(sessID string) *kexMailbox {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.sessions[sessID]
	if !ok {
		m = newKexMailbox()
		s.sessions[sessID] = m
	}
	return m
}

// Post appends one message to the session's mailbox and wakes any waiters.
func (s *KexStore) Post(sessID, sender string, seqno int, msg []byte) {
	m := s.session(sessID)
	m.mu.Lock()
	m.messages = append(m.messages, kexEnvelope{Sender: sender, Seqno: seqno, Msg: append([]byte(nil), msg...)})
	m.cond.Broadcast()
	m.mu.Unlock()
}

// Receive returns every message in the session's mailbox addressed to a
// device other than the receiver, with seqno > low. If no such message is
// available it blocks up to `poll` for one to arrive. Returns an empty slice
// on timeout — the upstream client interprets that as "keep polling".
func (s *KexStore) Receive(sessID, receiver string, low int, poll time.Duration) []kexEnvelope {
	m := s.session(sessID)
	deadline := time.Now().Add(poll)

	m.mu.Lock()
	defer m.mu.Unlock()

	// Async wake on poll deadline.
	if poll > 0 {
		go func() {
			time.Sleep(poll)
			m.cond.Broadcast()
		}()
	}

	for {
		// Collect any matching messages currently in the mailbox.
		var out []kexEnvelope
		for _, msg := range m.messages {
			if msg.Sender == receiver {
				continue // skip our own messages
			}
			if msg.Seqno > low {
				out = append(out, msg)
			}
		}
		if len(out) > 0 || poll <= 0 || time.Now().After(deadline) {
			return out
		}
		m.cond.Wait()
	}
}

// SessionCount returns the number of active kex sessions.
func (s *KexStore) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
