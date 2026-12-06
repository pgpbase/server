// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// ProblemTLFRec is one TLF that needs rekeying, mirroring the daemon-visible
// fields of keybase1.ProblemTLF (protocol/keybase1/rekey.go): the TLF
// (id + name), a score, and the solution KIDs (devices that could rekey it).
type ProblemTLFRec struct {
	TLFID        string
	TLFName      string
	Score        int
	IsPrivate    bool
	SolutionKIDs []string
}

// userProblems is the per-user rekey problem set: the KID that initiated
// the problem plus the list of affected TLFs.
type userProblems struct {
	kid  string
	tlfs []ProblemTLFRec
}

// ProblemSetStore backs the daemon's kbfs/problem_sets endpoint. The real
// server computes a ProblemSet by walking each TLF's key generation against
// the user's active devices after a device add/revoke; the emulator has no
// rekey state machine, so the integration harness seeds problem TLFs
// directly via /__emulator/seed_problem_set. The daemon's rekeyMaster polls
// kbfs/problem_sets in the background and decodes {problem_set: ProblemSet}.
//
// Package singleton, reset-wired through resetAuxiliaryStores (matching the
// other auxiliary stores). Not persisted: seed-only test fixtures.
type ProblemSetStore struct {
	mu     sync.RWMutex
	byUser map[string]*userProblems
}

func newProblemSetStore() *ProblemSetStore {
	return &ProblemSetStore{byUser: map[string]*userProblems{}}
}

// Add records a problem TLF for the user, stamping the initiating KID.
// Re-using the same username appends another TLF (a ProblemSet can hold
// several). Empty username is a no-op.
func (s *ProblemSetStore) Add(username, kid string, tlf ProblemTLFRec) {
	if username == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	up := s.byUser[username]
	if up == nil {
		up = &userProblems{}
		s.byUser[username] = up
	}
	if kid != "" {
		up.kid = kid
	}
	up.tlfs = append(up.tlfs, tlf)
}

// Get returns the user's initiating KID and a copy of their problem TLFs.
// The bool is false when the user has no problems (the handler then emits
// an empty ProblemSet, which the daemon reads as "nothing to rekey").
func (s *ProblemSetStore) Get(username string) (string, []ProblemTLFRec, bool) {
	if username == "" {
		return "", nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	up := s.byUser[username]
	if up == nil || len(up.tlfs) == 0 {
		return "", nil, false
	}
	out := make([]ProblemTLFRec, len(up.tlfs))
	copy(out, up.tlfs)
	return up.kid, out, true
}

// Clear drops the user's problem set. Driven by POST kbfs/problem_sets with
// clear=true (the daemon also clears the gregor messages that triggered the
// poll). Idempotent.
func (s *ProblemSetStore) Clear(username string) {
	if username == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byUser, username)
}

// problemSets is the package-level singleton. Reset by resetAuxiliaryStores.
var problemSets = newProblemSetStore()
