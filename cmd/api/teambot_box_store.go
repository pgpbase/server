// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"fmt"
	"sync"
)

// TeambotBoxRecord is the boxed teambot key the daemon's BotKeyer fetches
// (teambot/bot_keyer.go::remoteFetch): an opaque box ciphertext + sig. The
// emulator does no crypto — the daemon boxes/signs the teambot key for the
// bot's userEK, and here we store + serve the result verbatim (seeded).
type TeambotBoxRecord struct {
	Box string `json:"box"`
	Sig string `json:"sig"`
}

// TeambotBoxStore maps (team_id, application, generation) → a boxed teambot
// key, backing the teambot/box endpoint. A restricted-bot member fetches its
// per-team encryption key here on each team load; the daemon decodes
// TeambotKeyBoxedResponse {result: {box, sig}} and retries while result is
// null. The emulator has no bot-key minting, so the harness seeds boxes via
// /__emulator/seed_teambot_box.
//
// Package singleton, reset-wired through resetAuxiliaryStores. Not persisted
// — seed-only test fixtures, like the other auxiliary stores.
type TeambotBoxStore struct {
	mu    sync.RWMutex
	boxes map[string]TeambotBoxRecord
}

func newTeambotBoxStore() *TeambotBoxStore {
	return &TeambotBoxStore{boxes: map[string]TeambotBoxRecord{}}
}

func teambotBoxKey(teamID string, app, generation int) string {
	return fmt.Sprintf("%s|%d|%d", teamID, app, generation)
}

// Set registers (or overwrites) the boxed key for (team_id, application,
// generation). Empty team_id is a no-op.
func (s *TeambotBoxStore) Set(teamID string, app, generation int, rec TeambotBoxRecord) {
	if teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.boxes[teambotBoxKey(teamID, app, generation)] = rec
}

// Get returns the boxed key for (team_id, application, generation) and
// whether one was registered. A miss → the handler emits {result: null},
// which the daemon's BotKeyer retries on.
func (s *TeambotBoxStore) Get(teamID string, app, generation int) (TeambotBoxRecord, bool) {
	if teamID == "" {
		return TeambotBoxRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.boxes[teambotBoxKey(teamID, app, generation)]
	return rec, ok
}

// teambotBoxes is the package-level singleton. Reset by resetAuxiliaryStores.
var teambotBoxes = newTeambotBoxStore()
