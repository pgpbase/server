// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// SpecialKeyStore maps a KID to its armored PGP public-key block, backing
// the daemon's key/special endpoint. Real keybase.io blesses a handful of
// "special" keys (the verify-bot key, root signing keys for keybase-managed
// proofs) and serves their armored bundles here so libkb's SpecialKeyRing.
// Load can verify proofs without shipping the keys in the client. The
// emulator has no such registry, so the integration harness seeds whatever
// KIDs it wants to exercise via /__emulator/seed_special_key.
//
// Package singleton, reset-wired through resetAuxiliaryStores, matching the
// other auxiliary stores in auxiliary_handlers.go (botTokens, phoneNumbers,
// …). Intentionally NOT persisted: these are seed-only test fixtures, not
// daemon-driven durable state, so a server bounce drops them — same as
// every other auxiliary singleton.
type SpecialKeyStore struct {
	mu      sync.RWMutex
	bundles map[string]string // kid -> armored PGP block
}

func newSpecialKeyStore() *SpecialKeyStore {
	return &SpecialKeyStore{bundles: map[string]string{}}
}

// Set registers (or overwrites) the armored bundle for a KID. Empty kid or
// bundle is a no-op.
func (s *SpecialKeyStore) Set(kid, bundle string) {
	if kid == "" || bundle == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundles[kid] = bundle
}

// Get returns the armored bundle for a KID and whether it was registered.
func (s *SpecialKeyStore) Get(kid string) (string, bool) {
	if kid == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bundles[kid]
	return b, ok
}

// specialKeys is the package-level singleton. Reset by resetAuxiliaryStores.
var specialKeys = newSpecialKeyStore()
