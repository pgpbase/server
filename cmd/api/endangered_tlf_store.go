// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// EndangeredTLF is one TLF that would become unreadable if a particular
// device were revoked — the pre-revoke warning the desktop "revoke device"
// dialog shows. Mirrors the daemon-visible fields of keybase1.TLF
// (protocol/keybase1/rekey.go), same shape problem_sets uses.
type EndangeredTLF struct {
	ID        string
	Name      string
	IsPrivate bool
}

// EndangeredTLFStore maps a target device id → the TLFs that would lose their
// last keying device if that device were revoked. Backs the
// kbfs/unkeyed_tlfs_from_pair endpoint, which the daemon's
// RekeyHandler2.GetRevokeWarning hits to populate the revoke-confirmation
// dialog. The emulator has no TLF key-coverage computation, so the harness
// seeds endangered TLFs via /__emulator/seed_endangered_tlf, keyed by the
// device being revoked (the self/acting device doesn't change which TLFs are
// endangered — that's a property of the target device's key coverage).
//
// Package singleton, reset-wired through resetAuxiliaryStores. Not persisted.
type EndangeredTLFStore struct {
	mu       sync.RWMutex
	byDevice map[string][]EndangeredTLF
}

func newEndangeredTLFStore() *EndangeredTLFStore {
	return &EndangeredTLFStore{byDevice: map[string][]EndangeredTLF{}}
}

// Add records an endangered TLF for the target device. Empty device id is a
// no-op. Re-adding the same (device, tlf id) overwrites in place.
func (s *EndangeredTLFStore) Add(targetDeviceID string, tlf EndangeredTLF) {
	if targetDeviceID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.byDevice[targetDeviceID]
	for i := range cur {
		if cur[i].ID == tlf.ID {
			cur[i] = tlf
			return
		}
	}
	s.byDevice[targetDeviceID] = append(cur, tlf)
}

// Get returns a copy of the endangered TLFs for the target device, in
// insertion order. Empty slice when the device has none (a safe revoke).
func (s *EndangeredTLFStore) Get(targetDeviceID string) []EndangeredTLF {
	if targetDeviceID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.byDevice[targetDeviceID]
	if len(src) == 0 {
		return nil
	}
	out := make([]EndangeredTLF, len(src))
	copy(out, src)
	return out
}

// endangeredTLFs is the package-level singleton. Reset by resetAuxiliaryStores.
var endangeredTLFs = newEndangeredTLFStore()
