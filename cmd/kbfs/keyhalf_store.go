// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"fmt"
	"sync"
)

// KeyHalfStore holds per-(user,device) TLF crypt-key server halves for the KBFS
// metadata key-server RPCs (putKeys / getKey / deleteKey). Real KBFS v1 folds
// the key server into the metadata server (see mdserver_remote.go's "MD server
// acting as the key server").
//
// The map key is the hex of the wire KeyHalfID — the msgpack-encoded
// TLFCryptKeyServerHalfID the daemon computes as
// HMAC(serverHalf, uid||deviceKID) and sends verbatim on getKey/deleteKey. The
// id already incorporates the user + device + half, so it's a complete lookup
// key on its own. The value is the verbatim encoded server-half bytes the
// daemon stored via putKeys, returned as-is so the daemon can decode them.
//
// Each half also records the (uid, device crypt KID) it was posted for, so
// GetKey can hand it only to that user asking for that device. Without the
// binding any authenticated account that read a folder's key bundles (which
// carry every device's ServerHalfID) could fetch any device's half, and a
// revoked device's holder could rebuild TLF keys through someone else's
// account until the next rekey.
type KeyHalfStore struct {
	mu      sync.RWMutex
	entries map[string]keyHalfEntry
}

type keyHalfEntry struct {
	half      []byte
	uid       string // "" for halves restored from a pre-binding snapshot
	deviceKID string
}

func NewKeyHalfStore() *KeyHalfStore {
	return &KeyHalfStore{entries: make(map[string]keyHalfEntry)}
}

// Put stores (or overwrites) the encoded server half under its wire-id hex,
// owned by uid's device deviceKID.
func (s *KeyHalfStore) Put(idHex string, half []byte, uid, deviceKID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[idHex] = keyHalfEntry{half: append([]byte(nil), half...), uid: uid, deviceKID: deviceKID}
}

// Get returns a copy of the stored half for idHex and its owner, or ok=false
// if absent.
func (s *KeyHalfStore) Get(idHex string) (half []byte, uid, deviceKID string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[idHex]
	if !ok {
		return nil, "", "", false
	}
	return append([]byte(nil), e.half...), e.uid, e.deviceKID, true
}

// Delete removes the half for idHex. Idempotent.
func (s *KeyHalfStore) Delete(idHex string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, idHex)
}

// Count returns the number of stored halves.
func (s *KeyHalfStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

type keyHalfSnapshotEntry struct {
	ID        string `json:"id"`
	Half      []byte `json:"half"`
	UID       string `json:"uid,omitempty"`
	DeviceKID string `json:"device_kid,omitempty"`
}

// Snapshot serializes the store as JSON for -state-dir persistence.
func (s *KeyHalfStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]keyHalfSnapshotEntry, 0, len(s.entries))
	for id, e := range s.entries {
		out = append(out, keyHalfSnapshotEntry{ID: id, Half: e.half, UID: e.uid, DeviceKID: e.deviceKID})
	}
	return json.MarshalIndent(out, "", "  ")
}

// Restore replaces the store's contents from a Snapshot.
func (s *KeyHalfStore) Restore(data []byte) error {
	var snap []keyHalfSnapshotEntry
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("keyhalfstore snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = make(map[string]keyHalfEntry, len(snap))
	for _, e := range snap {
		s.entries[e.ID] = keyHalfEntry{half: e.Half, uid: e.UID, deviceKID: e.DeviceKID}
	}
	return nil
}
