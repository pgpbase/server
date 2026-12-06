// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// storedPrivKey is one user's PGP key pair as the website's keygen flow
// uploaded it: the armored (passphrase-encrypted) private key plus the armored
// public key. The server never sees the passphrase or the plaintext key — the
// private block is encrypted client-side before key/add.
type storedPrivKey struct {
	armored     string // armored PGP PRIVATE KEY BLOCK (passphrase-encrypted)
	publicKey   string // armored PGP PUBLIC KEY BLOCK
	kid         string // 70-hex PGP KID the client computed for this key
	fingerprint string // 40-hex OpenPGP fingerprint (spaces stripped)
}

// PrivateKeyStore holds the per-user PGP key pair the website's in-browser
// keygen posts to key/add. It exists so the later "sign a statement with your
// existing key" flows (identity proofs → sig/post, revocation → sig/revoke) can
// fetch the encrypted private block back via key/fetch_private_pgp, decrypt it
// in the browser with the user's passphrase, and sign — mirroring how real
// keybase.io hands the signer modal a `private_key_encrypted` blob.
//
// Fidelity: real keybase stores a P3SKB (triplesec) blob; we store the armored
// OpenPGP encrypted private key the keygen already produced. Functionally
// equivalent (passphrase-protected, server-opaque), wire-format approximated —
// consistent with the documented PGP-keygen posture.
//
// Package singleton, reset-wired through resetAuxiliaryStores. Not persisted:
// the key re-uploads on the next keygen, and these blobs don't belong in the
// JSON snapshots (matching the avatar/subscription stores).
type PrivateKeyStore struct {
	mu    sync.RWMutex
	byUID map[string]storedPrivKey
}

func newPrivateKeyStore() *PrivateKeyStore {
	return &PrivateKeyStore{byUID: map[string]storedPrivKey{}}
}

// Set records the armored private/public key pair for a user. The public block
// is optional (older flows may omit it). Empty uid is ignored.
func (s *PrivateKeyStore) Set(uid, armoredPriv, armoredPub string) {
	if uid == "" || armoredPriv == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserve any previously-recorded kid/fingerprint (SetPGP may have run first).
	prev := s.byUID[uid]
	s.byUID[uid] = storedPrivKey{armored: armoredPriv, publicKey: armoredPub, kid: prev.kid, fingerprint: prev.fingerprint}
}

// SetPGP records a user's PGP key with its kid + fingerprint, so user/lookup can
// surface public_keys.primary (kid, key_fingerprint, bundle) — the data the
// profile page's "click the fingerprint to view the public key" affordance
// (link-show-public / data-kid) needs. Unlike Set it does NOT require a private
// block: the public-only import flow (enter_public) has no private key to host
// but the public key + fingerprint should still show on the profile. Empty uid
// or empty public block is ignored.
func (s *PrivateKeyStore) SetPGP(uid, armoredPriv, armoredPub, kid, fingerprint string) {
	if uid == "" || armoredPub == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.byUID[uid]
	if armoredPriv == "" {
		armoredPriv = prev.armored // keep an existing hosted private block
	}
	s.byUID[uid] = storedPrivKey{armored: armoredPriv, publicKey: armoredPub, kid: kid, fingerprint: fingerprint}
}

// Public returns a user's armored PGP public key plus its kid + fingerprint, and
// whether a public key is on record. Used by publicKeysFor to build
// public_keys.primary and by the website's /<user>/pgp_keys.asc route.
func (s *PrivateKeyStore) Public(uid string) (bundle, kid, fingerprint string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, present := s.byUID[uid]
	if !present || k.publicKey == "" {
		return "", "", "", false
	}
	return k.publicKey, k.kid, k.fingerprint, true
}

// Get returns the stored pair for a user and whether one exists.
func (s *PrivateKeyStore) Get(uid string) (storedPrivKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.byUID[uid]
	return k, ok
}

// DeletePrivate drops only the encrypted private block (key/delete_private —
// "stop hosting my private key"), keeping the public key on record. After this
// the user can no longer sign in-browser but their public key is unaffected.
func (s *PrivateKeyStore) DeletePrivate(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.byUID[uid]; ok {
		k.armored = ""
		s.byUID[uid] = k
	}
}

// Delete drops the whole pair (key/delete_public — removing the PGP key).
func (s *PrivateKeyStore) Delete(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byUID, uid)
}

// privateKeys is the package-level singleton. Reset by resetAuxiliaryStores.
var privateKeys = newPrivateKeyStore()
