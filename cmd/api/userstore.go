// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// randRead is a thin wrapper around crypto/rand.Read for the few callers
// that don't care about its error value. Convenient inside lock-holding
// helpers where bubbling the error up would mean re-acquiring the lock.
func randRead(b []byte) (int, error) { return rand.Read(b) }

// Sentinel errors returned by the email-CRUD methods. Handlers map these
// to upstream-spec status codes (SCEmailCannotDeletePrimary 716,
// SCEmailUnknown 717). Generic "no such user" stays as a plain error
// since the calling endpoint also gates on identifyCaller before we get
// here.
var (
	ErrEmailUnknown             = errors.New("email not on file")
	ErrEmailCannotDeletePrimary = errors.New("cannot delete primary email")
	ErrEmailTaken               = errors.New("email already in use by another account")
)

// User is the in-memory shape of a Keybase user record served by the emulator.
// It is intentionally minimal — just enough fields to satisfy the auth flow
// plus a Devices slice populated via /__emulator/seed_device.
type User struct {
	Username     string
	UID          string // 16-byte hex with trailing "19" suffix per Keybase UID format
	Salt         []byte // 16 random bytes
	Email        string // only set by signups; seeded users have "". The primary email is also tracked in Emails for /email/* CRUD.
	FullName     string // editable via /_/api/1.0/profile-edit-full-name.json
	Bio          string // editable via /_/api/1.0/profile-edit-bio.json
	Location     string // editable via /_/api/1.0/profile-edit-location.json
	AvatarURL    string // editable via /_/api/1.0/profile-edit-avatar.json; empty falls back to website's gravatar/default
	PWHash       string // hex-encoded pwh from signup; empty for seeded users (login accepts any when empty)
	PDPKA5KID    string // the per-passphrase EdDSA public key (KID) registered at signup. When set, /login enforces a real PDPKA5 signature over the issued login_session; empty (seeded/paperkey users) keeps login permissive.
	PPGeneration int
	EldestSeqno  int
	Devices      []*Device
	Emails       []*UserEmail       // multi-email support via /email/* endpoints; Email above is the primary projection.
	RandomPw     bool               // bot signup: true means "no real passphrase, only a paper key". Surfaces as random_pw=true in /me.basics.
	PUKBoxes     map[string]*PUKBox `json:",omitempty"` // self-chain users: daemon-posted per-user-key boxes, keyed "<generation>:<receiver_kid>"
	PUKPrevs     map[int]string     `json:",omitempty"` // self-chain users: per_user_key.prev ctext by generation (PUK roll)
	SelfChain    bool               // created by a real daemon signup: chain is exactly what the daemon posted (no server bootstrap prefix). See self_chain.go.
	Deleted      bool               // true after a successful /delete.json (libkb.DeleteAccount). Deleted users are refused by getsalt/login so a re-login fails, mirroring upstream's "account deleted" terminal state. Defaults false for every seeded/signed-up user, so this is a no-op until an account is actually deleted.
	// PassphraseVerifier is a server-side scrypt verifier of the plaintext
	// passphrase, set only for simplified-shape signups (website proxy: a
	// plaintext passphrase, no pwh). Login then needs that passphrase.
	PassphraseVerifier string
}

// UserEmail is one entry in a user's email list. Multiple emails per user
// are supported via /email/add; one is marked primary and one or more are
// verified. Visibility values follow keybase1.IdentityVisibility
// (0=private, 1=public).
type UserEmail struct {
	Email      string `json:"email"`
	IsPrimary  bool   `json:"is_primary"`
	IsVerified bool   `json:"is_verified"`
	Visibility int    `json:"visibility"`
}

// Device represents one of a user's signing+encryption key pairs. Real Keybase
// devices are introduced via signed sigchain links; the emulator side-channels
// these in via POST /__emulator/seed_device — see emulator_admin.go.
type Device struct {
	DeviceID   string // 32-hex, suffix "18" (device) or "16" (paper)
	Name       string // human label, e.g. "test-laptop"
	Type       string // "desktop" | "mobile" | "backup" (paper)
	SigningKID string // ed25519 sig key, hex (33-byte: 0x01 0x20 || 32B || 0x0a)
	EncryptKID string // curve25519 dh key, hex
	CTime      int64  // unix seconds
	Status     int    // 0 = active (matches keybase1.DeviceStatusActive)
}

// UserStore holds the emulator's in-memory user table. Keyed by lowercase
// username. Persisted via Snapshot/Restore so seeded devices survive restarts.
type UserStore struct {
	mu     sync.RWMutex
	byName map[string]*User
	byUID  map[string]*User
	// followers[targetUID] = set of UIDs that have followed targetUID. Populated
	// by handleFollow; consumed by handleUserListFollowersForDisplay. Storing
	// a set lets multiple follows from the same source remain idempotent.
	followers map[string]map[string]bool
}

func NewUserStore() *UserStore {
	return &UserStore{
		byName:    make(map[string]*User),
		byUID:     make(map[string]*User),
		followers: make(map[string]map[string]bool),
	}
}

// RecordFollow remembers that sourceUID followed targetUID. Idempotent.
func (s *UserStore) RecordFollow(sourceUID, targetUID string) {
	if sourceUID == "" || targetUID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.followers[targetUID]
	if set == nil {
		set = make(map[string]bool)
		s.followers[targetUID] = set
	}
	set[sourceUID] = true
}

// RecordUntrack clears the in-memory follow relationship from sourceUID to
// targetUID. The sigchain link (type=untrack) is still the source of truth
// for an audit; this index is the fast-read counterpart used by
// user/list_followers_for_display. No-op if the relation was never recorded.
func (s *UserStore) RecordUntrack(sourceUID, targetUID string) {
	if sourceUID == "" || targetUID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if set := s.followers[targetUID]; set != nil {
		delete(set, sourceUID)
	}
}

// FollowingCount returns how many distinct targets sourceUID has
// actively followed (track links not superseded by an untrack).
// Walks the followers map — O(users × per-target-set-size) but our
// test corpus is single-digit users so the linear scan is cheap.
// Used by handleUserCard to surface follow_summary.following,
// which the desktop "people you follow" badge depends on.
func (s *UserStore) FollowingCount(sourceUID string) int {
	if sourceUID == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, set := range s.followers {
		if set[sourceUID] {
			count++
		}
	}
	return count
}

// Followers returns the UIDs that have followed the given target, in
// arbitrary order. Returns an empty slice if no one has followed the user.
func (s *UserStore) Followers(targetUID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	set := s.followers[targetUID]
	out := make([]string, 0, len(set))
	for uid := range set {
		out = append(out, uid)
	}
	return out
}

// Following returns the UIDs that sourceUID has actively followed, in
// arbitrary order (mirror of FollowingCount; walks the followers map).
func (s *UserStore) Following(sourceUID string) []string {
	if sourceUID == "" {
		return []string{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []string{}
	for target, set := range s.followers {
		if set[sourceUID] {
			out = append(out, target)
		}
	}
	return out
}

// Seed inserts a small set of well-known test users so the emulator has
// something to return on first contact. Salt is randomized per-process; UIDs
// are stable. Devices start empty — populate via /__emulator/seed_device.
//
// UIDs follow upstream's UsernameToUID derivation: sha256(lowercase_username)
// truncated to 15 bytes, then suffix byte 0x19 (UID_SUFFIX_2_HEX). The
// upstream daemon verifies this mapping (libkb/uid.go::CheckUIDAgainstUsername),
// so we cannot use prettier round-number UIDs.
func (s *UserStore) Seed() {
	for _, u := range []struct {
		name, uid string
	}{
		{"alice", "2bd806c97f0e00af1a1fc3328fa76319"}, // sha256("alice")[:15] || 0x19
		{"bob", "81b637d8fcd2c6da6359e6963113a119"},   // sha256("bob")[:15]   || 0x19
		{"carol", "4c26d9074c27d89ede59270c0ac14b19"}, // sha256("carol")[:15] || 0x19
	} {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		s.Add(&User{
			Username:     u.name,
			UID:          u.uid,
			Salt:         salt,
			PPGeneration: 1,
			EldestSeqno:  1,
		})
	}
	// Seed a small follow graph so profiles render Following/Followers with
	// real data (otherwise every seeded user is 0/0 and falls back to the
	// "browse others" empty-state). alice⇄carol, alice→bob, bob→carol, carol→bob.
	const (
		aliceUID = "2bd806c97f0e00af1a1fc3328fa76319"
		bobUID   = "81b637d8fcd2c6da6359e6963113a119"
		carolUID = "4c26d9074c27d89ede59270c0ac14b19"
	)
	s.RecordFollow(aliceUID, bobUID)
	s.RecordFollow(aliceUID, carolUID)
	s.RecordFollow(bobUID, carolUID)
	s.RecordFollow(carolUID, aliceUID)
	s.RecordFollow(carolUID, bobUID)
}

// SeedDemoDevices gives each seeded user exactly one active device so their
// profile / devices / graph pages show real keys (a single-device account, like
// the captures). Kept out of Seed so device-seeding smoke tests keep their clean
// zero-device baseline; the production binary calls it AFTER restore (so it isn't
// clobbered by persisted state). It REPLACES each demo user's device list, so it
// also self-heals any stale/duplicate persisted demo devices. KIDs are
// deterministic (sha256-derived); format is 0x01 0x20 (sig) / 0x01 0x21 (dh) ||
// 32 bytes || 0x0a.
func (s *UserStore) SeedDemoDevices() {
	kid := func(seed, prefix string) string {
		h := sha256.Sum256([]byte(seed))
		return prefix + hex.EncodeToString(h[:]) + "0a"
	}
	for _, d := range []struct{ name, username, dtype string }{
		{"alice's laptop", "alice", "desktop"},
		{"bob's phone", "bob", "mobile"},
		{"carol's laptop", "carol", "desktop"},
	} {
		h := sha256.Sum256([]byte(d.username + "-devid"))
		s.SetDevices(d.username, []*Device{{
			DeviceID:   hex.EncodeToString(h[:15]) + "18",
			Name:       d.name,
			Type:       d.dtype,
			SigningKID: kid(d.username+"-sig", "0120"),
			EncryptKID: kid(d.username+"-enc", "0121"),
			CTime:      1673740800, // 2023-01-15, stable
			Status:     0,
		}})
	}
}

// SetDevices replaces a user's device list wholesale. No-op if the user is
// unknown. Used by SeedDemoDevices to keep the demo accounts at exactly one
// device regardless of any stale persisted state.
func (s *UserStore) SetDevices(username string, devices []*Device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.byName[username]; ok {
		u.Devices = devices
	}
}

func (s *UserStore) Add(u *User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName[u.Username] = u
	s.byUID[u.UID] = u
}

func (s *UserStore) ByUsername(name string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byName[name]
	return u, ok
}

func (s *UserStore) ByUID(uid string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byUID[uid]
	return u, ok
}

// MarkDeleted flags the user identified by uid as deleted (the terminal state
// of libkb.DeleteAccount → POST /delete.json). The record is retained rather
// than dropped so its UID stays resolvable (matching upstream, where a deleted
// account leaves a tombstone), but getsalt/login refuse it so a subsequent
// re-login fails. Returns false if no user has that uid. Idempotent.
func (s *UserStore) MarkDeleted(uid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byUID[uid]
	if !ok {
		return false
	}
	u.Deleted = true
	return true
}

// AddEmail appends an email address to a user's list. If this is the first
// email, it becomes the primary; subsequent additions land as non-primary +
// unverified. Same-user duplicate is idempotent (silent no-op); cross-user
// collision returns ErrEmailTaken so the email/add handler can surface
// upstream's SCEmailTaken (713) rather than swallowing the conflict.
func (s *UserStore) AddEmail(username, email string, visibility int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return fmt.Errorf("AddEmail: no user %q", username)
	}
	for _, e := range u.Emails {
		if strings.EqualFold(e.Email, email) {
			return nil // idempotent within same user
		}
	}
	// Cross-user collision check — real keybase.io rejects an email that
	// already belongs to another account.
	lcEmail := strings.ToLower(email)
	for _, other := range s.byName {
		if other == u {
			continue
		}
		if strings.EqualFold(other.Email, email) {
			return fmt.Errorf("%w: %s belongs to %s", ErrEmailTaken, email, other.Username)
		}
		for _, e := range other.Emails {
			if strings.EqualFold(e.Email, email) {
				return fmt.Errorf("%w: %s belongs to %s", ErrEmailTaken, lcEmail, other.Username)
			}
		}
	}
	isPrimary := len(u.Emails) == 0
	u.Emails = append(u.Emails, &UserEmail{
		Email:      email,
		IsPrimary:  isPrimary,
		IsVerified: false,
		Visibility: visibility,
	})
	if isPrimary {
		u.Email = email
	}
	return nil
}

// DeleteEmail removes an email from a user's list. Refuses to delete the
// primary email (matches upstream behavior — user must call SetPrimary
// first).
func (s *UserStore) DeleteEmail(username, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return fmt.Errorf("DeleteEmail: no user %q", username)
	}
	for i, e := range u.Emails {
		if strings.EqualFold(e.Email, email) {
			if e.IsPrimary {
				return fmt.Errorf("%w: %s — set a new primary first", ErrEmailCannotDeletePrimary, email)
			}
			u.Emails = append(u.Emails[:i], u.Emails[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: %s on %s", ErrEmailUnknown, email, username)
}

// SetPrimaryEmail moves the primary flag to the named email. Errors if the
// email isn't already on the user's list.
func (s *UserStore) SetPrimaryEmail(username, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return fmt.Errorf("SetPrimaryEmail: no user %q", username)
	}
	found := false
	for _, e := range u.Emails {
		if strings.EqualFold(e.Email, email) {
			e.IsPrimary = true
			found = true
			u.Email = e.Email
		} else {
			e.IsPrimary = false
		}
	}
	if !found {
		return fmt.Errorf("%w: %s", ErrEmailUnknown, email)
	}
	return nil
}

// SetEmailVerified flips the is_verified bit for the named email on
// the user's record. Returns ErrEmailUnknown when no matching email
// exists. Used by handleEmailSendVerify — real Keybase sends a
// verification email and the user clicks the link; the emulator
// short-circuits both halves and marks the email verified
// immediately so the next /user/private GET reflects the new state.
func (s *UserStore) SetEmailVerified(username, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return fmt.Errorf("SetEmailVerified: no user %q", username)
	}
	for _, e := range u.Emails {
		if strings.EqualFold(e.Email, email) {
			e.IsVerified = true
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrEmailUnknown, email)
}

// SetEmailVisibility updates the visibility for an existing email entry.
func (s *UserStore) SetEmailVisibility(username, email string, visibility int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return fmt.Errorf("SetEmailVisibility: no user %q", username)
	}
	for _, e := range u.Emails {
		if strings.EqualFold(e.Email, email) {
			e.Visibility = visibility
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrEmailUnknown, email)
}

// ByKID returns the first user whose device list contains a signing or
// encryption KID matching the input. Backs /key/basics.json which the
// daemon's libkb/key_lookup.go uses to resolve "who owns this key?"
// during chain link validation + sig verification.
func (s *UserStore) ByKID(kid string) (*User, bool) {
	if kid == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.byName {
		for _, d := range u.Devices {
			if d.SigningKID == kid || d.EncryptKID == kid {
				return u, true
			}
		}
	}
	return nil, false
}

// ByEmail returns the first user with a matching email (case-insensitive),
// or nil/false. Used by /account/recover_username.json which translates an
// email back to its account. Real keybase indexes; we walk the map — fine
// for an emulator with hundreds of seeded + signed-up users.
func (s *UserStore) ByEmail(email string) (*User, bool) {
	if email == "" {
		return nil, false
	}
	needle := strings.ToLower(email)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.byName {
		if strings.ToLower(u.Email) == needle {
			return u, true
		}
	}
	return nil, false
}

// SearchUsernames returns up to `limit` usernames whose lowercase form
// starts with the lowercase prefix. Backs /_/api/1.0/user/user_search.json.
// Empty prefix returns no matches.
func (s *UserStore) SearchUsernames(prefix string, limit int) []*User {
	if prefix == "" {
		return nil
	}
	needle := strings.ToLower(prefix)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, limit)
	for _, u := range s.byName {
		if strings.HasPrefix(strings.ToLower(u.Username), needle) {
			out = append(out, u)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

// UpdateProfile applies optional FullName / Bio / Location / AvatarURL
// updates. nil for any field means "leave alone." Returns ErrNotFound if
// the user doesn't exist.
func (s *UserStore) UpdateProfile(username string, fullName, bio, location, avatarURL *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[username]
	if !ok {
		return ErrNotFound
	}
	if fullName != nil {
		u.FullName = *fullName
	}
	if bio != nil {
		u.Bio = *bio
	}
	if location != nil {
		u.Location = *location
	}
	if avatarURL != nil {
		u.AvatarURL = *avatarURL
	}
	return nil
}

// SetPassphraseGeneration bumps a user's PPGeneration counter. It leaves the
// salt alone: the stored verifiers (PWHash, PDPKA5KID) and the daemon's new
// pwh/pdpka5 are all derived from the current salt, so rotating it without
// replacing them would lock the user out of passphrase login. Returns
// ErrNotFound if the user doesn't exist.
func (s *UserStore) SetPassphraseGeneration(username string, newGen int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[username]
	if !ok {
		return ErrNotFound
	}
	u.PPGeneration = newGen
	return nil
}

// AllByUID returns a snapshot copy of the UID → User map. Used by the merkle
// leaf builder to iterate every seeded user.
func (s *UserStore) AllByUID() map[string]*User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*User, len(s.byUID))
	for k, v := range s.byUID {
		out[k] = v
	}
	return out
}

// AddDevice appends a device to the named user. Returns ErrNotFound if the
// user does not exist. Idempotent on DeviceID: a second AddDevice with the
// same DeviceID replaces the existing record.
func (s *UserStore) AddDevice(username string, d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[username]
	if !ok {
		return ErrNotFound
	}
	for i, ex := range u.Devices {
		if ex.DeviceID == d.DeviceID {
			u.Devices[i] = d
			return nil
		}
	}
	u.Devices = append(u.Devices, d)
	return nil
}

// SetDeviceEncryptKID records kid as the encryption subkey of the user's
// device deviceID (a subkey link names the device it belongs to). Reports
// false when the user has no such device.
func (s *UserStore) SetDeviceEncryptKID(username, deviceID, kid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[username]
	if !ok {
		return false
	}
	for _, d := range u.Devices {
		if d.DeviceID == deviceID {
			d.EncryptKID = kid
			return true
		}
	}
	return false
}

// RevokeDeviceKeys marks revoked (Status 1) the user's device deviceID and
// every device whose signing or encryption KID is in kids. Applied when a
// revoke link is accepted.
func (s *UserStore) RevokeDeviceKeys(username, deviceID string, kids []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byName[username]
	if !ok {
		return
	}
	set := map[string]bool{}
	for _, k := range kids {
		set[k] = true
	}
	for _, d := range u.Devices {
		if (deviceID != "" && d.DeviceID == deviceID) || set[d.SigningKID] || (d.EncryptKID != "" && set[d.EncryptKID]) {
			d.Status = 1
		}
	}
}

// ClearDevices removes every device from every user. Used by /__emulator/reset
// for test isolation. Does not touch the user records themselves.
func (s *UserStore) ClearDevices() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.byName {
		u.Devices = nil
	}
}

// SaltHex returns the user's salt in lowercase hex — the format the upstream
// client expects when decoding the `salt` field of a getsalt response.
func (u *User) SaltHex() string {
	return hex.EncodeToString(u.Salt)
}

// PrimaryDevice returns the first non-paper device, or nil if the user has
// none. Callers use this for the `primary_kid` field of user lookup responses.
func (u *User) PrimaryDevice() *Device {
	for _, d := range u.Devices {
		if d.Type != "backup" {
			return d
		}
	}
	return nil
}

// ErrNotFound is returned by store lookups when no record matches.
var ErrNotFound = errors.New("user not found")

// On-disk snapshot shapes. Kept separate from the in-memory structs so a
// future schema change in one doesn't silently break the other.
type userSnapshotDevice struct {
	DeviceID   string `json:"device_id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	SigningKID string `json:"signing_kid"`
	EncryptKID string `json:"encrypt_kid"`
	CTime      int64  `json:"ctime"`
	Status     int    `json:"status"`
}

type userSnapshotUser struct {
	Username     string               `json:"username"`
	UID          string               `json:"uid"`
	Salt         string               `json:"salt_hex"`
	Email        string               `json:"email,omitempty"`
	FullName     string               `json:"full_name,omitempty"`
	Bio          string               `json:"bio,omitempty"`
	Location     string               `json:"location,omitempty"`
	AvatarURL    string               `json:"avatar_url,omitempty"`
	PWHash       string               `json:"pwh,omitempty"`
	PDPKA5KID    string               `json:"pdpka5_kid,omitempty"`
	PassVerifier string               `json:"passphrase_verifier,omitempty"`
	PPGeneration int                  `json:"pp_generation"`
	EldestSeqno  int                  `json:"eldest_seqno"`
	Deleted      bool                 `json:"deleted,omitempty"`
	Devices      []userSnapshotDevice `json:"devices"`
	// Added after the first snapshot format; all optional so older
	// users.json files still restore.
	RandomPw  bool               `json:"random_pw,omitempty"`
	Emails    []*UserEmail       `json:"emails,omitempty"`
	SelfChain bool               `json:"self_chain,omitempty"`
	PUKBoxes  map[string]*PUKBox `json:"puk_boxes,omitempty"`
	PUKPrevs  map[int]string     `json:"puk_prevs,omitempty"`
}

type userSnapshot struct {
	Users []userSnapshotUser `json:"users"`
	// DeviceStatusV2 marks snapshots written after the fix that stopped
	// storing daemon-provisioned devices with Status 1. Older snapshots hold
	// every sigchain-added device as 1, which now means revoked, so Restore
	// resets them to active. Devices revoked on the sigchain stay revoked
	// (activeKIDs reads the revoke links); only a revocation done through the
	// legacy key/revoke endpoint before the upgrade is lost.
	DeviceStatusV2 bool `json:"device_status_v2,omitempty"`
}

// Snapshot serializes the entire user store as JSON.
func (s *UserStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := userSnapshot{Users: make([]userSnapshotUser, 0, len(s.byName)), DeviceStatusV2: true}
	for _, u := range s.byName {
		devs := make([]userSnapshotDevice, 0, len(u.Devices))
		for _, d := range u.Devices {
			devs = append(devs, userSnapshotDevice{
				DeviceID: d.DeviceID, Name: d.Name, Type: d.Type,
				SigningKID: d.SigningKID, EncryptKID: d.EncryptKID,
				CTime: d.CTime, Status: d.Status,
			})
		}
		out.Users = append(out.Users, userSnapshotUser{
			Username: u.Username, UID: u.UID,
			Salt:         hex.EncodeToString(u.Salt),
			Email:        u.Email,
			FullName:     u.FullName,
			Bio:          u.Bio,
			Location:     u.Location,
			AvatarURL:    u.AvatarURL,
			PWHash:       u.PWHash,
			PDPKA5KID:    u.PDPKA5KID,
			PassVerifier: u.PassphraseVerifier,
			PPGeneration: u.PPGeneration, EldestSeqno: u.EldestSeqno,
			Deleted:   u.Deleted,
			Devices:   devs,
			RandomPw:  u.RandomPw,
			Emails:    u.Emails,
			SelfChain: u.SelfChain,
			PUKBoxes:  u.PUKBoxes,
			PUKPrevs:  u.PUKPrevs,
		})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("userstore marshal: %w", err)
	}
	return b, nil
}

// Restore replaces the user store from a JSON snapshot. Called after Seed
// during startup; a snapshot's contents take precedence over the seeded
// defaults so previously-added devices survive restarts.
func (s *UserStore) Restore(data []byte) error {
	var snap userSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("userstore unmarshal: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName = make(map[string]*User, len(snap.Users))
	s.byUID = make(map[string]*User, len(snap.Users))
	for _, u := range snap.Users {
		salt, err := hex.DecodeString(u.Salt)
		if err != nil {
			return fmt.Errorf("userstore restore: salt decode for %s: %w", u.Username, err)
		}
		usr := &User{
			Username:     u.Username,
			UID:          u.UID,
			Salt:         salt,
			Email:        u.Email,
			FullName:     u.FullName,
			Bio:          u.Bio,
			Location:     u.Location,
			AvatarURL:    u.AvatarURL,
			PWHash:       u.PWHash,
			PDPKA5KID:    u.PDPKA5KID,
			PPGeneration: u.PPGeneration,
			EldestSeqno:  u.EldestSeqno,
			Deleted:      u.Deleted,
			RandomPw:     u.RandomPw,
			Emails:       u.Emails,
			SelfChain:    u.SelfChain,
			PUKBoxes:     u.PUKBoxes,
			PUKPrevs:     u.PUKPrevs,
		}
		usr.PassphraseVerifier = u.PassVerifier
		for _, d := range u.Devices {
			status := d.Status
			if !snap.DeviceStatusV2 && status == 1 {
				status = 0
			}
			usr.Devices = append(usr.Devices, &Device{
				DeviceID: d.DeviceID, Name: d.Name, Type: d.Type,
				SigningKID: d.SigningKID, EncryptKID: d.EncryptKID,
				CTime: d.CTime, Status: status,
			})
		}
		s.byName[usr.Username] = usr
		s.byUID[usr.UID] = usr
	}
	return nil
}
