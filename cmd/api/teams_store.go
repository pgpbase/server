// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
)

// teamsCtxKey carries a *TeamStore through request context. main.go
// stamps the value on every incoming request so handlers routed via
// adapters that don't directly receive a *TeamStore (e.g. adaptMisc
// for handleUserCard) can still consult the team metadata via
// teamsFromCtx. Mirrors stellarStoreCtxKey + sigchainCtxKey.
type teamsCtxKey struct{}

func teamsFromCtx(ctx context.Context) *TeamStore {
	v, _ := ctx.Value(teamsCtxKey{}).(*TeamStore)
	return v
}

// Team is the emulator's minimal team record. Real Keybase teams have
// a sigchain, per-team keys with generations, subteam relationships, and
// invite tokens — the emulator collapses all of that into a name + a
// member list + an ID.
type Team struct {
	ID        string            // 32-char hex, ends with "24" per Keybase team ID format
	Name      string            // e.g. "alice.dev_team"
	Members   map[string]string // username → role ("owner","admin","writer","reader")
	OpenJoin  bool
	NumPublic int
}

// TeamKVEntry is one row in the team's encrypted KV store.
type TeamKVEntry struct {
	TeamID     string
	Namespace  string
	EntryKey   string
	Ciphertext string
	KeyGen     int
	Revision   int
	// The writer, returned with the entry: the daemon verifies the
	// ciphertext's signature with this user's device key
	// (kvstore/boxer.go fetchVerifyKey).
	WriterUID         string `json:",omitempty"`
	WriterEldestSeqno int    `json:",omitempty"`
	WriterDeviceID    string `json:",omitempty"`
}

type kvKey struct {
	teamID, namespace, entryKey string
}

// TeamStore holds the emulator's teams and per-team KV entries.
type TeamStore struct {
	mu      sync.RWMutex
	byName  map[string]*Team
	byID    map[string]*Team
	storage map[kvKey]*TeamKVEntry
	// blocked records team names that the current user has blocked.
	blocked map[string]bool
	// accessRequests holds pending join requests per team. Nested map:
	// teamID → uid → request record. Populated by POST team/request_access,
	// listed by GET team/{access_requests, laar, my_access_requests},
	// and cleared by POST team/deny_access (or once the requester joins
	// via sig/multi, though we don't model that auto-clear yet).
	accessRequests map[string]map[string]*TeamAccessRequest
}

// TeamAccessRequest is one pending join request. Captures everything
// the daemon's accessRequest decoder (teams/service_helper.go:1469)
// reads back: fq_name + team_id + uid + ctime + username. Stored
// in-memory; clears on server restart (real Keybase persists +
// notifies the team admin via gregor).
type TeamAccessRequest struct {
	TeamID   string
	FQName   string
	UID      string
	Username string
	CTime    int64
}

func NewTeamStore() *TeamStore {
	return &TeamStore{
		byName:         make(map[string]*Team),
		byID:           make(map[string]*Team),
		storage:        make(map[kvKey]*TeamKVEntry),
		blocked:        make(map[string]bool),
		accessRequests: make(map[string]map[string]*TeamAccessRequest),
	}
}

// Seed creates a couple of test teams so the emulator returns useful answers
// out of the box. Memberships reference the same alice/bob/carol seeded into
// UserStore.
func (s *TeamStore) Seed() {
	s.Add(&Team{
		Name: "alice.dev_team",
		Members: map[string]string{
			"alice": "owner",
			"bob":   "writer",
		},
	})
	s.Add(&Team{
		Name: "bob.house",
		Members: map[string]string{
			"bob":   "owner",
			"carol": "reader",
		},
	})
	// A public, multi-role team so the website's /team/keybase page renders a
	// representative roster out of the box (matches keybase.io/team/keybase).
	s.Add(&Team{
		Name:     "keybase",
		OpenJoin: true,
		Members: map[string]string{
			"alice": "owner",
			"bob":   "admin",
			"carol": "writer",
		},
	})
}

func (s *TeamStore) Add(t *Team) {
	if t.ID == "" {
		t.ID = newTeamID()
	}
	if t.Members == nil {
		t.Members = map[string]string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName[t.Name] = t
	s.byID[t.ID] = t
}

func (s *TeamStore) Exists(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.byName[name]
	return ok
}

func (s *TeamStore) ByID(id string) (*Team, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.byID[id]
	return t, ok
}

// ByName resolves a team by its display name. Used by access-request
// handlers that receive the team-name form arg upstream uses.
func (s *TeamStore) ByName(name string) (*Team, bool) {
	if name == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.byName[name]
	return t, ok
}

// Block marks a team blocked by the current user (singleton scope).
func (s *TeamStore) Block(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked[name] = true
}

func (s *TeamStore) Blocked() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.blocked))
	for n := range s.blocked {
		out = append(out, n)
	}
	return out
}

// RecordAccessRequest stores a pending join request for (teamID, uid).
// Idempotent: re-posting the same pair updates Username + CTime (the
// daemon's RequestAccess only sends a team name; we resolve teamID at
// the handler). Returns false when teamID or uid is empty.
func (s *TeamStore) RecordAccessRequest(req *TeamAccessRequest) bool {
	if req == nil || req.TeamID == "" || req.UID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accessRequests == nil {
		s.accessRequests = map[string]map[string]*TeamAccessRequest{}
	}
	bucket := s.accessRequests[req.TeamID]
	if bucket == nil {
		bucket = map[string]*TeamAccessRequest{}
		s.accessRequests[req.TeamID] = bucket
	}
	cp := *req
	bucket[req.UID] = &cp
	return true
}

// AccessRequestsByTeam returns all pending requests for a team. nil
// when no team or no requests.
func (s *TeamStore) AccessRequestsByTeam(teamID string) []*TeamAccessRequest {
	if teamID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	bucket := s.accessRequests[teamID]
	out := make([]*TeamAccessRequest, 0, len(bucket))
	for _, req := range bucket {
		cp := *req
		out = append(out, &cp)
	}
	return out
}

// AccessRequestsByUID returns all pending requests posted by a given
// requester, across all teams. Used by GET team/my_access_requests.
func (s *TeamStore) AccessRequestsByUID(uid string) []*TeamAccessRequest {
	if uid == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*TeamAccessRequest{}
	for _, bucket := range s.accessRequests {
		if req, ok := bucket[uid]; ok {
			cp := *req
			out = append(out, &cp)
		}
	}
	return out
}

// AllAccessRequests returns every pending request across every team.
// Used by GET team/laar (list all access requests across teams the
// caller administers — the emulator's RBAC is permissive, so we
// surface them all and let the daemon's UI gate per-team).
func (s *TeamStore) AllAccessRequests() []*TeamAccessRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*TeamAccessRequest{}
	for _, bucket := range s.accessRequests {
		for _, req := range bucket {
			cp := *req
			out = append(out, &cp)
		}
	}
	return out
}

// DenyAccessRequest removes a pending request for (teamID, uid).
// Returns true if a request was removed, false if no matching entry
// existed (matches upstream IgnoreRequest's "404 is fine" semantics —
// the daemon doesn't surface a distinct error for "already gone").
func (s *TeamStore) DenyAccessRequest(teamID, uid string) bool {
	if teamID == "" || uid == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bucket := s.accessRequests[teamID]
	if bucket == nil {
		return false
	}
	if _, ok := bucket[uid]; !ok {
		return false
	}
	delete(bucket, uid)
	if len(bucket) == 0 {
		delete(s.accessRequests, teamID)
	}
	return true
}

// PutKV stores a KV entry, bumping the per-(team,namespace,key) revision.
// Returns the new revision number. The caller's claimed revision is used
// only to detect mid-air collisions: if the client posts a revision <= the
// stored one, the put is rejected.
func (s *TeamStore) PutKV(e *TeamKVEntry) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := kvKey{e.TeamID, e.Namespace, e.EntryKey}
	if existing, ok := s.storage[k]; ok && e.Revision <= existing.Revision {
		return existing.Revision, errRevisionConflict
	}
	cp := *e
	s.storage[k] = &cp
	return cp.Revision, nil
}

func (s *TeamStore) GetKV(teamID, namespace, entryKey string) (*TeamKVEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.storage[kvKey{teamID, namespace, entryKey}]
	return e, ok
}

// ListKV returns all entry keys in the namespace.
func (s *TeamStore) ListKV(teamID, namespace string) []*TeamKVEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*TeamKVEntry{}
	for k, v := range s.storage {
		if k.teamID == teamID && k.namespace == namespace {
			out = append(out, v)
		}
	}
	return out
}

// On-disk shape.
type teamSnapshotTeam struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Members  map[string]string `json:"members"`
	OpenJoin bool              `json:"openJoin"`
}

type teamSnapshotKV struct {
	TeamID     string `json:"teamID"`
	Namespace  string `json:"namespace"`
	EntryKey   string `json:"entryKey"`
	Ciphertext string `json:"ciphertext"`
	KeyGen     int    `json:"keyGen"`
	Revision   int    `json:"revision"`
}

type teamSnapshot struct {
	Teams   []teamSnapshotTeam `json:"teams"`
	Storage []teamSnapshotKV   `json:"storage"`
	Blocked []string           `json:"blocked"`
}

// Snapshot serializes the entire team store as JSON.
func (s *TeamStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := teamSnapshot{}
	for _, t := range s.byName {
		out.Teams = append(out.Teams, teamSnapshotTeam{ID: t.ID, Name: t.Name, Members: t.Members, OpenJoin: t.OpenJoin})
	}
	for k, e := range s.storage {
		_ = k
		out.Storage = append(out.Storage, teamSnapshotKV{
			TeamID: e.TeamID, Namespace: e.Namespace, EntryKey: e.EntryKey,
			Ciphertext: e.Ciphertext, KeyGen: e.KeyGen, Revision: e.Revision,
		})
	}
	for b := range s.blocked {
		out.Blocked = append(out.Blocked, b)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("teamstore marshal: %w", err)
	}
	return b, nil
}

// Restore replaces the team store from a JSON snapshot.
func (s *TeamStore) Restore(data []byte) error {
	var snap teamSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("teamstore unmarshal: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName = make(map[string]*Team, len(snap.Teams))
	s.byID = make(map[string]*Team, len(snap.Teams))
	s.storage = make(map[kvKey]*TeamKVEntry, len(snap.Storage))
	s.blocked = make(map[string]bool, len(snap.Blocked))
	for _, t := range snap.Teams {
		team := &Team{ID: t.ID, Name: t.Name, Members: t.Members, OpenJoin: t.OpenJoin}
		if team.Members == nil {
			team.Members = map[string]string{}
		}
		s.byName[t.Name] = team
		s.byID[t.ID] = team
	}
	for _, e := range snap.Storage {
		s.storage[kvKey{e.TeamID, e.Namespace, e.EntryKey}] = &TeamKVEntry{
			TeamID: e.TeamID, Namespace: e.Namespace, EntryKey: e.EntryKey,
			Ciphertext: e.Ciphertext, KeyGen: e.KeyGen, Revision: e.Revision,
		}
	}
	for _, b := range snap.Blocked {
		s.blocked[b] = true
	}
	return nil
}

// newTeamID mints a 32-char hex team ID. Real Keybase team IDs encode
// a public/private bit and end with "24" or "27"; the emulator uses "24".
func newTeamID() string {
	b := make([]byte, 15)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b) + "24"
}

var errRevisionConflict = teamErr("team/storage revision conflict")

type teamErr string

func (e teamErr) Error() string { return string(e) }
