// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "sync"

// storedAvatar is one user's uploaded avatar image.
type storedAvatar struct {
	bytes       []byte
	contentType string
}

// AvatarStore holds per-user uploaded avatar images (the website's picture_edit
// modal → image/upload_user_avatar), served back by image/user_avatar so the
// profile can render them. Package singleton, reset-wired through
// resetAuxiliaryStores. Not persisted — image bytes don't belong in the JSON
// snapshots, and avatars simply re-upload after a restart.
type AvatarStore struct {
	mu    sync.RWMutex
	byUID map[string]storedAvatar
}

func newAvatarStore() *AvatarStore { return &AvatarStore{byUID: map[string]storedAvatar{}} }

func (s *AvatarStore) Set(uid string, data []byte, contentType string) {
	if uid == "" {
		return
	}
	b := make([]byte, len(data))
	copy(b, data)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byUID[uid] = storedAvatar{bytes: b, contentType: contentType}
}

func (s *AvatarStore) Get(uid string) ([]byte, string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.byUID[uid]
	return a.bytes, a.contentType, ok
}

// SubscriptionStore holds per-user email-notification preferences (the
// account/notifications "form-subscriptions" checkboxes: follow, unread_chat,
// newsletter, …). Package singleton, reset-wired. Not persisted: a re-save
// re-establishes them, and they're cosmetic to the lab.
type SubscriptionStore struct {
	mu    sync.RWMutex
	byUID map[string]map[string]bool
}

func newSubscriptionStore() *SubscriptionStore {
	return &SubscriptionStore{byUID: map[string]map[string]bool{}}
}

func (s *SubscriptionStore) Set(uid string, prefs map[string]bool) {
	if uid == "" {
		return
	}
	m := make(map[string]bool, len(prefs))
	for k, v := range prefs {
		m[k] = v
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byUID[uid] = m
}

func (s *SubscriptionStore) Get(uid string) (map[string]bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byUID[uid]
	if !ok {
		return nil, false
	}
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out, true
}

// TeamAvatarStore holds per-team uploaded avatars (the team/avatar_edit modal →
// image/upload_team_avatar), served back by image/team_avatar. Keyed by team
// name. Same posture as AvatarStore: package singleton, reset-wired, not
// persisted.
type TeamAvatarStore struct {
	mu     sync.RWMutex
	byTeam map[string]storedAvatar
}

func newTeamAvatarStore() *TeamAvatarStore {
	return &TeamAvatarStore{byTeam: map[string]storedAvatar{}}
}

func (s *TeamAvatarStore) Set(team string, data []byte, contentType string) {
	if team == "" {
		return
	}
	b := make([]byte, len(data))
	copy(b, data)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byTeam[team] = storedAvatar{bytes: b, contentType: contentType}
}

func (s *TeamAvatarStore) Get(team string) ([]byte, string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.byTeam[team]
	return a.bytes, a.contentType, ok
}

// Package-level singletons. Reset by resetAuxiliaryStores.
var avatars = newAvatarStore()
var subscriptions = newSubscriptionStore()
var teamAvatars = newTeamAvatarStore()
