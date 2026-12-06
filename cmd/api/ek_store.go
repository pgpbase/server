// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"sync"
)

// ekCtxKey carries a *EKStore through request context, mirroring
// merkleCtxKey and chatPusherCtxKey. main.go stamps the value on every
// incoming request; EK handlers pull it out.
type ekCtxKey struct{}

// ekFromCtx returns the EK store attached to the request context, or nil if
// none was wired.
func ekFromCtx(ctx context.Context) *EKStore {
	v, _ := ctx.Value(ekCtxKey{}).(*EKStore)
	return v
}

// EKStore holds the ephemeral-key statements + boxes that the daemon posts
// via /user/device_ek, /user/user_ek, and /team/team_ek. The server does no
// EK crypto of its own: the daemon mints the seeds, derives the DH keypair,
// signs the statement with the device's signing key / latest PUK / latest
// PTK, boxes the seed for each recipient device or user, and POSTs the
// (sig, boxes) pair. We just file it under the right keys and serve it back
// on the matching GETs.
//
// We keep only the latest published statement per (uid, device_id) for
// device EKs, per (uid) for user EKs, and per (team_id) for team EKs. EK
// rotation in the real world replaces the old generation entirely — there
// is no historical lookup of stale EKs against the emulator.
type EKStore struct {
	mu sync.RWMutex

	// deviceEKSigs[uid][device_id] = latest signed-statement string
	deviceEKSigs map[string]map[string]string

	// userEKSigs[uid] = latest signed-statement string
	userEKSigs map[string]string

	// userEKBoxes[publisher_uid][recipient_device_id] = box record. The
	// publisher boxes the user_ek seed for each of their own devices; the
	// daemon later fetches its own box to unwrap the seed.
	userEKBoxes map[string]map[string]UserEKBoxRec

	// teamEKSigs[team_id] = latest signed-statement string
	teamEKSigs map[string]string

	// teamEKBoxes[team_id][recipient_uid] = box record. The publisher (any
	// team member) boxes the team_ek seed for each member that has a
	// published user_ek; each member's daemon fetches its own box to
	// unwrap the team_ek.
	teamEKBoxes map[string]map[string]TeamEKBoxRec
}

// UserEKBoxRec is the per-(publisher,recipient_device) record we keep for a
// user_ek box. RecipientDeviceEKGeneration is the generation of the
// recipient's device_ek that was used as the boxing public key (the daemon
// later picks the right device_ek seed to unbox by this generation).
type UserEKBoxRec struct {
	Box                         string `json:"box"`
	UserEKGeneration            uint64 `json:"user_ek_generation"`
	RecipientDeviceEKGeneration uint64 `json:"recipient_device_ek_generation"`
}

// TeamEKBoxRec is the per-(team,recipient_user) record for a team_ek box.
// RecipientUserEKGeneration is the generation of the recipient's user_ek
// that was used as the boxing public key.
type TeamEKBoxRec struct {
	Box                       string `json:"box"`
	TeamEKGeneration          uint64 `json:"team_ek_generation"`
	RecipientUserEKGeneration uint64 `json:"recipient_user_ek_generation"`
}

func NewEKStore() *EKStore {
	return &EKStore{
		deviceEKSigs: map[string]map[string]string{},
		userEKSigs:   map[string]string{},
		userEKBoxes:  map[string]map[string]UserEKBoxRec{},
		teamEKSigs:   map[string]string{},
		teamEKBoxes:  map[string]map[string]TeamEKBoxRec{},
	}
}

// PutDeviceEK records a device_ek statement sig published by the given uid
// for the named device_id. Overwrites any prior statement for that device.
func (s *EKStore) PutDeviceEK(uid, deviceID, sig string) {
	if uid == "" || deviceID == "" || sig == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.deviceEKSigs[uid]; !ok {
		s.deviceEKSigs[uid] = map[string]string{}
	}
	s.deviceEKSigs[uid][deviceID] = sig
}

// DeviceEKSigs returns all device_ek statement sigs published by uid, as a
// slice (one per device). Order is unspecified.
func (s *EKStore) DeviceEKSigs(uid string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.deviceEKSigs[uid]
	out := make([]string, 0, len(m))
	for _, sig := range m {
		out = append(out, sig)
	}
	return out
}

// PutUserEK records a user_ek statement sig + the boxes the publisher built
// for each of their own devices. Replaces any prior publication.
func (s *EKStore) PutUserEK(uid, sig string, boxes []UserEKBoxPayload) {
	if uid == "" || sig == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userEKSigs[uid] = sig
	bm := map[string]UserEKBoxRec{}
	for _, b := range boxes {
		if b.RecipientDeviceID == "" || b.Box == "" {
			continue
		}
		bm[b.RecipientDeviceID] = UserEKBoxRec{
			Box:                         b.Box,
			RecipientDeviceEKGeneration: b.RecipientGeneration,
		}
	}
	s.userEKBoxes[uid] = bm
}

// UserEKSig returns the latest user_ek statement sig published by uid, or "".
func (s *EKStore) UserEKSig(uid string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.userEKSigs[uid]
}

// UserEKBoxForDevice returns the box record the given publisher uid filed
// for the given recipient device_id, if any.
func (s *EKStore) UserEKBoxForDevice(uid, deviceID string) (UserEKBoxRec, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.userEKBoxes[uid][deviceID]
	return rec, ok
}

// PutTeamEK records a team_ek statement sig + the per-member boxes.
func (s *EKStore) PutTeamEK(teamID, sig string, boxes []TeamEKBoxPayload) {
	if teamID == "" || sig == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.teamEKSigs[teamID] = sig
	bm := map[string]TeamEKBoxRec{}
	for _, b := range boxes {
		if b.RecipientUID == "" || b.Box == "" {
			continue
		}
		bm[b.RecipientUID] = TeamEKBoxRec{
			Box:                       b.Box,
			RecipientUserEKGeneration: b.RecipientGeneration,
		}
	}
	s.teamEKBoxes[teamID] = bm
}

// TeamEKSig returns the latest team_ek statement sig for teamID, or "".
func (s *EKStore) TeamEKSig(teamID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.teamEKSigs[teamID]
}

// TeamEKBoxForUser returns the box record filed for recipient uid in team
// teamID, if any.
func (s *EKStore) TeamEKBoxForUser(teamID, uid string) (TeamEKBoxRec, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.teamEKBoxes[teamID][uid]
	return rec, ok
}

// UserEKBoxPayload is the JSON shape the daemon posts in the `boxes` arg of
// POST /user/user_ek. Matches keybase1.UserEkBoxMetadata.
type UserEKBoxPayload struct {
	Box                 string `json:"box"`
	RecipientGeneration uint64 `json:"recipient_generation"`
	RecipientDeviceID   string `json:"recipient_device_id"`
}

// TeamEKBoxPayload is the JSON shape the daemon posts in the `boxes` arg of
// POST /team/team_ek. Matches keybase1.TeamEkBoxMetadata.
type TeamEKBoxPayload struct {
	Box                 string `json:"box"`
	RecipientGeneration uint64 `json:"recipient_generation"`
	RecipientUID        string `json:"recipient_uid"`
}

// ekSnapshot is the on-disk shape for ek.json.
type ekSnapshot struct {
	DeviceEKSigs map[string]map[string]string       `json:"device_ek_sigs"`
	UserEKSigs   map[string]string                  `json:"user_ek_sigs"`
	UserEKBoxes  map[string]map[string]UserEKBoxRec `json:"user_ek_boxes"`
	TeamEKSigs   map[string]string                  `json:"team_ek_sigs"`
	TeamEKBoxes  map[string]map[string]TeamEKBoxRec `json:"team_ek_boxes"`
}

func (s *EKStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(ekSnapshot{
		DeviceEKSigs: s.deviceEKSigs,
		UserEKSigs:   s.userEKSigs,
		UserEKBoxes:  s.userEKBoxes,
		TeamEKSigs:   s.teamEKSigs,
		TeamEKBoxes:  s.teamEKBoxes,
	})
}

func (s *EKStore) Restore(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	var snap ekSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.DeviceEKSigs != nil {
		s.deviceEKSigs = snap.DeviceEKSigs
	}
	if snap.UserEKSigs != nil {
		s.userEKSigs = snap.UserEKSigs
	}
	if snap.UserEKBoxes != nil {
		s.userEKBoxes = snap.UserEKBoxes
	}
	if snap.TeamEKSigs != nil {
		s.teamEKSigs = snap.TeamEKSigs
	}
	if snap.TeamEKBoxes != nil {
		s.teamEKBoxes = snap.TeamEKBoxes
	}
	return nil
}
