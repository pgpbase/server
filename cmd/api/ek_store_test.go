// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"testing"
)

// TestEKStore_DeviceEKLatestPerDevice pins that the device_ek statement
// for a given (uid, device_id) is overwritten by the latest publish, not
// accumulated as a list. The daemon publishes a new statement on each
// generation rotation; only the latest matters and DeviceEKSigs returns
// one entry per device.
func TestEKStore_DeviceEKLatestPerDevice(t *testing.T) {
	s := NewEKStore()
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	dev := "f222e6e72a823b7f48f8f66d9a713d16"
	s.PutDeviceEK(uid, dev, "sig-gen-1")
	s.PutDeviceEK(uid, dev, "sig-gen-2")
	got := s.DeviceEKSigs(uid)
	if len(got) != 1 {
		t.Fatalf("DeviceEKSigs: want 1 sig (latest only), got %d: %v", len(got), got)
	}
	if got[0] != "sig-gen-2" {
		t.Errorf("DeviceEKSigs: want latest sig, got %q", got[0])
	}
}

// TestEKStore_UserEKBoxesRoundTrip pins the publisher→recipient box
// addressing scheme: when a user publishes a userEK they box the seed
// for each of their own devices; the daemon later fetches its own box
// by (publisher_uid, recipient_device_id).
func TestEKStore_UserEKBoxesRoundTrip(t *testing.T) {
	s := NewEKStore()
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	devA := "f222e6e72a823b7f48f8f66d9a713d16"
	devB := "aaaa1111aaaa2222aaaa3333aaaa4444"
	s.PutUserEK(uid, "user-ek-sig-1", []UserEKBoxPayload{
		{Box: "box-for-A", RecipientGeneration: 1, RecipientDeviceID: devA},
		{Box: "box-for-B", RecipientGeneration: 1, RecipientDeviceID: devB},
	})
	if got := s.UserEKSig(uid); got != "user-ek-sig-1" {
		t.Errorf("UserEKSig: want statement, got %q", got)
	}
	boxA, ok := s.UserEKBoxForDevice(uid, devA)
	if !ok {
		t.Fatalf("UserEKBoxForDevice(devA): not found")
	}
	if boxA.Box != "box-for-A" || boxA.RecipientDeviceEKGeneration != 1 {
		t.Errorf("UserEKBoxForDevice(devA): got %+v", boxA)
	}
	if _, ok := s.UserEKBoxForDevice(uid, "no-such-device"); ok {
		t.Errorf("UserEKBoxForDevice(unknown): want not-found, got found")
	}
}

// TestEKStore_TeamEKBoxesRoundTrip pins the team_ek storage layout —
// statement + per-member boxes keyed by recipient UID.
func TestEKStore_TeamEKBoxesRoundTrip(t *testing.T) {
	s := NewEKStore()
	teamID := "0cef8ecb39710f7a83098c1829bc8e24"
	alice := "2bd806c97f0e00af1a1fc3328fa76319"
	bob := "81b637d8fcd2c6da6359e6963113a119"
	s.PutTeamEK(teamID, "team-ek-sig-1", []TeamEKBoxPayload{
		{Box: "box-for-alice", RecipientGeneration: 1, RecipientUID: alice},
		{Box: "box-for-bob", RecipientGeneration: 1, RecipientUID: bob},
	})
	if got := s.TeamEKSig(teamID); got != "team-ek-sig-1" {
		t.Errorf("TeamEKSig: got %q", got)
	}
	boxBob, ok := s.TeamEKBoxForUser(teamID, bob)
	if !ok || boxBob.Box != "box-for-bob" {
		t.Errorf("TeamEKBoxForUser(bob): got %+v ok=%v", boxBob, ok)
	}
}

// TestEKStore_SnapshotRestore pins ek.json persistence — a fresh store
// restored from a previous one's snapshot matches the originals'
// statements and boxes byte-for-byte.
func TestEKStore_SnapshotRestore(t *testing.T) {
	s1 := NewEKStore()
	uid := "2bd806c97f0e00af1a1fc3328fa76319"
	dev := "f222e6e72a823b7f48f8f66d9a713d16"
	teamID := "0cef8ecb39710f7a83098c1829bc8e24"
	s1.PutDeviceEK(uid, dev, "device-sig")
	s1.PutUserEK(uid, "user-sig", []UserEKBoxPayload{{
		Box: "user-box", RecipientGeneration: 1, RecipientDeviceID: dev,
	}})
	s1.PutTeamEK(teamID, "team-sig", []TeamEKBoxPayload{{
		Box: "team-box", RecipientGeneration: 1, RecipientUID: uid,
	}})
	blob, err := s1.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	// Sanity-check the wire JSON contains the expected top-level fields.
	var raw map[string]interface{}
	if err := json.Unmarshal(blob, &raw); err != nil {
		t.Fatalf("snapshot unmarshal: %v", err)
	}
	for _, k := range []string{"device_ek_sigs", "user_ek_sigs", "user_ek_boxes", "team_ek_sigs", "team_ek_boxes"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("snapshot missing top-level key %q", k)
		}
	}
	s2 := NewEKStore()
	if err := s2.Restore(blob); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := s2.UserEKSig(uid); got != "user-sig" {
		t.Errorf("restored user_ek_sig: %q", got)
	}
	if got := s2.TeamEKSig(teamID); got != "team-sig" {
		t.Errorf("restored team_ek_sig: %q", got)
	}
	if sigs := s2.DeviceEKSigs(uid); len(sigs) != 1 || sigs[0] != "device-sig" {
		t.Errorf("restored device_ek_sigs: %v", sigs)
	}
	box, ok := s2.UserEKBoxForDevice(uid, dev)
	if !ok || box.Box != "user-box" {
		t.Errorf("restored user_ek_box: %+v ok=%v", box, ok)
	}
}
