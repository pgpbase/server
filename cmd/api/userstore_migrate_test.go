// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "testing"

// TestRestoreMigratesDeviceStatus: snapshots from before the device-status
// fix stored daemon-provisioned devices as 1; they restore as active, while
// a current snapshot keeps a revoked device revoked.
func TestRestoreMigratesDeviceStatus(t *testing.T) {
	old := `{"users":[{"username":"dana","uid":"0123456789abcdef0123456789abcd19","salt_hex":"00","pp_generation":1,"eldest_seqno":1,
		"devices":[{"device_id":"d1","name":"phone","type":"mobile","signing_kid":"0120aa","encrypt_kid":"0121bb","ctime":1,"status":1}]}]}`
	s := NewUserStore()
	if err := s.Restore([]byte(old)); err != nil {
		t.Fatal(err)
	}
	u, _ := s.ByUsername("dana")
	if u.Devices[0].Status != 0 {
		t.Fatalf("pre-fix snapshot: status %d, want 0", u.Devices[0].Status)
	}
	u.Devices[0].Status = 1
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	s2 := NewUserStore()
	if err := s2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	u2, _ := s2.ByUsername("dana")
	if u2.Devices[0].Status != 1 {
		t.Fatalf("current snapshot: revoked device restored as %d", u2.Devices[0].Status)
	}
}
