// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSeedDeviceRoundTrip exercises the /__emulator/* admin endpoints end to
// end: POST seed_device, GET user/lookup reflects the new device, POST reset
// returns user/lookup to the empty-device baseline.
func TestSeedDeviceRoundTrip(t *testing.T) {
	users := NewUserStore()
	users.Seed()
	teams := NewTeamStore()
	teams.Seed()
	sessions := NewSessions()
	kex := NewKexStore()
	merkle := NewMerkleSigner(users)
	sigchain := NewSigchainStore()

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			writeEnvelope(w, http.StatusNotFound,
				statusErr(SCNotFound, "NOT_FOUND", "unknown: "+endpoint), nil)
			return
		}
		h(w, r, users, sessions, teams, kex, merkle, sigchain)
	}))
	mux.Handle("/__emulator/", http.StripPrefix("/__emulator", emulatorAdminMux(users, teams)))

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1) Baseline: user/lookup reports zero devices.
	rec := getJSON(t, srv.URL+apiURIPathPrefix+"/user/lookup.json?multi=1&usernames=alice")
	requireAliceDeviceCount(t, rec, 0)

	// 2) Seed a device for alice.
	seedReq := map[string]interface{}{
		"username":    "alice",
		"name":        "test-laptop",
		"type":        "desktop",
		"signing_kid": "0120aaaa00000000000000000000000000000000000000000000000000000000aaaa0a",
		"encrypt_kid": "0121bbbb00000000000000000000000000000000000000000000000000000000bbbb0a",
	}
	resp := postJSON(t, srv.URL+"/__emulator/seed_device", seedReq)
	if resp["status"] != "ok" {
		t.Fatalf("seed_device did not return ok: %#v", resp)
	}
	dev := resp["device"].(map[string]interface{})
	if dev["device_id"] == "" || !strings.HasSuffix(dev["device_id"].(string), "18") {
		t.Fatalf("seed_device returned bad device_id: %#v", dev)
	}

	// 3) user/lookup now reflects the device.
	rec = getJSON(t, srv.URL+apiURIPathPrefix+"/user/lookup.json?multi=1&usernames=alice")
	requireAliceDeviceCount(t, rec, 1)
	alice := alicePayload(t, rec)
	pk := alice["public_keys"].(map[string]interface{})
	// primary_kid is now the eldest synthesized in merkle.go (Phase E) — the
	// merkle leaf's eldest_kid must match a bundle entry for HasActiveKey,
	// and primary_kid is the canonical eldest. The seeded device's KIDs
	// still appear in all_bundles alongside.
	if pk["primary_kid"] != UserEldestKID("alice") {
		t.Fatalf("primary_kid should be alice's eldest, got %v", pk["primary_kid"])
	}
	bundles := pk["all_bundles"].([]interface{})
	if len(bundles) != 5 { // eldest + paper-key sig + paper-key DH + seeded sig + seeded enc
		t.Fatalf("expected 5 bundles (eldest + paper-key sig + paper-key DH + seeded sig + seeded enc), got %d: %#v", len(bundles), bundles)
	}
	if _, ok := bundles[0].(string); !ok {
		t.Fatalf("bundles[0] expected string, got %T: %v", bundles[0], bundles[0])
	}

	// 4) Seed_team — round trip.
	teamReq := map[string]interface{}{
		"name": "alice.testers",
		"members": []map[string]string{
			{"username": "alice", "role": "owner"},
			{"username": "bob", "role": "writer"},
		},
	}
	teamResp := postJSON(t, srv.URL+"/__emulator/seed_team", teamReq)
	if teamResp["status"] != "ok" {
		t.Fatalf("seed_team did not return ok: %#v", teamResp)
	}
	if !teams.Exists("alice.testers") {
		t.Fatalf("seed_team did not register the team in TeamStore")
	}

	// 5) Reset clears devices but preserves seeded users.
	resetResp := postJSON(t, srv.URL+"/__emulator/reset", map[string]interface{}{})
	if resetResp["status"] != "ok" {
		t.Fatalf("reset did not return ok: %#v", resetResp)
	}
	if u, ok := users.ByUsername("alice"); !ok || len(u.Devices) != 0 {
		t.Fatalf("post-reset: alice should exist with 0 devices, got ok=%v devs=%d", ok, len(u.Devices))
	}
	rec = getJSON(t, srv.URL+apiURIPathPrefix+"/user/lookup.json?multi=1&usernames=alice")
	requireAliceDeviceCount(t, rec, 0)

	// 6) seed_device on unknown user fails cleanly.
	failResp := postRaw(t, srv.URL+"/__emulator/seed_device", map[string]interface{}{
		"username":    "nobody",
		"name":        "x",
		"type":        "desktop",
		"signing_kid": "0120aa",
		"encrypt_kid": "0121bb",
	})
	if failResp.StatusCode != http.StatusNotFound {
		t.Fatalf("seed_device for unknown user: want 404, got %d", failResp.StatusCode)
	}
}

func getJSON(t *testing.T, url string) map[string]interface{} {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("GET %s: decode: %v (body=%s)", url, err, string(b))
	}
	return out
}

func postJSON(t *testing.T, url string, body map[string]interface{}) map[string]interface{} {
	t.Helper()
	resp := postRaw(t, url, body)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("POST %s: decode: %v (body=%s)", url, err, string(b))
	}
	if resp.StatusCode >= 400 {
		t.Fatalf("POST %s: status %d: %s", url, resp.StatusCode, string(b))
	}
	return out
}

func postRaw(t *testing.T, url string, body interface{}) *http.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

func alicePayload(t *testing.T, rec map[string]interface{}) map[string]interface{} {
	t.Helper()
	them, ok := rec["them"].([]interface{})
	if !ok || len(them) == 0 {
		t.Fatalf("user/lookup: missing them: %#v", rec)
	}
	alice, ok := them[0].(map[string]interface{})
	if !ok {
		t.Fatalf("user/lookup: them[0] is not an object: %#v", them[0])
	}
	return alice
}

func requireAliceDeviceCount(t *testing.T, rec map[string]interface{}, want int) {
	t.Helper()
	alice := alicePayload(t, rec)
	devs, ok := alice["devices"].([]interface{})
	if !ok {
		t.Fatalf("user/lookup: devices not an array: %#v", alice["devices"])
	}
	if len(devs) != want {
		t.Fatalf("alice devices: want %d, got %d (%#v)", want, len(devs), devs)
	}
}

// TestUserStorePersistence covers Snapshot/Restore round-trip on UserStore
// — analogous to TestTeamStorePersistence in persist_test.go.
func TestUserStorePersistence(t *testing.T) {
	src := NewUserStore()
	src.Seed()
	if err := src.AddDevice("alice", &Device{
		DeviceID:   "0123456789abcdef0123456789abcdef18",
		Name:       "snapshot-test",
		Type:       "desktop",
		SigningKID: "0120deadbeef",
		EncryptKID: "0121cafebabe",
		CTime:      1700000000,
	}); err != nil {
		t.Fatalf("seed device: %v", err)
	}

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	dst := NewUserStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	u, ok := dst.ByUsername("alice")
	if !ok {
		t.Fatalf("alice missing post-restore")
	}
	if len(u.Devices) != 1 || u.Devices[0].DeviceID != "0123456789abcdef0123456789abcdef18" {
		t.Fatalf("device did not survive restore: %+v", u.Devices)
	}
	if u.UID != "2bd806c97f0e00af1a1fc3328fa76319" {
		t.Fatalf("UID corrupted: %s", u.UID)
	}
}
