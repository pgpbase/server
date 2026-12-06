// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestChatPusher_NilWhenURLEmpty proves the constructor returns nil for empty
// input — sig/multi relies on that to skip the push call cleanly when
// -chat-admin-url isn't set (e.g. standalone api server deploys).
func TestChatPusher_NilWhenURLEmpty(t *testing.T) {
	if p := NewChatPusher(""); p != nil {
		t.Fatalf("expected nil pusher for empty URL, got %+v", p)
	}
	if p := NewChatPusher("   "); p != nil {
		t.Fatalf("expected nil pusher for whitespace-only URL, got %+v", p)
	}
}

// TestChatPusher_PushExplicitTeam roundtrips the JSON body through a
// httptest server pretending to be the chat server's admin port.
// Verifies:
//
//   - URL is "<baseURL>/explicit_team".
//   - HTTP method is POST.
//   - Content-Type is application/json.
//   - Body has the expected (team_id, name, uids) shape.
func TestChatPusher_PushExplicitTeam(t *testing.T) {
	const (
		teamID = "deadbeefdeadbeefdeadbeefdeadbe27"
		name   = "alicebobteam"
	)
	uids := []string{
		"2bd806c97f0e00af1a1fc3328fa76319",
		"81b637d8fcd2c6da6359e6963113a119",
	}

	var (
		mu             sync.Mutex
		gotPath        string
		gotMethod      string
		gotContentType string
		gotBody        map[string]interface{}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]interface{}
		_ = json.Unmarshal(body, &decoded)
		mu.Lock()
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotBody = decoded
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	pusher := NewChatPusher(srv.URL + "/__emulator")
	if pusher == nil {
		t.Fatal("expected non-nil pusher")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pusher.PushExplicitTeam(ctx, teamID, name, uids)

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/__emulator/explicit_team" {
		t.Fatalf("path: want /__emulator/explicit_team, got %q", gotPath)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method: want POST, got %q", gotMethod)
	}
	if !strings.HasPrefix(gotContentType, "application/json") {
		t.Fatalf("content-type: want application/json, got %q", gotContentType)
	}
	if gotBody["team_id"] != teamID {
		t.Fatalf("body.team_id: want %s, got %v", teamID, gotBody["team_id"])
	}
	if gotBody["name"] != name {
		t.Fatalf("body.name: want %s, got %v", name, gotBody["name"])
	}
	gotUIDsRaw, _ := gotBody["uids"].([]interface{})
	gotUIDs := make([]string, 0, len(gotUIDsRaw))
	for _, u := range gotUIDsRaw {
		if s, ok := u.(string); ok {
			gotUIDs = append(gotUIDs, s)
		}
	}
	sort.Strings(gotUIDs)
	sort.Strings(uids)
	if !equalStrings(gotUIDs, uids) {
		t.Fatalf("body.uids: want %v, got %v", uids, gotUIDs)
	}
}

// TestChatPusher_FailureIsSwallowed proves that HTTP failures don't bubble
// up — sig/multi must succeed even when the chat server is down.
func TestChatPusher_FailureIsSwallowed(t *testing.T) {
	// Point at a port nothing's listening on (the OS reserves the high
	// ephemeral range but doesn't actively bind it).
	pusher := NewChatPusher("http://127.0.0.1:1/__emulator")
	if pusher == nil {
		t.Fatal("expected non-nil pusher")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	// Should not panic, should not block, should return cleanly.
	done := make(chan struct{})
	go func() {
		pusher.PushExplicitTeam(ctx, "deadbeef", "x", []string{"a"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("PushExplicitTeam did not return on connection failure within 5s")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
