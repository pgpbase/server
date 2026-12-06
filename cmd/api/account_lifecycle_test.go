// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// envelopeCode extracts the top-level status.code from a response recorder.
func envelopeCode(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	var out struct {
		Status AppStatus `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode envelope: %v; body=%s", err, w.Body.String())
	}
	return out.Status.Code
}

// TestAccountDeleteLifecycle drives POST /delete.json (libkb.DeleteAccount):
// unauthenticated callers are rejected, an authenticated delete flags the
// account, and the deleted account is subsequently refused by both getsalt and
// login so a re-login can't succeed.
func TestAccountDeleteLifecycle(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()

	alice, ok := store.ByUsername("alice")
	if !ok {
		t.Fatal("seed did not create alice")
	}
	sess := sessions.Mint(alice)

	// 1. Unauthenticated delete is rejected.
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/delete.json", nil)
	w := httptest.NewRecorder()
	handleAccountDelete(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth delete: got code %d, want %d (BAD_SESSION)", code, SCBadSession)
	}

	// 2. Authenticated delete succeeds and flags the account.
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/delete.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleAccountDelete(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("delete: got code %d, want %d (OK)", code, SCOk)
	}
	if !alice.Deleted {
		t.Fatal("delete did not mark alice deleted")
	}

	// 3. getsalt now refuses the deleted account (so re-login can't even fetch
	// the salt).
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/getsalt.json?email_or_username=alice", nil)
	w = httptest.NewRecorder()
	handleGetSalt(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCNotFound {
		t.Fatalf("getsalt after delete: got code %d, want %d (NOT_FOUND)", code, SCNotFound)
	}

	// 4. login now refuses the deleted account with the not-found code the
	// daemon's recover branch gates on.
	form := url.Values{"email_or_username": []string{"alice"}}
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/login.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	handleLogin(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadLoginUserNotFound {
		t.Fatalf("login after delete: got code %d, want %d (BAD_LOGIN_USER_NOT_FOUND)", code, SCBadLoginUserNotFound)
	}
}

// TestAccountNuke drives POST /nuke.json (libkb.ResetAccount): it requires auth
// and acknowledges with OK, but — unlike delete — must NOT mark the account
// deleted (a reset leaves the account in place to be re-provisioned).
func TestAccountNuke(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, ok := store.ByUsername("alice")
	if !ok {
		t.Fatal("seed did not create alice")
	}
	sess := sessions.Mint(alice)

	// Unauthenticated reset is rejected.
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/nuke.json", nil)
	w := httptest.NewRecorder()
	handleAccountNuke(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth nuke: got code %d, want %d (BAD_SESSION)", code, SCBadSession)
	}

	// Authenticated reset is acknowledged and leaves the account loginable.
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/nuke.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleAccountNuke(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("nuke: got code %d, want %d (OK)", code, SCOk)
	}
	if alice.Deleted {
		t.Fatal("nuke must not mark the account deleted (reset != delete)")
	}
}
