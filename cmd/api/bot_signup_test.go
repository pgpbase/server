// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestHandleSignupBotToken verifies the bot-signup path through
// handleSignup: a request carrying bot_token but no email and no
// passphrase succeeds, returns a session, and reports random_pw=true in
// the basics block. Mirrors upstream `keybase bot signup`'s server-side
// behavior — daemon-side flow (paper-key generation, etc.) is the
// daemon's responsibility and lives outside this server.
func TestHandleSignupBotToken(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()

	form := url.Values{
		"username":  []string{"botuser"},
		"bot_token": []string{"oob-test-bot-token"},
	}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/signup.json",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	handleSignup(w, req, store, sessions)

	resp := w.Result()
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, want 200; body=%s", resp.StatusCode, body)
	}

	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session string `json:"session"`
		UID     string `json:"uid"`
		Me      struct {
			Basics struct {
				Username string `json:"username"`
				RandomPw bool   `json:"random_pw"`
			} `json:"basics"`
		} `json:"me"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode: %v\nbody=%s", err, body)
	}
	if env.Status.Code != 0 {
		t.Errorf("status.code=%d (%s); want 0; body=%s",
			env.Status.Code, env.Status.Name, body)
	}
	if env.Session == "" {
		t.Errorf("empty session: %s", body)
	}
	if env.UID == "" {
		t.Errorf("empty uid: %s", body)
	}
	if env.Me.Basics.Username != "botuser" {
		t.Errorf("basics.username=%q, want %q", env.Me.Basics.Username, "botuser")
	}
	if !env.Me.Basics.RandomPw {
		t.Errorf("basics.random_pw=false, want true for bot signup; body=%s", body)
	}

	// Cross-check that the user was persisted with RandomPw=true so
	// later /me / user/lookup calls also report random_pw=true.
	stored, ok := store.ByUsername("botuser")
	if !ok {
		t.Fatal("UserStore.ByUsername did not find botuser")
	}
	if !stored.RandomPw {
		t.Errorf("stored User.RandomPw=false, want true")
	}
}

// TestHandleSignupBotTokenSkipsEmailCheck pins the deliberate behavior
// that bot signups don't require an email at all — upstream's
// SignupArg clears Email when BotToken is set. The non-bot path
// continues to reject empty/invalid emails (covered separately by the
// existing scenario_login_chat_push flow).
func TestHandleSignupBotTokenSkipsEmailCheck(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()

	// No email field at all; non-bot signup would fail with
	// BAD_SIGNUP_EMAIL here.
	form := url.Values{
		"username":  []string{"botnoemail"},
		"bot_token": []string{"x"},
	}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/signup.json",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	handleSignup(w, req, store, sessions)

	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
	}
	body, _ := io.ReadAll(w.Result().Body)
	_ = json.Unmarshal(body, &env)
	if env.Status.Code != 0 {
		t.Errorf("bot signup without email should succeed, got status.code=%d; body=%s",
			env.Status.Code, body)
	}
}

// TestHandleSignupNonBotStillRequiresEmail confirms the bot-token check
// is gated on bot_token presence — the non-bot path's existing
// validation is untouched.
func TestHandleSignupNonBotStillRequiresEmail(t *testing.T) {
	store := NewUserStore()
	sessions := NewSessions()

	form := url.Values{
		"username":   []string{"nobotuser"},
		"passphrase": []string{"longenough"},
		// no email, no bot_token
	}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/signup.json",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	handleSignup(w, req, store, sessions)

	var env struct {
		Status struct {
			Name string `json:"name"`
		} `json:"status"`
	}
	body, _ := io.ReadAll(w.Result().Body)
	_ = json.Unmarshal(body, &env)
	if env.Status.Name != "BAD_SIGNUP_EMAIL" {
		t.Errorf("non-bot signup without email should reject with BAD_SIGNUP_EMAIL, got %q; body=%s",
			env.Status.Name, body)
	}
}
