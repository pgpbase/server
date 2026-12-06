// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestImageUploadUserAvatarRoundTrip(t *testing.T) {
	avatars = newAvatarStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	pngBytes := []byte("\x89PNG\r\n\x1a\nFAKEPNGDATA")

	// Unauthenticated upload is rejected.
	body, ct := multipartAvatar(t, pngBytes)
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/image/upload_user_avatar.json", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	handleImageUploadUserAvatar(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth upload: code %d, want BAD_SESSION", code)
	}

	// Authenticated upload succeeds and sets AvatarURL.
	body, ct = multipartAvatar(t, pngBytes)
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/image/upload_user_avatar.json", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleImageUploadUserAvatar(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("upload: code %d, want OK; body=%s", code, w.Body.String())
	}
	if alice.AvatarURL == "" || !strings.Contains(alice.AvatarURL, alice.UID) {
		t.Fatalf("AvatarURL not set to a user_avatar path: %q", alice.AvatarURL)
	}

	// The uploaded bytes are served back by image/user_avatar.
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/image/user_avatar.json?uid="+alice.UID, nil)
	w = httptest.NewRecorder()
	handleImageUserAvatar(w, req, store, sessions)
	if w.Code != http.StatusOK {
		t.Fatalf("serve avatar: code %d, want 200", w.Code)
	}
	if !bytes.Equal(w.Body.Bytes(), pngBytes) {
		t.Fatalf("served avatar bytes mismatch (%d vs %d)", w.Body.Len(), len(pngBytes))
	}
	if ctHdr := w.Header().Get("Content-Type"); ctHdr != "image/png" {
		t.Fatalf("Content-Type = %q, want image/png", ctHdr)
	}

	// Unknown uid → 404.
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/image/user_avatar.json?uid=deadbeef", nil)
	w = httptest.NewRecorder()
	handleImageUserAvatar(w, req, store, sessions)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown uid: code %d, want 404", w.Code)
	}
}

func multipartAvatar(t *testing.T, data []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("avatar", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func TestAccountSubscribeRoundTrip(t *testing.T) {
	subscriptions = newSubscriptionStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	// Unauthenticated subscribe is rejected.
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/account/subscribe.json",
		strings.NewReader(`{"settings":{"follow":true}}`))
	w := httptest.NewRecorder()
	handleAccountSubscribe(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth subscribe: code %d, want BAD_SESSION", code)
	}

	// Authenticated subscribe stores the prefs.
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/account/subscribe.json",
		strings.NewReader(`{"settings":{"follow":true,"newsletter":false,"unread_chat":true}}`))
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleAccountSubscribe(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("subscribe: code %d, want OK; body=%s", code, w.Body.String())
	}

	// Read them back via account/subscriptions.
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/account/subscriptions.json", nil)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleAccountSubscriptions(w, req, store, sessions)
	var out struct {
		Status   AppStatus       `json:"status"`
		Settings map[string]bool `json:"settings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Status.Code != SCOk {
		t.Fatalf("subscriptions: code %d", out.Status.Code)
	}
	if !out.Settings["follow"] || out.Settings["newsletter"] || !out.Settings["unread_chat"] {
		t.Fatalf("settings round trip wrong: %v", out.Settings)
	}
}

// multipartTeamAvatar builds a multipart body with the image and a team field.
func multipartTeamAvatar(t *testing.T, team string, data []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("team", team)
	part, err := mw.CreateFormFile("avatar", "team.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func TestImageUploadTeamAvatarRoundTrip(t *testing.T) {
	teamAvatars = newTeamAvatarStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)
	png := []byte("\x89PNG\r\n\x1a\nTEAMDATA")

	// Unauthenticated rejected.
	body, ct := multipartTeamAvatar(t, "acme", png)
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/image/upload_team_avatar.json", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	handleImageUploadTeamAvatar(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCBadSession {
		t.Fatalf("unauth team upload: code %d", code)
	}

	// Missing team → INPUT_ERROR.
	body, ct = multipartTeamAvatar(t, "", png)
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/image/upload_team_avatar.json", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleImageUploadTeamAvatar(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCInputError {
		t.Fatalf("missing team: code %d", code)
	}

	// Happy path stores + serves back.
	body, ct = multipartTeamAvatar(t, "acme", png)
	req = httptest.NewRequest(http.MethodPost, "/_/api/1.0/image/upload_team_avatar.json", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Keybase-Session", sess.Token)
	w = httptest.NewRecorder()
	handleImageUploadTeamAvatar(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("team upload: code %d; body=%s", code, w.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/image/team_avatar.json?team=acme", nil)
	w = httptest.NewRecorder()
	handleImageTeamAvatar(w, req, store, sessions)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), png) {
		t.Fatalf("serve team avatar: code %d len %d", w.Code, w.Body.Len())
	}
	req = httptest.NewRequest(http.MethodGet, "/_/api/1.0/image/team_avatar.json?team=nope", nil)
	w = httptest.NewRecorder()
	handleImageTeamAvatar(w, req, store, sessions)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown team avatar: code %d, want 404", w.Code)
	}
}

func TestBillingAndAdminStubs(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	call := func(h func(http.ResponseWriter, *http.Request, *UserStore, *Sessions), form url.Values, auth bool) int {
		req := httptest.NewRequest(http.MethodPost, "/x.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth {
			req.Header.Set("X-Keybase-Session", sess.Token)
		}
		w := httptest.NewRecorder()
		h(w, req, store, sessions)
		return envelopeCode(t, w)
	}

	// billing_update: auth required, plan_id required, happy OK.
	if c := call(handleAccountBillingUpdate, url.Values{"plan_id": {"pro"}}, false); c != SCBadSession {
		t.Fatalf("unauth billing: %d", c)
	}
	if c := call(handleAccountBillingUpdate, url.Values{}, true); c != SCInputError {
		t.Fatalf("no plan_id: %d", c)
	}
	if c := call(handleAccountBillingUpdate, url.Values{"plan_id": {"pro"}, "cc_number": {"4242424242424242"}}, true); c != SCOk {
		t.Fatalf("billing happy: %d", c)
	}

	// admin/verify: auth required, uid required, happy OK.
	if c := call(handleAdminVerify, url.Values{"uid": {alice.UID}}, false); c != SCBadSession {
		t.Fatalf("unauth admin: %d", c)
	}
	if c := call(handleAdminVerify, url.Values{}, true); c != SCInputError {
		t.Fatalf("no uid: %d", c)
	}
	if c := call(handleAdminVerify, url.Values{"uid": {alice.UID}}, true); c != SCOk {
		t.Fatalf("admin happy: %d", c)
	}
}
