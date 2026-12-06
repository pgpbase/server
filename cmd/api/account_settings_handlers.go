// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"io"
	"net/http"
)

// handleImageUploadUserAvatar serves POST image/upload_user_avatar. The
// website's picture_edit modal POSTs a multipart form with the (cropped) image
// in the "avatar" field. We store the bytes (served back by image/user_avatar)
// and point the user's AvatarURL at that endpoint so the profile renders it.
// Response mirrors the real capture: {status, csrf_token}.
func handleImageUploadUserAvatar(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_user_avatar requires POST"), nil)
		return
	}
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "upload_user_avatar: unauthenticated"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "user gone"), nil)
		return
	}
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_user_avatar: bad multipart: "+err.Error()), nil)
		return
	}
	file, hdr, err := r.FormFile("avatar")
	if err != nil {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_user_avatar: missing avatar file"), nil)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20))
	if err != nil || len(data) == 0 {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_user_avatar: empty image"), nil)
		return
	}
	// Trust a real image Content-Type from the multipart part; otherwise sniff
	// from the magic bytes (multipart defaults to application/octet-stream).
	ct := hdr.Header.Get("Content-Type")
	if ct == "" || ct == "application/octet-stream" {
		ct = http.DetectContentType(data)
	}
	avatars.Set(u.UID, data, ct)
	url := "/_/api/1.0/image/user_avatar.json?uid=" + u.UID
	_ = users.UpdateProfile(u.Username, nil, nil, nil, &url)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"csrf_token": randomHex(16),
	})
}

// handleImageUserAvatar serves GET image/user_avatar?uid=<uid> — the raw avatar
// bytes uploaded via image/upload_user_avatar. Not a JSON endpoint (the router
// strips .json, but we write image bytes regardless of the URL suffix). 404s
// when the user has no uploaded avatar (the website falls back to its default).
func handleImageUserAvatar(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	uid := r.URL.Query().Get("uid")
	data, ct, ok := avatars.Get(uid)
	if !ok || len(data) == 0 {
		http.Error(w, "no avatar", http.StatusNotFound)
		return
	}
	if ct == "" {
		ct = "image/png"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleImageUploadTeamAvatar serves POST image/upload_team_avatar — the
// website's team/avatar_edit modal (the shared AvatarUploader posts here when
// the modal's data-dest points at this endpoint). Multipart "avatar" image +
// "team" name. Mirrors the user-avatar handler but keys storage by team.
func handleImageUploadTeamAvatar(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_team_avatar requires POST"), nil)
		return
	}
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "upload_team_avatar: unauthenticated"), nil)
		return
	}
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_team_avatar: bad multipart: "+err.Error()), nil)
		return
	}
	team := r.FormValue("team")
	if team == "" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_team_avatar: missing team"), nil)
		return
	}
	file, hdr, err := r.FormFile("avatar")
	if err != nil {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_team_avatar: missing avatar file"), nil)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20))
	if err != nil || len(data) == 0 {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "upload_team_avatar: empty image"), nil)
		return
	}
	ct := hdr.Header.Get("Content-Type")
	if ct == "" || ct == "application/octet-stream" {
		ct = http.DetectContentType(data)
	}
	teamAvatars.Set(team, data, ct)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"csrf_token": randomHex(16),
	})
}

// handleImageTeamAvatar serves GET image/team_avatar?team=<name> — the raw
// bytes uploaded via image/upload_team_avatar. 404s when the team has none.
func handleImageTeamAvatar(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	team := r.URL.Query().Get("team")
	data, ct, ok := teamAvatars.Get(team)
	if !ok || len(data) == 0 {
		http.Error(w, "no team avatar", http.StatusNotFound)
		return
	}
	if ct == "" {
		ct = "image/png"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleAccountBillingUpdate serves POST account/billing_update — the website's
// billing_plan_change modal submit. Real keybase.io tokenizes the card with
// Stripe and changes the plan; the lab has NO payment processor, so this is an
// honest accept-and-acknowledge stub: it requires a plan_id and returns OK
// (never touches card data, never charges). Lets the modal show its "Your
// changes are saved" success state. Authenticated.
func handleAccountBillingUpdate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "billing_update: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	if r.FormValue("plan_id") == "" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "billing_update: missing plan_id"), nil)
		return
	}
	// Deliberately ignore any cc_* fields — the lab never stores or charges cards.
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleAdminVerify serves POST admin/verify — the staff-only verify-user modal.
// Real keybase.io marks a user verified from internal admin tooling; the lab has
// no admin backend, so this is an honest stub: it requires a uid and returns OK
// without changing any state. Present for modal fidelity. Authenticated.
func handleAdminVerify(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "admin/verify: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	if r.FormValue("uid") == "" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "admin/verify: missing uid"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleAccountSubscribe serves POST account/subscribe — the website's
// account/notifications "form-subscriptions" save. Accepts the checkbox states
// as a JSON object {settings:{follow:true,...}} OR as individual form values
// (name → "1"/"on"/"true"); stores them per-user. Authenticated.
func handleAccountSubscribe(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "account/subscribe requires POST"), nil)
		return
	}
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "account/subscribe: unauthenticated"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "user gone"), nil)
		return
	}
	prefs := map[string]bool{}
	// Prefer a JSON body {settings:{...}} (what the website proxy sends).
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var jsonPayload struct {
		Settings map[string]bool `json:"settings"`
	}
	if len(body) > 0 && json.Unmarshal(body, &jsonPayload) == nil && jsonPayload.Settings != nil {
		for k, v := range jsonPayload.Settings {
			prefs[k] = v
		}
	} else {
		// Fall back to form values (a direct form POST).
		_ = r.ParseForm()
		for k, vs := range r.PostForm {
			if len(vs) == 0 {
				continue
			}
			switch vs[0] {
			case "1", "on", "true", "yes":
				prefs[k] = true
			default:
				prefs[k] = false
			}
		}
	}
	subscriptions.Set(u.UID, prefs)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"settings": prefs,
	})
}

// handleAccountSubscriptions serves GET account/subscriptions — reads back the
// caller's stored notification preferences (empty {} when none saved yet).
func handleAccountSubscriptions(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "account/subscriptions: unauthenticated"), nil)
		return
	}
	u, _ := users.ByUsername(username)
	prefs := map[string]bool{}
	if u != nil {
		if stored, ok := subscriptions.Get(u.UID); ok {
			prefs = stored
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"settings": prefs,
	})
}
