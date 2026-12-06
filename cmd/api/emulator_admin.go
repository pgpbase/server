// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// activeMerkle is the process's merkle signer, for /kbfs_roots.
var activeMerkle atomic.Pointer[MerkleSigner]

// emulatorAdminMux registers the side-channel /__emulator/* admin endpoints.
// These are NOT part of the Keybase API surface; they exist so test harnesses
// (cmd/integration-test/) can seed state directly into the stores without
// going through the daemon's sigchain-signing path (which the emulator can't
// satisfy). Documented in cmd/api/README.md.
//
// The mux is mounted under "/__emulator/" in main.go; this function returns
// a handler that dispatches on the trimmed path (e.g. "seed_device").
func emulatorAdminMux(users *UserStore, teams *TeamStore) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/seed_device", func(w http.ResponseWriter, r *http.Request) {
		handleSeedDevice(w, r, users)
	})
	mux.HandleFunc("/seed_team", func(w http.ResponseWriter, r *http.Request) {
		handleSeedTeam(w, r, teams)
	})
	mux.HandleFunc("/seed_home_todo", func(w http.ResponseWriter, r *http.Request) {
		handleSeedHomeTodo(w, r, users)
	})
	mux.HandleFunc("/seed_home_announcement", func(w http.ResponseWriter, r *http.Request) {
		handleSeedHomeAnnouncement(w, r, users)
	})
	mux.HandleFunc("/seed_special_key", func(w http.ResponseWriter, r *http.Request) {
		handleSeedSpecialKey(w, r)
	})
	mux.HandleFunc("/seed_problem_set", func(w http.ResponseWriter, r *http.Request) {
		handleSeedProblemSet(w, r, users)
	})
	mux.HandleFunc("/seed_stellar_asset", func(w http.ResponseWriter, r *http.Request) {
		handleSeedStellarAsset(w, r)
	})
	mux.HandleFunc("/seed_inflation_destination", func(w http.ResponseWriter, r *http.Request) {
		handleSeedInflationDestination(w, r)
	})
	mux.HandleFunc("/seed_teambot_box", func(w http.ResponseWriter, r *http.Request) {
		handleSeedTeambotBox(w, r)
	})
	mux.HandleFunc("/seed_pubsub_event", func(w http.ResponseWriter, r *http.Request) {
		handleSeedPubsubEvent(w, r)
	})
	mux.HandleFunc("/seed_endangered_tlf", func(w http.ResponseWriter, r *http.Request) {
		handleSeedEndangeredTLF(w, r)
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		handleEmulatorReset(w, r, users, teams)
	})
	mux.HandleFunc("/team_members", handleTeamMembers)
	mux.HandleFunc("/kbfs_roots", handleKBFSRoots)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeAdminError(w, http.StatusNotFound, "unknown admin endpoint: "+r.URL.Path)
	})
	return mux
}

type seedDeviceReq struct {
	Username   string `json:"username"`
	DeviceID   string `json:"device_id,omitempty"`
	Name       string `json:"name"`
	Type       string `json:"type"` // "desktop" | "mobile" | "backup"
	SigningKID string `json:"signing_kid"`
	EncryptKID string `json:"encrypt_kid"`
}

// handleSeedDevice writes one device record into the named user. Validates
// required fields, generates a DeviceID if absent, and returns the inserted
// record as JSON. No sigchain link is posted — this is a deliberate cheat,
// honestly labeled.
func handleSeedDevice(w http.ResponseWriter, r *http.Request, users *UserStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedDeviceReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Username == "" {
		writeAdminError(w, http.StatusBadRequest, "username required")
		return
	}
	if req.SigningKID == "" || req.EncryptKID == "" {
		writeAdminError(w, http.StatusBadRequest, "signing_kid and encrypt_kid required")
		return
	}
	if req.Type == "" {
		req.Type = "desktop"
	}
	if req.Name == "" {
		req.Name = "test-" + req.Type
	}
	if req.DeviceID == "" {
		req.DeviceID = newDeviceID(req.Type)
	}
	d := &Device{
		DeviceID:   req.DeviceID,
		Name:       req.Name,
		Type:       req.Type,
		SigningKID: req.SigningKID,
		EncryptKID: req.EncryptKID,
		CTime:      time.Now().Unix(),
		Status:     0,
	}
	if err := users.AddDevice(req.Username, d); err != nil {
		writeAdminError(w, http.StatusNotFound, err.Error())
		return
	}
	log.Printf("seed_device: %s ← %s (%s, %s)", req.Username, d.DeviceID, d.Type, d.Name)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"device": map[string]interface{}{
			"device_id":   d.DeviceID,
			"name":        d.Name,
			"type":        d.Type,
			"signing_kid": d.SigningKID,
			"encrypt_kid": d.EncryptKID,
			"ctime":       d.CTime,
		},
	})
}

type seedTeamMember struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

type seedTeamReq struct {
	Name     string           `json:"name"`
	Members  []seedTeamMember `json:"members"`
	OpenJoin bool             `json:"open_join,omitempty"`
}

// handleSeedTeam creates or upserts a team with the given members. Same shape
// as TeamStore.Seed(). Returns the team's ID.
func handleSeedTeam(w http.ResponseWriter, r *http.Request, teams *TeamStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedTeamReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Name == "" {
		writeAdminError(w, http.StatusBadRequest, "name required")
		return
	}
	members := make(map[string]string, len(req.Members))
	for _, m := range req.Members {
		if m.Username == "" || m.Role == "" {
			writeAdminError(w, http.StatusBadRequest, "every member needs username + role")
			return
		}
		members[m.Username] = m.Role
	}
	t := &Team{Name: req.Name, Members: members, OpenJoin: req.OpenJoin}
	teams.Add(t)
	log.Printf("seed_team: %s (%d members)", t.Name, len(members))
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"team_id": t.ID,
		"name":    t.Name,
	})
}

type seedHomeTodoReq struct {
	Username string `json:"username"`
	TodoType int    `json:"todo_type"`
}

// handleSeedHomeTodo appends a HomeScreenTodoType entry to the named
// user's homeStore.Todos so the next GET /home surfaces it in items[].
// Lets integration tests close the dormant pair POST /home/todo/skip
// → GET /home (items pruned) without modeling the upstream server's
// real "decide what todos this user should see" pipeline (account
// state walk, device count, proof count, etc.).
//
// JSON body: {username, todo_type}. todo_type maps to keybase1.
// HomeScreenTodoType ints (1=BIO, 3=DEVICE, 4=FOLLOW, etc. — see
// protocol/keybase1/home.go:298). Idempotent: re-seeding the same
// type is a no-op.
func handleSeedHomeTodo(w http.ResponseWriter, r *http.Request, users *UserStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedHomeTodoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Username == "" {
		writeAdminError(w, http.StatusBadRequest, "username required")
		return
	}
	if _, ok := users.ByUsername(req.Username); !ok {
		writeAdminError(w, http.StatusNotFound, "unknown user: "+req.Username)
		return
	}
	if req.TodoType <= 0 {
		writeAdminError(w, http.StatusBadRequest, "todo_type must be > 0")
		return
	}
	homeState.addTodo(req.Username, req.TodoType)
	log.Printf("seed_home_todo: %s ← todo type=%d", req.Username, req.TodoType)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ok",
		"username":  req.Username,
		"todo_type": req.TodoType,
	})
}

type seedHomeAnnouncementReq struct {
	Username     string `json:"username"`
	ID           int    `json:"id"`
	Version      int    `json:"version"`
	AppLink      int    `json:"app_link"`
	ConfirmLabel string `json:"confirm_label"`
	Dismissable  bool   `json:"dismissable"`
	IconURL      string `json:"icon_url"`
	Text         string `json:"text"`
	URL          string `json:"url"`
}

// handleSeedHomeAnnouncement appends or upserts a HomeScreenAnnouncement
// on the named user's homeStore. Idempotent on ID: re-seeding with the
// same ID overwrites in place (lets a probe update Text/URL without
// duplicating the entry). Letting integration tests close the dormant
// pair POST /home/todo/skip?announcement=<id> → GET /home (items
// pruned) without modeling the upstream server's "decide what
// announcements to push" pipeline (which lives behind the keybase.io
// admin console — desktop releases, security notices, etc.).
//
// JSON body: {username, id, version, app_link, confirm_label,
// dismissable, icon_url, text, url}. The body fields map 1:1 to
// keybase1.HomeScreenAnnouncement (protocol/keybase1/home.go:272).
func handleSeedHomeAnnouncement(w http.ResponseWriter, r *http.Request, users *UserStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedHomeAnnouncementReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Username == "" {
		writeAdminError(w, http.StatusBadRequest, "username required")
		return
	}
	if _, ok := users.ByUsername(req.Username); !ok {
		writeAdminError(w, http.StatusNotFound, "unknown user: "+req.Username)
		return
	}
	if req.ID <= 0 {
		writeAdminError(w, http.StatusBadRequest, "id must be > 0")
		return
	}
	homeState.addAnnouncement(req.Username, &homeAnnouncementRec{
		ID:           req.ID,
		Version:      req.Version,
		AppLink:      req.AppLink,
		ConfirmLabel: req.ConfirmLabel,
		Dismissable:  req.Dismissable,
		IconURL:      req.IconURL,
		Text:         req.Text,
		URL:          req.URL,
	})
	log.Printf("seed_home_announcement: %s ← announcement id=%d version=%d", req.Username, req.ID, req.Version)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "ok",
		"username": req.Username,
		"id":       req.ID,
	})
}

// handleEmulatorReset wipes everything that integration tests need to start
// from a known baseline: every user's devices, every team, every KV entry.
// Seeded users themselves stay so the daemon can still resolve alice/bob/carol.
type seedSpecialKeyReq struct {
	KID    string `json:"kid"`
	Bundle string `json:"bundle"` // armored PGP block (opaque to the emulator)
}

// handleSeedSpecialKey registers a (kid → armored bundle) pair in the
// package-level SpecialKeyStore so a subsequent GET key/special?kid=<kid>
// returns {bundle}. Lets integration tests exercise the special-key fetch
// path (libkb/special_keys.go::SpecialKeyRing.Load) without modeling
// keybase.io's blessed-key registry — the emulator does no PGP parsing, so
// the bundle is stored and served verbatim.
//
// JSON body: {kid, bundle}. Both required.
func handleSeedSpecialKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedSpecialKeyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.KID == "" {
		writeAdminError(w, http.StatusBadRequest, "kid required")
		return
	}
	if req.Bundle == "" {
		writeAdminError(w, http.StatusBadRequest, "bundle required")
		return
	}
	specialKeys.Set(req.KID, req.Bundle)
	log.Printf("seed_special_key: %s ← %d-byte bundle", req.KID, len(req.Bundle))
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"kid":    req.KID,
	})
}

type seedProblemSetReq struct {
	Username  string `json:"username"`
	KID       string `json:"kid"`
	TLFID     string `json:"tlf_id"`
	TLFName   string `json:"tlf_name"`
	Score     int    `json:"score"`
	IsPrivate bool   `json:"is_private"`
}

// handleSeedProblemSet appends a problem TLF to the named user's
// ProblemSetStore so a subsequent POST kbfs/problem_sets surfaces it in
// the {problem_set: {tlfs:[…]}} envelope. Lets integration tests exercise
// the rekey-poll read path without modeling the upstream server's real
// "which TLFs need rekeying" computation (key-generation walk against the
// user's active devices, all server-side).
//
// JSON body: {username, kid, tlf_id, tlf_name, score, is_private}.
// username + tlf_name required.
func handleSeedProblemSet(w http.ResponseWriter, r *http.Request, users *UserStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedProblemSetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Username == "" {
		writeAdminError(w, http.StatusBadRequest, "username required")
		return
	}
	if _, ok := users.ByUsername(req.Username); !ok {
		writeAdminError(w, http.StatusNotFound, "unknown user: "+req.Username)
		return
	}
	if req.TLFName == "" {
		writeAdminError(w, http.StatusBadRequest, "tlf_name required")
		return
	}
	problemSets.Add(req.Username, req.KID, ProblemTLFRec{
		TLFID:     req.TLFID,
		TLFName:   req.TLFName,
		Score:     req.Score,
		IsPrivate: req.IsPrivate,
	})
	log.Printf("seed_problem_set: %s ← tlf=%s", req.Username, req.TLFName)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "ok",
		"username": req.Username,
		"tlf_name": req.TLFName,
	})
}

type seedStellarAssetReq struct {
	Type           string `json:"type"`
	Code           string `json:"code"`
	Issuer         string `json:"issuer"`
	VerifiedDomain string `json:"verified_domain"`
	IssuerName     string `json:"issuer_name"`
	Desc           string `json:"desc"`
	InfoURL        string `json:"info_url"`
}

// handleSeedStellarAsset adds an asset to the global StellarAssetRegistry so
// stellar/list_popular_assets + stellar/fuzzy_asset_search surface it. Lets
// integration tests exercise the add-trustline picker read path without
// modeling keybase.io's curated asset list.
//
// JSON body: {type, code, issuer, verified_domain, issuer_name, desc,
// info_url}. code required.
func handleSeedStellarAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedStellarAssetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Code == "" {
		writeAdminError(w, http.StatusBadRequest, "code required")
		return
	}
	stellarAssets.Add(StellarAsset{
		Type:           req.Type,
		Code:           req.Code,
		Issuer:         req.Issuer,
		VerifiedDomain: req.VerifiedDomain,
		IssuerName:     req.IssuerName,
		Desc:           req.Desc,
		InfoUrl:        req.InfoURL,
	})
	log.Printf("seed_stellar_asset: %s/%s", req.Code, req.Issuer)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"code":   req.Code,
	})
}

type seedInflationDestinationReq struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	Recommended bool   `json:"recommended"`
	AccountID   string `json:"account_id"`
	URL         string `json:"url"`
}

// handleSeedInflationDestination adds a predefined inflation destination to
// the global InflationDestinationRegistry so stellar/inflation_destinations
// surfaces it. Lets integration tests exercise the inflation-vote picker
// read path without modeling keybase.io's curated validator list.
//
// JSON body: {tag, name, recommended, account_id, url}. tag required.
func handleSeedInflationDestination(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedInflationDestinationReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Tag == "" {
		writeAdminError(w, http.StatusBadRequest, "tag required")
		return
	}
	inflationDestinations.Add(PredefinedInflationDestination{
		Tag:         req.Tag,
		Name:        req.Name,
		Recommended: req.Recommended,
		AccountID:   req.AccountID,
		Url:         req.URL,
	})
	log.Printf("seed_inflation_destination: %s (%s)", req.Tag, req.Name)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"tag":    req.Tag,
	})
}

type seedTeambotBoxReq struct {
	TeamID      string `json:"team_id"`
	Application int    `json:"application"`
	Generation  int    `json:"generation"`
	Box         string `json:"box"`
	Sig         string `json:"sig"`
}

// handleSeedTeambotBox registers a boxed teambot key in the TeambotBoxStore
// so a subsequent GET teambot/box?team_id&application&generation returns
// {result: {box, sig}}. Lets integration tests exercise the bot-key fetch
// path (teambot/bot_keyer.go::remoteFetch) without modeling keybase.io's
// bot-key minting — the emulator stores and serves the box verbatim.
//
// JSON body: {team_id, application, generation, box, sig}. team_id + box
// required.
func handleSeedTeambotBox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedTeambotBoxReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.TeamID == "" {
		writeAdminError(w, http.StatusBadRequest, "team_id required")
		return
	}
	if req.Box == "" {
		writeAdminError(w, http.StatusBadRequest, "box required")
		return
	}
	teambotBoxes.Set(req.TeamID, req.Application, req.Generation, TeambotBoxRecord{
		Box: req.Box,
		Sig: req.Sig,
	})
	log.Printf("seed_teambot_box: %s app=%d gen=%d", req.TeamID, req.Application, req.Generation)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"team_id": req.TeamID,
	})
}

type seedPubsubEventReq struct {
	Feed string `json:"feed"`
	UID  string `json:"uid"`
}

// handleSeedPubsubEvent injects a cache-invalidation event onto a feed in the
// PubsubEventBus so a subsequent GET pubsub/poll?feed&last_sync_stamp surfaces
// it. Lets integration tests exercise the daemon's PollForChanges cursor
// semantics without modeling keybase.io's server-side key-mutation pipeline.
//
// JSON body: {feed, uid}. feed required.
func handleSeedPubsubEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedPubsubEventReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Feed == "" {
		writeAdminError(w, http.StatusBadRequest, "feed required")
		return
	}
	seq := pubsubBus.Add(req.Feed, req.UID)
	log.Printf("seed_pubsub_event: %s ← uid=%s seq=%d", req.Feed, req.UID, seq)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"feed":   req.Feed,
		"seq":    seq,
	})
}

type seedEndangeredTLFReq struct {
	TargetDeviceID string `json:"target_device_id"`
	TLFID          string `json:"tlf_id"`
	TLFName        string `json:"tlf_name"`
	IsPrivate      bool   `json:"is_private"`
}

// handleSeedEndangeredTLF records a TLF that would become unreadable if the
// given target device were revoked, so a subsequent GET
// kbfs/unkeyed_tlfs_from_pair?target_device_id surfaces it. Lets integration
// tests exercise the pre-revoke warning path
// (RekeyHandler2.GetRevokeWarning) without modeling keybase.io's TLF
// key-coverage computation.
//
// JSON body: {target_device_id, tlf_id, tlf_name, is_private}.
// target_device_id + tlf_name required.
func handleSeedEndangeredTLF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req seedEndangeredTLFReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.TargetDeviceID == "" {
		writeAdminError(w, http.StatusBadRequest, "target_device_id required")
		return
	}
	if req.TLFName == "" {
		writeAdminError(w, http.StatusBadRequest, "tlf_name required")
		return
	}
	endangeredTLFs.Add(req.TargetDeviceID, EndangeredTLF{
		ID:        req.TLFID,
		Name:      req.TLFName,
		IsPrivate: req.IsPrivate,
	})
	log.Printf("seed_endangered_tlf: device=%s ← tlf=%s", req.TargetDeviceID, req.TLFName)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":           "ok",
		"target_device_id": req.TargetDeviceID,
		"tlf_name":         req.TLFName,
	})
}

// handleTeamMembers answers GET /__emulator/team_members?team_id=<id> with
// the team's current roles as {"status":"ok","team_id":..,"roles":{"<uid>":
// <role>}}, role numbers as keybase1.TeamRole (1=reader, 2=writer, 3=admin,
// 4=owner, 5=bot, 6=restricted_bot), parent-team admins included as implicit
// admins and removed members left out. ?tlf_id=<id> instead names a team
// folder: a team-backed TLF ID is the team ID with its last two bytes
// replaced by epoch and type (kbfs/tlf.MakeIDFromTeam), so the team whose ID
// shares the first 14 bytes is the folder's team; no match (or more than
// one) gives an empty team_id. The kbfs server calls this (-api-url) to
// decide team-folder access. An unknown team has no members.
func handleTeamMembers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAdminError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	q := r.URL.Query()
	teamID := strings.ToLower(strings.TrimSpace(q.Get("team_id")))
	tlfID := strings.ToLower(strings.TrimSpace(q.Get("tlf_id")))
	if (teamID == "") == (tlfID == "") {
		writeAdminError(w, http.StatusBadRequest, "exactly one of team_id, tlf_id required")
		return
	}
	sc := activeSigchain.Load()
	if tlfID != "" {
		if len(tlfID) != 32 {
			writeAdminError(w, http.StatusBadRequest, "tlf_id must be 32 hex digits")
			return
		}
		if sc != nil {
			ids, _ := sc.TeamChainTails()
			for _, id := range ids {
				if id = strings.ToLower(id); len(id) == 32 && id[:28] == tlfID[:28] {
					if teamID != "" {
						teamID = "" // ambiguous: grant nothing
						break
					}
					teamID = id
				}
			}
		}
	}
	roles := map[string]int{}
	if sc != nil && teamID != "" {
		for uid, role := range teamMemberRoles(sc, teamID, map[string]bool{}) {
			if role != 0 {
				roles[uid] = role
			}
		}
	}
	ptkKID := ""
	if sc != nil && teamID != "" {
		ptkKID = teamPTKEncryptionKID(sc, teamID)
	}
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":             "ok",
		"team_id":            teamID,
		"roles":              roles,
		"ptk_encryption_kid": ptkKID,
	})
}

// teamPTKEncryptionKID is the encryption KID of the team's newest per-team
// key (body.team.per_team_key of its links), "" if none. The kbfs server
// seals team folders' merkle leaves to it, which the daemon opens with the
// team key (keybase1 TryDecryptWithTeamKey).
func teamPTKEncryptionKID(sc *SigchainStore, teamID string) string {
	kid, gen := "", 0
	for _, link := range sc.TeamLinks(teamID) {
		if link == nil || link.SigInner == "" {
			continue
		}
		var parsed struct {
			Body struct {
				Team struct {
					PerTeamKey *struct {
						Generation    int    `json:"generation"`
						EncryptionKID string `json:"encryption_kid"`
					} `json:"per_team_key"`
				} `json:"team"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(link.SigInner), &parsed) != nil {
			continue
		}
		if k := parsed.Body.Team.PerTeamKey; k != nil && k.EncryptionKID != "" && k.Generation >= gen {
			kid, gen = k.EncryptionKID, k.Generation
		}
	}
	return kid
}

// handleKBFSRoots answers POST /__emulator/kbfs_roots: the kbfs server
// commits its newest KBFS merkle roots, {"private"|"public"|"privateteam":
// {"root":"<hex msgpack kbfsmd.MerkleRoot>","version":<kbfs seqno>}}, and
// gets back the seqno and hash_meta of the main merkle root minted to carry
// them (body.kbfs), which it serves from findNextMD.
func handleKBFSRoots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	m := activeMerkle.Load()
	if m == nil {
		writeAdminError(w, http.StatusServiceUnavailable, "no merkle signer")
		return
	}
	var body map[string]struct {
		Root    string `json:"root"`
		Version int64  `json:"version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	roots := map[string]kbfsHash{}
	for name, c := range body {
		raw, err := hex.DecodeString(c.Root)
		if err != nil || len(raw) == 0 || c.Version <= 0 {
			writeAdminError(w, http.StatusBadRequest, "bad root for "+name)
			return
		}
		v := c.Version
		// keybase1.KBFSRootHash reads base64.
		roots[name] = kbfsHash{Root: base64.StdEncoding.EncodeToString(raw), Version: &v}
	}
	seqno, hashMeta, err := m.RecordKBFSRoots(roots)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("admin: kbfs_roots %d tree(s) -> merkle seqno %d", len(roots), seqno)
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ok",
		"seqno":     seqno,
		"hash_meta": hashMeta,
	})
}

func handleEmulatorReset(w http.ResponseWriter, r *http.Request, users *UserStore, teams *TeamStore) {
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	users.ClearDevices()
	// Drop all teams and re-seed the defaults.
	fresh := NewTeamStore()
	fresh.Seed()
	snap, err := fresh.Snapshot()
	if err == nil {
		_ = teams.Restore(snap)
	}
	// Wipe every auxiliary store (per-user blocks, retention, etc.) the
	// API completeness work added. Without this, integration tests that
	// POST /reset to retry a scenario would carry over wot vouches,
	// phone-number entries, etc. from the prior run.
	resetAuxiliaryStores()
	log.Print("emulator reset: cleared devices + teams + auxiliary stores")
	writeAdminJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
}

// newDeviceID mints a 32-hex DeviceID. The suffix encodes the device kind
// per upstream protocol/keybase1: "18" for a regular device, "16" for a
// paper key (backup).
func newDeviceID(deviceType string) string {
	b := make([]byte, 15)
	_, _ = rand.Read(b)
	suffix := "18"
	if strings.ToLower(deviceType) == "backup" {
		suffix = "16"
	}
	return hex.EncodeToString(b) + suffix
}

func writeAdminJSON(w http.ResponseWriter, code int, body map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func writeAdminError(w http.ResponseWriter, code int, msg string) {
	writeAdminJSON(w, code, map[string]interface{}{
		"status": "error",
		"error":  msg,
	})
}
