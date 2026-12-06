// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// teamHandlerFunc carries the team store as an extra dep.
type teamHandlerFunc func(w http.ResponseWriter, r *http.Request, _ *UserStore, sessions *Sessions, teams *TeamStore)

// handleTeamExists serves `team/exists?teamName=X`.
//
// Response body fields: {exists: bool, sc: <int status code>}
func handleTeamExists(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, teams *TeamStore) {
	name := r.URL.Query().Get("teamName")
	exists := teams.Exists(name)
	// Upstream teams.go::GetUntrustedTeamExists decodes the `sc` field into
	// a keybase1.StatusCode that callers store on UntrustedTeamExistsResult.
	// For the "team not found" case the spec status is SCTeamNotFound (2614),
	// not SCNotFound (901) — the 901 stand-in worked because no caller
	// branches on this specific value today, but the canonical code is the
	// load-bearing contract.
	sc := SCOk
	if !exists {
		sc = SCTeamNotFound
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"exists": exists,
		"sc":     sc,
	})
}

// handleTeamStorage serves GET, POST and DELETE on `team/storage`
// (service/kvstore.go).
//
//	GET    ?team_id=&namespace=&entry_key=
//	POST   the same plus ciphertext, revision, ciphertext_version, team_key_gen
//	DELETE the same plus revision (stores an empty ciphertext at that revision)
//
// Only the team's explicit members may read; writers and above may write
// or delete, as for team folders.
func handleTeamStorage(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	caller, deviceID, ok := identifyCallerDevice(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	parseFormAnyMethod(r)
	teamID := r.FormValue("team_id")
	namespace := r.FormValue("namespace")
	entryKey := r.FormValue("entry_key")
	minRole := 1 // reader
	if r.Method != http.MethodGet {
		minRole = 2 // writer
	}
	if !teamStorageAllowed(teamID, caller.UID, minRole) {
		writeEnvelope(w, http.StatusOK, AppStatus{Code: 2623, Name: "TEAM_READ_ERROR",
			Desc: "You are not a member of this team"}, nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		entry, ok := teams.GetKV(teamID, namespace, entryKey)
		if !ok {
			// For a missing entry the daemon's serverFetch expects
			// success with revision=0 + empty ciphertext, not
			// SCNotFound — kvstore PutKVEntry calls GET to learn
			// the current revision before writing (kvstore.go:195)
			// and errors out on any GET failure. Return the
			// "empty entry" shape so the daemon advances to
			// revision=1 on first put.
			// UID + device_id must be valid hex (16 + 16 bytes) so
			// keybase1.UID's UnmarshalJSON doesn't reject the
			// empty-entry envelope. A zero-filled placeholder is
			// acceptable for the new-entry case because the
			// revision=0 short-circuit in the daemon ignores them
			// (no boxer.Unbox is invoked).
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"team_id":        teamID,
				"namespace":      namespace,
				"entry_key":      entryKey,
				"team_key_gen":   0,
				"revision":       0,
				"ciphertext":     nil,
				"format_version": 1,
				"uid":            "00000000000000000000000000000000",
				"eldest_seqno":   0,
				"device_id":      "00000000000000000000000000000000",
			})
			return
		}
		var ciphertext interface{} = entry.Ciphertext
		if entry.Ciphertext == "" {
			ciphertext = nil // deleted
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"team_id":        entry.TeamID,
			"namespace":      entry.Namespace,
			"entry_key":      entry.EntryKey,
			"team_key_gen":   entry.KeyGen,
			"revision":       entry.Revision,
			"ciphertext":     ciphertext,
			"format_version": 1,
			"uid":            entry.WriterUID,
			"eldest_seqno":   entry.WriterEldestSeqno,
			"device_id":      entry.WriterDeviceID,
		})
	case http.MethodPost, http.MethodDelete:
		keyGen, _ := strconv.Atoi(r.FormValue("team_key_gen"))
		revision, _ := strconv.Atoi(r.FormValue("revision"))
		entry := &TeamKVEntry{
			TeamID:            teamID,
			Namespace:         namespace,
			EntryKey:          entryKey,
			KeyGen:            keyGen,
			Revision:          revision,
			WriterUID:         caller.UID,
			WriterEldestSeqno: caller.eldestSeqno(),
			WriterDeviceID:    deviceID,
		}
		if r.Method == http.MethodPost {
			entry.Ciphertext = r.FormValue("ciphertext")
		} else if prev, ok := teams.GetKV(teamID, namespace, entryKey); ok {
			// DELETE sends no team_key_gen; the daemon's cache refuses
			// an entry whose key generation went down, so the
			// tombstone keeps the last one.
			entry.KeyGen = prev.KeyGen
		}
		stored, err := teams.PutKV(entry)
		if err != nil {
			// Upstream kvstore/errors.go::NewKVRevisionError emits status
			// {code=2760, name="KVTeamStorageWrongRevision"} for the
			// out-of-date-revision branch, which service/kvstore.go
			// detects for its retry-with-revision logic.
			writeEnvelope(w, http.StatusOK,
				statusErr(SCTeamStorageWrongRevision, "KVTeamStorageWrongRevision", err.Error()),
				map[string]interface{}{"revision": stored})
			return
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"revision": stored,
		})
	default:
		writeEnvelope(w, http.StatusMethodNotAllowed,
			statusErr(SCInputError, "BAD_METHOD", "method not allowed: "+r.Method), nil)
	}
}

// parseFormAnyMethod is r.ParseForm that also reads a form body on DELETE:
// libkb sends DELETE arguments in the body (PrepareMethodWithBody), which
// net/http's ParseForm ignores for that method.
func parseFormAnyMethod(r *http.Request) {
	if r.Method == http.MethodDelete && r.Body != nil {
		r.Method = http.MethodPost
		_ = r.ParseForm()
		r.Method = http.MethodDelete
		return
	}
	_ = r.ParseForm()
}

// teamStorageAllowed reports whether uid holds at least minRole (1 reader,
// 2 writer) as an explicit member of teamID.
func teamStorageAllowed(teamID, uid string, minRole int) bool {
	sc := activeSigchain.Load()
	if sc == nil || teamID == "" {
		return false
	}
	return sc.TeamExplicitRoles(strings.ToLower(teamID))[strings.ToLower(uid)] >= minRole
}

// handleTeamStorageList serves `team/storage/list?team_id=...&namespace=...`
// to the team's explicit members.
func handleTeamStorageList(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	caller, ok := identifyCallerUser(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	teamID := r.URL.Query().Get("team_id")
	namespace := r.URL.Query().Get("namespace")
	if !teamStorageAllowed(teamID, caller.UID, 1) {
		writeEnvelope(w, http.StatusOK, AppStatus{Code: 2623, Name: "TEAM_READ_ERROR",
			Desc: "You are not a member of this team"}, nil)
		return
	}
	entries := teams.ListKV(teamID, namespace)
	out := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		out = append(out, map[string]interface{}{
			"entry_key": e.EntryKey,
			"revision":  e.Revision,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"team_id":    teamID,
		"namespace":  namespace,
		"entry_keys": out,
	})
}

// handleTeamBlocks serves `team/blocks` — list of team names the current user
// has blocked. Auth via identifyCaller so paperkey/oneshot daemons' NIST
// tokens work (legacy requireSession rejects those with SCBadSession).
func handleTeamBlocks(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/blocks: caller not identifiable"), nil)
		return
	}
	blocked := teams.Blocked()
	out := make([]map[string]interface{}, 0, len(blocked))
	for _, name := range blocked {
		// keybase1.TeamBlock's JSON tag for the name field is "fq_name"
		// (NOT "team_name", even though the Go field is TeamName) — the
		// daemon's TeamBlocksGet decodes per the json tag. Emitting
		// "team_name" leaves the daemon's TeamBlock.TeamName as the
		// empty string for every entry, so `keybase blocks list-teams`
		// renders a list of blank rows.
		out = append(out, map[string]interface{}{
			"fq_name": name,
			"ctime":   0,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"team_blocks": out,
	})
}

// handleTeamMentiondesc serves `team/mentiondesc` — UI autocomplete data for
// @-mentions of teams in chat. Real responses include member counts and last-
// active times; the emulator returns minimal records pulled from the seeded
// team list.
func handleTeamMentiondesc(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	teams.mu.RLock()
	defer teams.mu.RUnlock()
	out := make([]map[string]interface{}, 0, len(teams.byName))
	for _, t := range teams.byName {
		out = append(out, map[string]interface{}{
			"name":        t.Name,
			"num_members": len(t.Members),
			"open":        t.OpenJoin,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"teams": out,
	})
}

// handleTeamPageInfo serves GET team/page_info?name=<name> — the website's
// /team/<name> page data. Public (team pages are viewable by anyone): returns
// {exists, id, name, open_join, member_count, members:[{username, role}]} from
// the TeamStore read model, members ordered owner→admin→writer→reader then
// alphabetically. 404-style {exists:false} for an unknown team so the renderer
// can 404 the page.
func handleTeamPageInfo(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "team/page_info: missing name"), nil)
		return
	}
	t, ok := teams.ByName(name)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"exists": false})
		return
	}
	rank := map[string]int{"owner": 4, "admin": 3, "writer": 2, "reader": 1}
	members := make([]map[string]interface{}, 0, len(t.Members))
	for username, role := range t.Members {
		members = append(members, map[string]interface{}{"username": username, "role": role})
	}
	sort.Slice(members, func(i, j int) bool {
		ri, rj := rank[members[i]["role"].(string)], rank[members[j]["role"].(string)]
		if ri != rj {
			return ri > rj
		}
		return members[i]["username"].(string) < members[j]["username"].(string)
	})
	_, _, hasAvatar := teamAvatars.Get(t.Name)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"exists":       true,
		"id":           t.ID,
		"name":         t.Name,
		"open_join":    t.OpenJoin,
		"member_count": len(t.Members),
		"members":      members,
		"has_avatar":   hasAvatar,
	})
}

// keyPseudonymRecord is one stored pseudonym → key-info mapping
// kept around so a later GET can resolve the pseudonym back to its
// (user_or_team_id, app_id, key_gen, nonce) tuple. The daemon's
// libkb/key_pseudonym.go::GetKeyPseudonyms decodes the info struct
// in the response into a KeyPseudonymInfo + HMAC-verifies the
// pseudonym was produced by the same (id, app_id, key_gen, nonce)
// tuple; storing the POST body verbatim and emitting it on GET
// passes the round trip without us recomputing the HMAC.
type keyPseudonymRecord struct {
	UserOrTeamID string
	Application  int
	KeyGen       int
	Nonce        string
}

type keyPseudonymStore struct {
	mu      sync.RWMutex
	entries map[string]*keyPseudonymRecord // hex(pseudonym) → record
}

func newKeyPseudonymStore() *keyPseudonymStore {
	return &keyPseudonymStore{entries: map[string]*keyPseudonymRecord{}}
}

func (s *keyPseudonymStore) put(pseudonym string, rec *keyPseudonymRecord) {
	if pseudonym == "" || rec == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *rec
	s.entries[pseudonym] = &cp
}

func (s *keyPseudonymStore) get(pseudonym string) (*keyPseudonymRecord, bool) {
	if pseudonym == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.entries[pseudonym]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

var keyPseudonyms = newKeyPseudonymStore()

// handleTeamKeyPseudonym serves both GET and POST on
// /team/key_pseudonym. Mirrors upstream's libkb/key_pseudonym.go
// pair:
//
//	POST {key_pseudonyms: [{key_pseudonym, user_or_team_id,
//	      app_id, key_gen, nonce}]} → bare OK (the daemon's
//	      MakeAndPostKeyPseudonyms only reads status). Each entry
//	      stamps a (pseudonym → key-info) row into the store.
//	GET  ?key_pseudonyms=<csv-hex> → {key_pseudonyms: [{err|info}]}
//	      with one entry per input, preserving order (the daemon
//	      pairs by index). Hits in the store populate info,
//	      misses populate err.
//
// Before this change POST was accept-and-discard and GET emitted
// KEY_PSEUDONYM_NOT_FOUND for every input. The daemon's chat
// box-decode path needs the pseudonym → key-info round trip to
// route per-team key generations; even though chat server
// short-circuits the encrypted-payload path, fixing the round
// trip closes a real dormant POST→GET pair documented in libkb.
func handleTeamKeyPseudonym(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		// Upstream libkb/key_pseudonym.go::GetKeyPseudonyms validates
		// `len(res.KeyPseudonyms) != len(pnyms)` and errors out hard if
		// the counts disagree; emit one slot per input so the count check
		// passes whether the lookup hits or misses.
		inputs := splitCSV(r.URL.Query().Get("key_pseudonyms"))
		entries := make([]map[string]interface{}, 0, len(inputs))
		for _, p := range inputs {
			if rec, ok := keyPseudonyms.get(p); ok {
				entries = append(entries, map[string]interface{}{
					"err": nil,
					"info": map[string]interface{}{
						"user_or_team_id": rec.UserOrTeamID,
						"app_id":          rec.Application,
						"key_gen":         rec.KeyGen,
						"nonce":           rec.Nonce,
					},
				})
				continue
			}
			entries = append(entries, map[string]interface{}{
				"err": map[string]interface{}{
					"code": SCNotFound,
					"name": "KEY_PSEUDONYM_NOT_FOUND",
					"desc": "pseudonym not found",
				},
				"info": nil,
			})
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"key_pseudonyms": entries,
		})
	case http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			KeyPseudonyms []struct {
				Pseudonym    string `json:"key_pseudonym"`
				UserOrTeamID string `json:"user_or_team_id"`
				Application  int    `json:"app_id"`
				KeyGen       int    `json:"key_gen"`
				Nonce        string `json:"nonce"`
			} `json:"key_pseudonyms"`
		}
		_ = json.Unmarshal(body, &payload)
		for _, e := range payload.KeyPseudonyms {
			keyPseudonyms.put(e.Pseudonym, &keyPseudonymRecord{
				UserOrTeamID: e.UserOrTeamID,
				Application:  e.Application,
				KeyGen:       e.KeyGen,
				Nonce:        e.Nonce,
			})
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
	default:
		writeEnvelope(w, http.StatusMethodNotAllowed,
			statusErr(SCInputError, "BAD_METHOD", "method not allowed"), nil)
	}
}

// handleTeamGetInviteDetails serves `team/get_invite_details?invite_id=...`.
// Returns a minimal stub — the emulator doesn't track invites.
func handleTeamGetInviteDetails(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, _ *TeamStore) {
	inviteID := r.URL.Query().Get("invite_id")
	// Upstream protocol/keybase1/constants.go: SCTeamInviteBadToken = 2646
	// is the canonical "invite link is invalid/unknown" code. libkb/rpc_exim.go
	// maps it to TeamInviteBadTokenError so the daemon's seitan_invitelink.go
	// flow surfaces a specific "invalid link" message to the user rather than
	// generic NOT_FOUND.
	writeEnvelope(w, http.StatusOK,
		statusErr(SCTeamInviteBadToken, "TEAM_INVITE_BAD_TOKEN",
			"emulator does not track invites: "+inviteID),
		nil)
}

// handleTeamRejectInviteAcceptance serves `team/reject_invite_acceptance`.
// No-op.
func handleTeamRejectInviteAcceptance(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleTeamForUser serves `team/for_user` — returns the teams a UID is a
// member of. Upstream caller: teams/list.go::getTeamsListFromServer
// (called from ListAll, GetAnnotatedTeam, etc).
//
// Each entry mirrors keybase1.MemberInfo (teams.go:3253):
//
//	{uid, team_id, fq_name, is_implicit_team, is_open_team, role,
//	 member_count, allow_profile_promote, is_member_showcased}
//
// Role integers match keybase1.TeamRole — 0=none, 1=reader, 2=writer,
// 3=admin, 4=owner, 5=bot, 6=restricted_bot. Roles are read from the team
// chain player's state (SigchainStore.TeamMembershipsForUID).
//
// The caller's UID is read from the NIST blob (via identifyCaller) and
// used as the default target UID; a `uid=<hex>` query param overrides for
// the admin "list this user's teams" path. count_members and
// include_implicit_teams query flags are honored; root_team_id is ignored
// (we don't model subteams yet).
func handleTeamForUser(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	// Accept BOTH legacy session tokens AND NIST blobs — our paperkey-only
	// daemons authenticate via NIST and would otherwise hit BAD_SESSION
	// here, which the daemon surfaces as "Login required" along the chat
	// send path's feature-resolution sequence.
	callerName, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/for_user: unauthenticated caller"), nil)
		return
	}
	targetUID := r.URL.Query().Get("uid")
	if targetUID == "" {
		if u, ok := users.ByUsername(callerName); ok {
			targetUID = u.UID
		}
	}
	if targetUID == "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"teams": []interface{}{},
		})
		return
	}
	countMembers := r.URL.Query().Get("count_members") == "1"
	includeImplicit := r.URL.Query().Get("include_implicit_teams") == "1"

	memberships := sigchain.TeamMembershipsForUID(targetUID)
	teams := make([]map[string]interface{}, 0, len(memberships))
	for _, m := range memberships {
		if m.IsImplicitTeam && !includeImplicit {
			continue
		}
		name := sigchain.ExplicitTeamName(m.TeamID)
		// Skip teams whose name registry entry is missing — that's
		// either a never-registered team (shouldn't happen for
		// explicit teams that POST'd through handleSigMulti) or a
		// deleted team (DeleteExplicitTeam clears the name but
		// preserves the chain). The daemon's parsing rejects entries
		// with empty fq_name ("team names cannot be empty"), so
		// including a tombstoned subteam in the fan-out would error
		// the whole team/for_user response.
		if name == "" {
			continue
		}
		// MemberInfo wire shape (protocol/keybase1/teams.go:3253):
		// when ImplicitAncestorID is set, populate `implicit.role` +
		// `implicit.ancestor` AND zero the explicit `role` field so the
		// daemon's TeamTreeUnverified routes through the implicit-admin
		// branch (libkb's MemberInfo.role==NONE + Implicit!=nil pattern).
		// Without this the daemon would treat alice's implicit admin on
		// a subteam as if she had an explicit role there — usually
		// benign for show-tree but wrong for any caller that cares
		// about explicit-vs-implicit (e.g., displaying the membership
		// list in the team UI).
		entry := map[string]interface{}{
			"uid":                   targetUID,
			"team_id":               m.TeamID,
			"fq_name":               name,
			"is_implicit_team":      m.IsImplicitTeam,
			"is_open_team":          false,
			"role":                  m.Role,
			"allow_profile_promote": false,
			"is_member_showcased":   false,
		}
		if m.ImplicitAncestorID != "" {
			entry["role"] = 0
			entry["implicit"] = map[string]interface{}{
				"role":     m.Role,
				"ancestor": m.ImplicitAncestorID,
			}
		}
		if countMembers {
			entry["member_count"] = len(sigchain.TeamMembers(m.TeamID))
		}
		teams = append(teams, entry)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"teams": teams,
	})
}

// handleTeamTeammatesForUser serves `team/teammates_for_user` — the
// broader cousin of team/for_user. Upstream's getTeamsListFromServer
// (teams/list.go:22) hits THIS endpoint when called with all=true to
// emit a row per (team_member, team) pair across every team the caller
// is in. Response wraps each entry as a MemberInfo just like for_user;
// only the breadth changes.
func handleTeamTeammatesForUser(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	callerName, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/teammates_for_user: unauthenticated caller"), nil)
		return
	}
	callerUID := ""
	if u, ok := users.ByUsername(callerName); ok {
		callerUID = u.UID
	}
	if callerUID == "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"teams": []interface{}{},
		})
		return
	}
	countMembers := r.URL.Query().Get("count_members") == "1"
	includeImplicit := r.URL.Query().Get("include_implicit_teams") == "1"

	myMemberships := sigchain.TeamMembershipsForUID(callerUID)
	var rows []map[string]interface{}
	for _, m := range myMemberships {
		if m.IsImplicitTeam && !includeImplicit {
			continue
		}
		teamName := sigchain.ExplicitTeamName(m.TeamID)
		// Each row carries that member's own effective role in THIS team
		// (implicit admins as admin), not the caller's.
		members := sigchain.TeamRoles(m.TeamID)
		var mc int
		if countMembers {
			mc = len(members)
		}
		for otherUID, role := range members {
			row := map[string]interface{}{
				"uid":                   otherUID,
				"team_id":               m.TeamID,
				"fq_name":               teamName,
				"is_implicit_team":      m.IsImplicitTeam,
				"is_open_team":          false,
				"role":                  role,
				"allow_profile_promote": false,
				"is_member_showcased":   false,
			}
			if countMembers {
				row["member_count"] = mc
			}
			rows = append(rows, row)
		}
	}
	if rows == nil {
		rows = []map[string]interface{}{}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"teams": rows,
	})
}

// handleDowngradeTeam serves POST /downgrade/team — the daemon's
// remove-member / demote / leave flows call RequestDowngradeLeaseByTeam
// (libkb/downgrade_leases.go:96) to acquire a "downgrade lease" before
// posting the change_membership link that drops a member. The lease
// pins a specific merkle seqno; on production this is the gating
// mechanism for atomic transition (the server verifies no concurrent
// change happened to that team between lease acquisition and link
// post). For the emulator we don't model concurrency, so we issue a
// lease against the current merkle seqno and the daemon's subsequent
// sig/multi is accepted as-is.
//
// Response per libkb.Lease (downgrade_leases.go:37):
//
//	{merkle_seqno: <int>, downgrade_lease_id: <hex>, hash_meta: <hex>}
//
// The daemon then calls MerkleClient.FetchRootFromServerByMinSeqno with
// merkle_seqno, which goes through merkle/root.json — already wired.
// Without this endpoint, `keybase team remove-member` errors with
// "404 Not Found" before ever reaching sig/multi.
func handleDowngradeTeam(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, merkle *MerkleSigner) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "downgrade/team requires POST"), nil)
		return
	}
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "downgrade/team: unauthenticated caller"), nil)
		return
	}
	seqno := merkle.CurrentSeqno()
	hashMeta := ""
	if env, ok := merkle.HistoricalEnvelope(seqno); ok {
		hashMeta, _ = env["hash_meta"].(string)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"merkle_seqno":       seqno,
		"downgrade_lease_id": randomHex(16),
		"hash_meta":          hashMeta,
	})
}

// handleDowngradeCancel serves POST /downgrade/cancel — releases a
// downgrade lease without posting the gated link. The daemon calls this
// on error paths; we accept-and-discard since we never modeled the
// lease state in the first place.
func handleDowngradeCancel(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "downgrade/cancel requires POST"), nil)
		return
	}
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "downgrade/cancel: unauthenticated caller"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// renderAccessRequest builds the wire envelope for one
// TeamAccessRequest, matching upstream's accessRequest decoder
// (teams/service_helper.go:1469). Used by team/{access_requests, laar}.
func renderAccessRequest(req *TeamAccessRequest) map[string]interface{} {
	// upstream's accessRequest.Ctime is time.Time (decoded from RFC
	// 3339), not unix-int. Emit the same shape.
	return map[string]interface{}{
		"fq_name":  req.FQName,
		"team_id":  req.TeamID,
		"uid":      req.UID,
		"username": req.Username,
		"ctime":    time.Unix(req.CTime, 0).UTC().Format(time.RFC3339),
	}
}

// handleTeamRequestAccess serves POST `team/request_access`
// (teams/service_helper.go:1409). The daemon's RequestAccess posts
// {team: <name>}; we resolve the team via TeamStore.ByName, record
// the request keyed by (team_id, caller_uid), and surface it via
// team/{access_requests, laar, my_access_requests}.
//
// Before this change: accept-and-discard. The desktop UI's
// "request to join" button silently succeeded but no admin could
// see the request and the requester's own pending-list was always
// empty.
//
// Response: {is_open: <bool>} so the daemon's caller can decide
// whether the user has auto-joined an open team or is waiting on
// admin review. Real Keybase auto-joins open teams via a server-
// side flow; we just emit the bit so the UI can branch.
func handleTeamRequestAccess(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	teamName := r.FormValue("team")
	// Empty team: legacy smoke probes call apicall POST
	// team/request_access with no args expecting a bare OK; preserve
	// that quiet no-op rather than returning SCInputError. Real
	// upstream rejects, but the daemon's CLI always populates `team`,
	// so the only callers that hit this path are diagnostic apicalls.
	if teamName == "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"is_open": false,
		})
		return
	}
	caller, _ := users.ByUsername(username)
	team, found := teams.ByName(teamName)
	isOpen := false
	if found {
		isOpen = team.OpenJoin
		if caller != nil {
			teams.RecordAccessRequest(&TeamAccessRequest{
				TeamID:   team.ID,
				FQName:   team.Name,
				UID:      caller.UID,
				Username: username,
				CTime:    time.Now().Unix(),
			})
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"is_open": isOpen,
	})
}

// handleTeamAccessRequests serves GET `team/access_requests`
// (teams/service_helper.go:1497). Lists pending join requests for a
// single team. Response shape per accessRequestList: {requests:
// [accessRequest, …]}. The daemon's RBAC happens client-side; we
// surface every recorded request for the named team so the admin
// UI can render them.
//
// Args: team (name).
func handleTeamAccessRequests(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/access_requests: caller not identifiable"), nil)
		return
	}
	teamName := r.URL.Query().Get("team")
	if teamName == "" {
		teamName = r.FormValue("team")
	}
	requests := []interface{}{}
	if team, ok := teams.ByName(teamName); ok {
		for _, req := range teams.AccessRequestsByTeam(team.ID) {
			requests = append(requests, renderAccessRequest(req))
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"requests": requests,
	})
}

// handleTeamLaar serves GET `team/laar` (teams/service_helper.go:1500).
// "List all access requests" across every team the caller could
// admin. Same response shape as team/access_requests but unscoped.
// The emulator's permissive RBAC surfaces every recorded request;
// the desktop UI filters down to teams the caller administers
// client-side.
func handleTeamLaar(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/laar: caller not identifiable"), nil)
		return
	}
	requests := []interface{}{}
	for _, req := range teams.AllAccessRequests() {
		requests = append(requests, renderAccessRequest(req))
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"requests": requests,
	})
}

// handleTeamMyAccessRequests serves GET `team/my_access_requests`
// (teams/service_helper.go:1556). The caller's own pending join
// requests across all teams. Decoded by upstream into a slim shape:
// {fq_name, team_id} per request — no requester fields since the
// caller is asking about themselves.
func handleTeamMyAccessRequests(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	requests := []interface{}{}
	if caller, found := users.ByUsername(username); found {
		for _, req := range teams.AccessRequestsByUID(caller.UID) {
			requests = append(requests, map[string]interface{}{
				"fq_name": req.FQName,
				"team_id": req.TeamID,
			})
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"requests": requests,
	})
}

// handleTeamDenyAccess serves POST `team/deny_access`
// (teams/service_helper.go:1588). Admin rejects a pending join
// request. Args: team (name), uid. Removes the matching entry
// from the access-request store; subsequent GETs to
// team/{access_requests, laar, my_access_requests} no longer
// surface it. Stale-pair denies are bare OK (the daemon's
// notifyNoChainChange after the post never checks server status
// beyond the libkb.AppStatusEmbed shell).
func handleTeamDenyAccess(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	teamName := r.FormValue("team")
	uid := r.FormValue("uid")
	if team, ok := teams.ByName(teamName); ok && uid != "" {
		teams.DenyAccessRequest(team.ID, uid)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// teamShowcaseRecord mirrors upstream keybase1.TeamShowcase
// (protocol/keybase1/teams.go:3583): per-team showcase state set by
// POST /team/team_showcase, read by GET /team/get?showcase_only=1.
// Description is a pointer so we can tell "never set" from "set and
// then cleared" — upstream's wire format uses pointer-as-presence
// for both fields and the daemon's "edit description" UI distinguishes
// the two states ("set a description" button vs. show-current).
type teamShowcaseRecord struct {
	IsShowcased       bool
	Description       *string
	SetByUID          string
	AnyMemberShowcase bool
}

type teamShowcaseStore struct {
	mu      sync.RWMutex
	entries map[string]*teamShowcaseRecord // team_id → record
}

func newTeamShowcaseStore() *teamShowcaseStore {
	return &teamShowcaseStore{entries: map[string]*teamShowcaseRecord{}}
}

// set applies a partial-update (nil pointer = leave alone) and
// returns true on success. Mirrors upstream SetTeamShowcase's
// HTTPArgs contract (showcase_helper.go:93) where only the fields
// with non-nil pointers get put on the wire. clearDescription wins
// over a non-nil description arg — matches upstream's "send EITHER
// description OR clear_description=true" dialect.
func (s *teamShowcaseStore) set(teamID string, isShowcased *bool, description *string, clearDescription bool, anyMemberShowcase *bool, setByUID string) bool {
	if teamID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.entries[teamID]
	if rec == nil {
		rec = &teamShowcaseRecord{}
		s.entries[teamID] = rec
	}
	if isShowcased != nil {
		rec.IsShowcased = *isShowcased
	}
	switch {
	case clearDescription:
		rec.Description = nil
	case description != nil:
		cp := *description
		rec.Description = &cp
	}
	if anyMemberShowcase != nil {
		rec.AnyMemberShowcase = *anyMemberShowcase
	}
	if setByUID != "" {
		rec.SetByUID = setByUID
	}
	return true
}

// get returns a deep-copy snapshot of the record, or nil when no
// POST has touched the team. Caller-owned (mutating Description on
// the returned value doesn't leak back to the store).
func (s *teamShowcaseStore) get(teamID string) *teamShowcaseRecord {
	if teamID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec := s.entries[teamID]
	if rec == nil {
		return nil
	}
	cp := *rec
	if rec.Description != nil {
		desc := *rec.Description
		cp.Description = &desc
	}
	return &cp
}

var teamShowcases = newTeamShowcaseStore()

// renderTeamShowcase emits the JSON wire shape upstream's
// keybase1.TeamShowcase expects. Nil record → all-defaults envelope
// (matches the "team has no recorded showcase state" branch — the
// daemon's decoder reads the zero TeamShowcase identically).
func renderTeamShowcase(rec *teamShowcaseRecord) map[string]interface{} {
	out := map[string]interface{}{
		"is_showcased":        false,
		"any_member_showcase": false,
	}
	if rec == nil {
		return out
	}
	out["is_showcased"] = rec.IsShowcased
	out["any_member_showcase"] = rec.AnyMemberShowcase
	if rec.Description != nil {
		out["description"] = *rec.Description
	}
	if rec.SetByUID != "" {
		out["set_by_uid"] = rec.SetByUID
	}
	return out
}

// handleTeamTeamShowcase serves POST /team/team_showcase
// (teams/showcase_helper.go:93). Admin sets the team-wide showcase
// settings (visible on the team's public profile + on member
// profile cards). Partial update — only the fields the daemon
// includes in HTTPArgs get applied, matching upstream's
// pointer-as-presence wire dialect.
//
// Args:
//
//	tid                 : team_id (required)
//	is_showcased        : bool   (optional)
//	description         : string (optional, set/replace)
//	clear_description   : bool   (optional, nil out current description)
//	any_member_showcase : bool   (optional)
//
// Before this change the endpoint wasn't registered at all so the
// daemon's SetTeamShowcase POST 404'd at our mux. The companion GET
// (team/get?id=X&showcase_only=1) returned "showcase":nil — the
// team-profile UI's "is this team showcased?" + description text
// were both dead.
func handleTeamTeamShowcase(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/team_showcase: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("tid")
	if teamID == "" {
		// Permissive on missing tid — keeps the existing smoke-probe
		// surface happy (the legacy stub returned bare OK).
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	var (
		isShowcased       *bool
		description       *string
		clearDescription  bool
		anyMemberShowcase *bool
	)
	if v := r.FormValue("is_showcased"); v != "" {
		b := v == "true" || v == "1"
		isShowcased = &b
	}
	if v := r.FormValue("description"); v != "" {
		description = &v
	}
	if v := r.FormValue("clear_description"); v == "true" || v == "1" {
		clearDescription = true
	}
	if v := r.FormValue("any_member_showcase"); v != "" {
		b := v == "true" || v == "1"
		anyMemberShowcase = &b
	}
	setByUID := ""
	if u, ok := users.ByUsername(username); ok {
		setByUID = u.UID
	}
	teamShowcases.set(teamID, isShowcased, description, clearDescription, anyMemberShowcase, setByUID)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// tarsDisabledStore persists the per-team "team auto-resolve
// suggestions" disabled flag. POST team/disable_tars sets it,
// GET reads it back. Real Keybase persists this server-side so a
// team admin's "don't auto-suggest this team when typing
// @username" preference sticks across devices. Stored in-process
// keyed by team_id — no snapshot since the daemon refetches on
// every team-management flow open and the value resets to false
// on server restart (acceptable for tests).
type tarsDisabledStore struct {
	mu      sync.RWMutex
	flagged map[string]bool // team_id → disabled
}

func newTarsDisabledStore() *tarsDisabledStore {
	return &tarsDisabledStore{flagged: map[string]bool{}}
}

func (s *tarsDisabledStore) set(teamID string, disabled bool) {
	if teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if disabled {
		s.flagged[teamID] = true
	} else {
		// Storing false === deleting the entry, matching the daemon's
		// "missing key means default-false" decode. Keeps the map
		// from growing unboundedly with no-op resets.
		delete(s.flagged, teamID)
	}
}

func (s *tarsDisabledStore) get(teamID string) bool {
	if teamID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.flagged[teamID]
}

var tarsDisabled = newTarsDisabledStore()

// handleTeamDisableTARS serves both POST and GET on
// /team/disable_tars (teams/service_helper.go:2046 GET, line 2065
// POST). Same endpoint, dispatch on HTTP method. The daemon's
// GetTarsDisabled decodes `{disabled: bool}`; SetTarsDisabled
// posts `{tid, disabled}` and the response shape only needs a
// status envelope.
//
// Before this change the handler was an unconditional accept-
// and-discard returning OK + nil body — the GET path therefore
// returned no `disabled` field and the daemon's decoder saw zero
// (disabled=false) on every read. The team-management UI's
// "don't auto-suggest this team" toggle was dead.
//
// Permissive on missing tid (matches the Step 363 smoke probe
// pattern in scenario_apicall_passthrough.go: apicall POSTs with
// no args and expects a bare OK envelope).
func handleTeamDisableTARS(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("tid")
	if teamID == "" {
		teamID = r.URL.Query().Get("tid")
	}
	if r.Method == http.MethodPost {
		if teamID != "" {
			disabledStr := r.FormValue("disabled")
			disabled := disabledStr == "true" || disabledStr == "1"
			tarsDisabled.set(teamID, disabled)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"disabled": tarsDisabled.get(teamID),
	})
}

// handleTeamToken serves POST `team/token` — generate a join-token for an
// open team. Stub: return a deterministic stub token.
func handleTeamToken(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"token": "emulator-token-stub",
	})
}
