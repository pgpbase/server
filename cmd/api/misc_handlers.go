// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/protocol/keybase1"
)

// This file groups small handlers added from corpus-derived shapes — each is
// either a side-effect-free GET that returns a documented empty response, or
// a POST that the emulator accepts without validation. Shapes confirmed
// against observed responses.

// ─────────────────────────── ephemeral keys ────────────────────────────────
//
// EK (ephemeral key) endpoints. Layout matches upstream
// go/ephemeral/{device,user,team}_ek.go:
//
//   POST user/device_ek           publish device EK statement
//   GET  user/device_eks          fetch self's device EK statements
//   POST user/user_ek             publish user EK statement + per-device boxes
//   GET  user/user_ek             fetch UID→statement map (1 UID at a time)
//   POST user/get_user_ek_batch   batched fetch (UID list)
//   GET  user/user_ek_box         fetch caller's user_ek box for a generation
//   POST team/team_ek             publish team EK statement + per-member boxes
//   GET  team/team_ek             fetch team's latest team_ek statement
//   GET  team/team_ek_box         fetch caller's team_ek box for a generation
//   GET  team/member_eks          fetch UID→user_ek_statement for members
//
// The emulator does no EK crypto of its own: the daemon mints the seeds,
// signs the statements with the device's signing key / latest PUK / latest
// PTK, and boxes the seed against each recipient's deviceEK/userEK DH
// public key. We just file the signed bytes + boxes under the right keys
// and serve them on the matching GETs. EKStore (cmd/api/ek_store.go) is
// the backing store.

// handleUserDeviceEK accepts POST user/device_ek (sig, device_id) — the
// caller's daemon has just minted a deviceEK seed, derived its DH public
// half, signed the metadata statement with the device's long-term signing
// key, and is publishing the statement. We file it under (uid, device_id);
// later GET user/device_eks returns the latest statement per device.
//
// Auth is via identifyCaller because paperkey/oneshot daemons present NIST
// tokens, which requireSession rejects with SCBadSession.
func handleUserDeviceEK(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	_ = r.ParseForm()
	devID := r.FormValue("device_id")
	sig := r.FormValue("sig")
	if devID == "" || sig == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "device_ek requires device_id and sig"), nil)
		return
	}
	ek := ekFromCtx(r.Context())
	if ek == nil {
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	ek.PutDeviceEK(u.UID, devID, sig)
	log.Printf("user/device_ek: accepted EK sig for device %s (uid=%s)", devID, u.UID)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserDeviceEKs serves GET user/device_eks → {sigs: []string}. Each
// string is a NaCl-signed DeviceEkStatement; the daemon verifies each one
// against its known device signing keys and matches by KID. Upstream calls
// the response shape `deviceEKStatementResponse{Sigs []string}` — note the
// array of bare strings, NOT the array of {sig, device_id} objects we used
// to emit (which the daemon's UnmarshalAgain would silently drop).
func handleUserDeviceEKs(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	out := []string{}
	if ek := ekFromCtx(r.Context()); ek != nil {
		out = ek.DeviceEKSigs(u.UID)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"sigs": out,
	})
}

// handleUserUserEKPost accepts POST user/user_ek (sig, boxes). The caller's
// daemon has minted a userEK seed, signed the statement with their latest
// PUK signing key, and boxed the seed for each of their own active devices
// (using each device's deviceEK DH public key). We file the statement under
// the caller's UID and each box under (uid, recipient_device_id) so the
// daemon can later fetch its own box via GET user/user_ek_box.
func handleUserUserEKPost(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	_ = r.ParseForm()
	sig := r.FormValue("sig")
	boxesJSON := r.FormValue("boxes")
	if sig == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user_ek requires sig"), nil)
		return
	}
	var boxes []UserEKBoxPayload
	if boxesJSON != "" {
		if err := json.Unmarshal([]byte(boxesJSON), &boxes); err != nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "INPUT_ERROR", "user_ek boxes parse: "+err.Error()), nil)
			return
		}
	}
	if ek := ekFromCtx(r.Context()); ek != nil {
		ek.PutUserEK(u.UID, sig, boxes)
	}
	log.Printf("user/user_ek: accepted EK sig for uid=%s (%d boxes)", u.UID, len(boxes))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// dispatchUserUserEK routes by HTTP method — GET fetches the statement(s),
// POST publishes a new one. Same upstream endpoint name, both verbs.
func dispatchUserUserEK(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method == http.MethodPost {
		handleUserUserEKPost(w, r, users, sessions)
		return
	}
	handleUserUserEK(w, r)
}

// handleUserUserEK serves GET user/user_ek?uids=… → {sigs: map[UID]*string}.
// Upstream's fetchUserEKStatement (ephemeral/user_ek.go:288) sends exactly
// one UID and expects one entry in the map; fetchUserEKStatements (batched
// via /get_user_ek_batch) sends many. We honor whatever uids were requested.
func handleUserUserEK(w http.ResponseWriter, r *http.Request) {
	uids := splitUIDs(r.URL.Query().Get("uids"))
	writeEKSigsResponse(w, r, uids)
}

// handleUserGetUserEKBatch serves POST user/get_user_ek_batch. Same shape
// as handleUserUserEK but called via POST with `uids` form-encoded.
func handleUserGetUserEKBatch(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	_ = r.ParseForm()
	uids := splitUIDs(r.FormValue("uids"))
	writeEKSigsResponse(w, r, uids)
}

// writeEKSigsResponse is the shared body for user_ek GET / get_user_ek_batch.
// Only includes UIDs with a published statement — missing entries mean
// "this user has never published a userEK". Upstream's fetchUserEKStatement
// (single-UID) dereferences the map value as `*sig` without nil-checking
// once the key exists (ephemeral/user_ek.go:328), so emitting a nil value
// for a missing UID would crash the daemon with SIGSEGV. The batched form
// (fetchUserEKStatements) tolerates `sig == nil`, but the singular form
// doesn't — and both call sites share this response shape.
func writeEKSigsResponse(w http.ResponseWriter, r *http.Request, uids []string) {
	sigs := map[string]string{}
	if ek := ekFromCtx(r.Context()); ek != nil {
		for _, uid := range uids {
			if uid == "" {
				continue
			}
			if sig := ek.UserEKSig(uid); sig != "" {
				sigs[uid] = sig
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"sigs": sigs,
	})
}

// splitUIDs parses upstream's libkb.UidsToString shape — UIDs concatenated
// with no separator (each is a fixed 32 hex chars). The legacy comma-split
// path is also accepted as a fallback.
func splitUIDs(s string) []string {
	if s == "" {
		return nil
	}
	// Comma-separated form (defensive — emulator-only callers may use it).
	if i := indexByte(s, ','); i >= 0 {
		return splitCSV(s)
	}
	// Concatenated form — 32-char chunks.
	if len(s)%32 != 0 {
		// Not a valid concat, just return as-is so debugging is easier.
		return []string{s}
	}
	out := make([]string, 0, len(s)/32)
	for i := 0; i+32 <= len(s); i += 32 {
		out = append(out, s[i:i+32])
	}
	return out
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// handleUserUserEKBox serves GET user/user_ek_box?generation=N&recipient_device_id=DEV.
// The caller asks for their own user_ek box — the publisher and recipient
// are the same user (you can only fetch your own boxes). Response shape
// (matches keybase1.UserEKBoxedResponse in ephemeral/user_ek_box_storage.go):
//
//	{result: {box, device_ek_generation, sig}}
//
// where `sig` is the user_ek statement at this generation and `box` is the
// caller's per-device box of the user_ek seed. result=null = no box.
func handleUserUserEKBox(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	devID := r.URL.Query().Get("recipient_device_id")
	if devID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user_ek_box requires recipient_device_id"), nil)
		return
	}
	ek := ekFromCtx(r.Context())
	if ek == nil {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	box, ok := ek.UserEKBoxForDevice(u.UID, devID)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	sig := ek.UserEKSig(u.UID)
	if sig == "" {
		// box without statement — shouldn't happen, but treat as missing.
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": map[string]interface{}{
			"box":                  box.Box,
			"device_ek_generation": box.RecipientDeviceEKGeneration,
			"sig":                  sig,
		},
	})
}

// handleTeamTeamEKPost accepts POST team/team_ek (team_id, sig, boxes). The
// caller minted a teamEK seed, signed the statement with the team's latest
// PTK signing key, and boxed the seed for each team member (using each
// member's latest userEK DH public key). We file the statement under team_id
// and each box under (team_id, recipient_uid) so members fetch via team/team_ek_box.
func handleTeamTeamEKPost(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("team_id")
	sig := r.FormValue("sig")
	boxesJSON := r.FormValue("boxes")
	if teamID == "" || sig == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "team_ek requires team_id and sig"), nil)
		return
	}
	var boxes []TeamEKBoxPayload
	if boxesJSON != "" {
		if err := json.Unmarshal([]byte(boxesJSON), &boxes); err != nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "INPUT_ERROR", "team_ek boxes parse: "+err.Error()), nil)
			return
		}
	}
	if ek := ekFromCtx(r.Context()); ek != nil {
		ek.PutTeamEK(teamID, sig, boxes)
	}
	log.Printf("team/team_ek: accepted EK sig for team_id=%s (%d boxes)", teamID, len(boxes))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// dispatchTeamTeamEK routes by HTTP method — GET fetches the latest team_ek
// statement, POST publishes a new one with per-member boxes.
func dispatchTeamTeamEK(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, teams *TeamStore) {
	if r.Method == http.MethodPost {
		handleTeamTeamEKPost(w, r, users, sessions, teams)
		return
	}
	handleTeamTeamEK(w, r, users, sessions, teams)
}

// handleTeamTeamEK serves GET team/team_ek?team_id=… → {sig: *string}.
// Returns the latest team_ek statement sig (or null if the team has never
// published one). Upstream's fetchTeamEKStatement treats sig==nil as
// "team has no teamEKStatement at all" and skips verification.
func handleTeamTeamEK(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, _ *TeamStore) {
	teamID := r.URL.Query().Get("team_id")
	body := map[string]interface{}{"sig": nil}
	if teamID != "" {
		if ek := ekFromCtx(r.Context()); ek != nil {
			if sig := ek.TeamEKSig(teamID); sig != "" {
				body["sig"] = sig
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
}

// handleTeamTeamEKBox serves GET team/team_ek_box?team_id=…&generation=….
// Response shape (matches TeamEKBoxedResponse in ephemeral/team_ek.go:197):
//
//	{result: {sig, box, user_ek_generation}}
//
// result=null = no box for this caller.
func handleTeamTeamEKBox(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, _ *TeamStore) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"), nil)
		return
	}
	u, ok := users.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "team_ek_box requires team_id"), nil)
		return
	}
	ek := ekFromCtx(r.Context())
	if ek == nil {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	box, ok := ek.TeamEKBoxForUser(teamID, u.UID)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	sig := ek.TeamEKSig(teamID)
	if sig == "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"result": nil})
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": map[string]interface{}{
			"sig":                sig,
			"box":                box.Box,
			"user_ek_generation": box.RecipientUserEKGeneration,
		},
	})
}

// handleTeamMemberEKs serves GET team/member_eks?team_id=… → {sigs: map[UID]string}.
// Returns the latest user_ek statement for each team EK recipient (explicit
// members other than restricted bots, SigchainStore.TeamEKRecipients) that
// has one published. Daemon-side fetchTeamMemberStatements
// (ephemeral/team_ek.go:496) uses this to know which members to box the new
// teamEK seed for, and drops any UID that is not an explicit member.
func handleTeamMemberEKs(w http.ResponseWriter, r *http.Request, users *UserStore, _ *Sessions, _ *TeamStore) {
	teamID := r.URL.Query().Get("team_id")
	sigs := map[string]string{}
	if teamID != "" {
		ek := ekFromCtx(r.Context())
		sigchain := sigchainFromCtx(r.Context())
		if ek != nil && sigchain != nil {
			for _, uid := range sigchain.TeamEKRecipients(teamID) {
				if sig := ek.UserEKSig(uid); sig != "" {
					sigs[uid] = sig
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"sigs": sigs,
	})
}

// ────────────────────────── device + key + follow ──────────────────────────

// handleDeviceUpdate accepts POST device/update.json. Body args: device_id,
// kid, lks_client_half, lks_server_half, platform, ppgen, type. The daemon
// uses this during device provisioning to register the new device's keys +
// local-key-storage (LKS) split-key halves. Emulator accept-and-stores; no
// LKS storage today, but we record the device in UserStore so seeded users
// gain it on later `me` / `user/lookup` reads.
func handleDeviceUpdate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	sess := requireSession(w, r, sessions)
	if sess == nil {
		return
	}
	_ = r.ParseForm()
	devID := r.FormValue("device_id")
	kid := r.FormValue("kid")
	devType := r.FormValue("type")
	if devType == "" {
		devType = "desktop"
	}
	if devID != "" && kid != "" {
		// device/update is upstream's LKS recovery-key registration endpoint
		// (libkb/post.go::PostDeviceLKS) — the posted `kid` is the LKS
		// recovery KID, NOT the device's actual signing KID. The real
		// device signing/encrypt KIDs land via sig/multi sibkey/subkey
		// links, which register the canonical Device record. We still
		// AddDevice here so seeded users that skip the sibkey path
		// (legacy harness flows) get *some* device row, but the canonical
		// record gets overwritten by the sigchain-driven AddDevice on
		// DeviceID match (idempotent in UserStore).
		_ = users.AddDevice(sess.Username, &Device{
			DeviceID:   devID,
			Name:       "device-" + devID[:8],
			Type:       devType,
			SigningKID: kid,
			CTime:      time.Now().Unix(),
		})
	}
	log.Printf("device/update: user=%s device_id=%s kid=%s type=%s",
		sess.Username, devID, kid, devType)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// parseSigInnerVersion reads body.version from a sig_inner JSON string.
// Returns 0 if the JSON is malformed or body.version is absent — caller
// should treat 0 as "unknown" (default to V1 for back-compat with the
// emulator's V1 bootstrap path).
func parseSigInnerVersion(sigInner string) int {
	if sigInner == "" {
		return 0
	}
	var probe struct {
		Body struct {
			Version int `json:"version"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &probe); err != nil {
		return 0
	}
	return probe.Body.Version
}

// handleFollow accepts POST follow.json. Body args (per corpus):
// sig, sig_id_base, sig_id_short, sig_inner, signing_kid, type, uid.
// The link is a "track" or "untrack" sigchain link. Verify, store, and return
// the corpus shape {payload_hash, sig_id, status}. Callers authenticate with
// a legacy session token or a NIST (seeded users in the integration test
// provision via `oneshot --paperkey` and only carry NIST).
func handleFollow(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	_ = r.ParseForm()
	sig := r.FormValue("sig")
	linkType := r.FormValue("type")
	target := r.FormValue("uid")
	sigIDBase := r.FormValue("sig_id_base")
	sigIDShort := r.FormValue("sig_id_short")

	// The link is verified like a sig/multi link (authorizeLinkBatch: NaCl
	// or PGP signature by an active key of the caller, body.key.uid is the
	// caller, seqno/prev readable), and must be the track/untrack statement
	// for the uid being (un)followed (libkb/kbsig.go::TrackingProofFor /
	// UntrackingProofFor: body.track.id, body.untrack.id).
	if linkType != "track" && linkType != "untrack" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "follow: type must be track or untrack"), nil)
		return
	}
	caller, link, aerr := authorizeSingleLink(r, users, sessions, sigchain, postedLink{
		Sig:        sig,
		SigningKID: r.FormValue("signing_kid"),
		Type:       linkType,
		SigInner:   r.FormValue("sig_inner"),
	})
	if aerr != nil {
		aerr.write(w, "follow")
		return
	}
	var body singleLinkBody
	_ = json.Unmarshal([]byte(link.SigInner), &body)
	id := body.Body.Track.ID
	if linkType == "untrack" {
		id = body.Body.Untrack.ID
	}
	if body.Body.Type != linkType || !strings.EqualFold(id, target) {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "follow: link is not a "+linkType+" of uid "+target), nil)
		return
	}
	if aerr := appendLinkBatch(sigchain, caller, []postedLink{*link}); aerr != nil {
		aerr.write(w, "follow")
		return
	}
	username, callerUID, sigInner, signingKID := caller.Username, caller.UID, link.SigInner, link.SigningKID
	// Track the relationship so user/list_followers_for_display can answer
	// queries against the target. The sigchain link is the source of truth
	// for follow-graph audits; this in-memory index is for fast read.
	// type=track adds, type=untrack removes — both go to the same /follow
	// endpoint (see engine/track_token.go vs engine/untrack.go; both POST
	// to Endpoint:"follow" with just `type` distinguishing them).
	if linkType == "untrack" {
		users.RecordUntrack(callerUID, target)
	} else {
		users.RecordFollow(callerUID, target)
	}
	payloadHash := sha256.Sum256([]byte(sigInner))
	// Bump the merkle clock so the follower's chain-tail in the next
	// merkle/path response shows the new track link at seqno 5+. Without
	// this the daemon's UPAK loader sees an unchanged leaf, treats the
	// cached chain (which lacks the post-bootstrap link) as fresh, and
	// MerkleCheckPostedUserSig errors "sigchain link not found at seqno N"
	// because SeqnoLinkIDs never sees the new entry.
	bumpMerkleSeqno(r)
	log.Printf("follow: %s → uid=%s (signing_kid=%s)", username, target, signingKID)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"payload_hash": hex.EncodeToString(payloadHash[:]),
		"sig_id":       sigIDBase + sigIDShort,
	})
}

// handleSigPost accepts POST sig/post.json — the generic user-chain sigchain
// link endpoint used by cryptocurrency, prove (remote proof), and pgp_update
// flows. Same accept-and-store shape as handleFollow but the link type is
// caller-determined (cryptocurrency, web_service_binding, generic_social_web
// _service_binding, pgp_update). Body args (per upstream libkb/post.go::
// PostProof + engine/cryptocurrency.go):
//
//	sig             — base64 NaclSigInfo packet
//	sig_id_base     — 64-hex sha256(sig_inner) (V2) or sha256(sigBody) (V1)
//	sig_id_short    — base64url short sig id
//	signing_kid     — signer's KID
//	type            — "cryptocurrency", "web_service_binding", "pgp_update", …
//	sig_inner       — V2 inner JSON payload (present only when sig_version=2)
//	is_remote_proof — true for proofs, false for cryptocurrency (informational)
//	supersede       — true when this link supersedes a prior link of the same
//	                  type (e.g. cryptocurrency address replacement); also
//	                  informational for our accept-and-store
//
// The caller then runs MerkleCheckPostedUserSig(uid, seqno, linkID) which
// our existing handleSigGet + bumpMerkleSeqno wiring already satisfies for
// V2 user-chain links (the Step 39/40 fixes carry through).
//
// Response: for cryptocurrency the engine doesn't inspect the response. For
// PostProof callers, the response needs `proof_text` + `proof_id` — we ship
// best-effort placeholders so the proof flow doesn't bail on parse errors.
// Cryptocurrency callers ignore those fields entirely.
func handleSigPost(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	_ = r.ParseForm()
	linkType := r.FormValue("type")
	sigIDBase := r.FormValue("sig_id_base")
	sigIDShort := r.FormValue("sig_id_short")

	// Verified like a sig/multi link (authorizeLinkBatch), then appended
	// with the ordering check.
	caller, link, aerr := authorizeSingleLink(r, users, sessions, sigchain, postedLink{
		Sig:        r.FormValue("sig"),
		SigningKID: r.FormValue("signing_kid"),
		Type:       linkType,
		SigInner:   r.FormValue("sig_inner"),
	})
	if aerr != nil {
		aerr.write(w, "sig/post")
		return
	}
	if aerr := appendLinkBatch(sigchain, caller, []postedLink{*link}); aerr != nil {
		aerr.write(w, "sig/post")
		return
	}
	username, sigInner, signingKID := caller.Username, link.SigInner, link.SigningKID
	// Same merkle-seqno bump as handleFollow: the daemon's
	// MerkleCheckPostedUserSig runs immediately after this POST and walks
	// the new tail [seqno, linkID]; without the bump the leaf still
	// advertises pre-POST state and the check errors "sigchain link not
	// found at seqno N".
	bumpMerkleSeqno(r)
	payloadHash := sha256.Sum256([]byte(sigInner))
	// For remote-proof bindings (twitter/github/dns/website, all typed
	// web_service_binding[.svc]), real keybase returns the verification token the
	// user must host — e.g. "keybase-site-verification=<short>". The website
	// shows it in the signer modal's "now host this" step. Revocations and other
	// non-binding links carry no proof_text. We approximate the token with the
	// raw sig_id_short (real keybase derives a slightly longer variant); the
	// shape matches the captured sig-post.json.
	proofText := ""
	if strings.HasPrefix(linkType, "web_service_binding") {
		proofText = "keybase-site-verification=" + sigIDShort
	}
	log.Printf("sig/post: %s posted type=%s (signing_kid=%s)", username, linkType, signingKID)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"payload_hash": hex.EncodeToString(payloadHash[:]),
		"sig_id":       sigIDBase + sigIDShort,
		"proof_text":   proofText,
		"proof_id":     sigIDBase,
	})
}

// isPGPPublicBlock reports whether an armored blob is an OpenPGP PUBLIC key
// (as opposed to a bare NaCl device KID string, which has no armor header).
func isPGPPublicBlock(s string) bool {
	return strings.Contains(s, "BEGIN PGP PUBLIC KEY")
}

// normalizeFingerprint uppercases a fingerprint and strips spaces/colons, so
// "fbc0 7d6a …" and "FBC0:7D6A:…" both store as the 40-hex canonical form the
// profile template groups for display.
func normalizeFingerprint(fp string) string {
	r := strings.NewReplacer(" ", "", ":", "", "\t", "", "\n", "")
	return strings.ToUpper(r.Replace(strings.TrimSpace(fp)))
}

// handleKeyAdd accepts POST key/add.json. Body args observed in the
// captures-realkeybase-20260601 / corpus traces:
//
//	sig            — the delegation link, signed by the delegating key (a
//	                 NaclSigInfo, or a PGP message for a PGP signer)
//	public_key     — the new key: a PGP public key block, or a NaCl KID
//	signing_kid    — KID of the signing key (the new key for an eldest link)
//	sig_id_base    — 64-hex sha256(sig_inner_canonical_json)
//	sig_id_short   — base64url-encoded short sig id (44 chars incl trailing _)
//	type           — link type, e.g. "eldest", "sibkey", "subkey"
//	is_remote_proof, remote_username, eldest_kid, private_key, sig_inner — optional
//
// Used during PGP keygen (website's /modal/key/create_pair flow) AND
// device-provisioning sibkey registration (libkb/delegatekey.go::
// Delegator.post), and with only private_key by pgp import's pushSecretOnly.
// A posted link is verified (authorizeSingleLink, authorizeKeyAddLink) before
// it is stored; the response's kid is the verified signing key.
//
// Response shape mirrors the real corpus capture
// (observed key/add responses):
//
//	kid          — 70 hex chars (01<type><sha256>0a)
//	self_signed  — true when the new key signs itself (eldest), else false
//	sig_id       — 66 hex chars (sig_id_base + 1-byte version marker "0f")
//	ukbids       — { "1": 32-hex, "2": 32-hex }, deterministic per UID + KID
//	               so retries return stable values
func handleKeyAdd(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	_ = r.ParseForm()
	kid := r.FormValue("signing_kid")
	sig := r.FormValue("sig")
	sigIDBase := r.FormValue("sig_id_base")
	linkType := r.FormValue("type")
	publicKey := r.FormValue("public_key")
	eldestKID := r.FormValue("eldest_kid")

	caller, ok := identifyCallerUser(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "key/add: caller not authenticated"), nil)
		return
	}
	if sig != "" {
		// A delegation (libkb/delegatekey.go::Delegator.post): verified like
		// a key/multi link (authorizeLinkBatch), plus the delegation checks
		// in authorizeKeyAddLink, then appended with the ordering check. A
		// PGP public_key is stored with the link so links the new key signs
		// later can be verified.
		pl := postedLink{Sig: sig, SigningKID: kid, Type: linkType, SigInner: r.FormValue("sig_inner")}
		if isPGPPublicBlock(publicKey) {
			pl.pgpKey = publicKey
		}
		var link *postedLink
		var aerr *linkAuthError
		if caller, link, aerr = authorizeSingleLink(r, users, sessions, sigchain, pl); aerr == nil {
			aerr = authorizeKeyAddLink(link, linkType, publicKey)
		}
		if aerr == nil {
			aerr = appendLinkBatch(sigchain, caller, []postedLink{*link})
		}
		if aerr != nil {
			aerr.write(w, "key/add")
			return
		}
		kid = link.SigningKID
	} else if r.FormValue("private_key") == "" && publicKey == "" {
		writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "INPUT_ERROR", "key/add: no sig, private_key or public_key"), nil)
		return
	}
	// Without a sig nothing is added to the chain: upstream's
	// PGPKeyImportEngine.pushSecretOnly posts only the caller's encrypted
	// private_key, and a public key posted alone is recorded for display
	// but is not a key of the user (it cannot sign links: authorizeLinkBatch
	// only trusts keys delegated on the chain).

	// Persist the armored (passphrase-encrypted) private key the keygen flow
	// uploads, so the later "sign with your existing key" flows (proofs,
	// revocation) can fetch it back via key/fetch_private_pgp and decrypt it in
	// the browser. The server never holds the passphrase or the plaintext; this
	// just mirrors how real keybase hands the signer modal a private_key_encrypted
	// blob.
	if priv := r.FormValue("private_key"); priv != "" {
		privateKeys.Set(caller.UID, priv, publicKey)
	}
	// Record the PGP key metadata so user/lookup can surface public_keys.primary
	// and the profile "view public key" affordance (link-show-public / data-kid)
	// works. NaCl device sibkeys have no PGP public block, so they're skipped.
	if isPGPPublicBlock(publicKey) {
		privateKeys.SetPGP(caller.UID, r.FormValue("private_key"), publicKey, kid, normalizeFingerprint(r.FormValue("fingerprint")))
	}

	// Eldest links are self-signed by definition (the key being added IS
	// the signer). For sibkey/subkey, the signer is the existing eldest, so
	// self_signed=false.
	selfSigned := linkType == "eldest" || (eldestKID != "" && eldestKID == kid)

	// sig_id is the canonical sig_id_base (64 hex from sha256 of the inner
	// JSON) with a 2-char version suffix "0f" — total 66 chars per corpus.
	// If the client didn't supply sig_id_base (older flows), synthesize
	// from the sig hash so the value is still stable across replays.
	sigID := sigIDBase + "0f"
	if sigIDBase == "" {
		sigID = sha256Hex64(sig) + "0f"
	}

	// ukbids are 32-hex (16-byte) opaque IDs the daemon uses to look up
	// historical key boxes. Real keybase derives them server-side from
	// (UID, KID, slot). For the emulator, deterministic = sha256(uid +
	// kid + slot) truncated to 32 hex chars — stable across retries and
	// across server restarts.
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"kid":         kid,
		"self_signed": selfSigned,
		"sig_id":      sigID,
		"ukbids": map[string]interface{}{
			"1": deterministicUKBID(caller.UID, kid, 1),
			"2": deterministicUKBID(caller.UID, kid, 2),
		},
	})
	log.Printf("key/add: user=%s kid=%s type=%s self_signed=%v pubkey_len=%d", caller.Username, kid, linkType, selfSigned, len(publicKey))
}

// deterministicUKBID returns a 32-hex (16-byte) deterministic identifier for
// the given (uid, kid, slot) triple. Real keybase generates these on the
// server side and they appear in the key/add response's `ukbids` map. The
// daemon may store them as opaque blobs to look up historical key boxes;
// stability across retries matters.
func deterministicUKBID(uid, kid string, slot int) string {
	h := sha256.Sum256([]byte("keybase-server emulator ukbid v1:" + uid + ":" + kid + ":" + strconv.Itoa(slot)))
	return hex.EncodeToString(h[:16])
}

// sha256Hex64 returns the lowercase 64-hex sha256 of s. Used to synthesize
// sig_id when the client doesn't supply sig_id_base.
func sha256Hex64(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// handleKeyFetchPrivate serves GET key/fetch_private.json — returns the
// caller's private-key payloads. Decoded server-side into
// libkb.ServerPrivateKeys (libkb/sync_secret.go:53) with fields
// {status, version, mtime, private_keys, devices}. The `devices` map
// (key=DeviceID hex, value=DeviceKey) feeds DevList engine's
// SyncSecretsForce.ActiveDevices walk, which is what `keybase device
// list` renders.
//
// We populate `devices` from UserStore.Devices for the calling user.
// DeviceKey fields per upstream sync_secret.go:28-37:
//   - type (DeviceTypeV2: "desktop"/"mobile"/"backup")
//   - ctime/mtime/last_used_time (unix seconds)
//   - name (the human-readable label; Display() will wrap paper keys)
//   - status: upstream's DeviceStatus enum (libkb/constants.go:465)
//     is None=0 / Active=1 / Defunct=2. Our internal Device.Status
//     uses 0=active / 1=revoked. Translate: 0→Active(1), 1→Defunct(2).
//     Without the translation, /key/revoke would mark Device.Status=1
//     internally but the daemon's SyncSecretsForce.ActiveDevices walk
//     (which gates `keybase device list` on status==1=Active) would
//     still keep the revoked device since our internal "1" happens to
//     equal upstream's "Active" — a wire-level mismatch that hides
//     revokes. Step 473's user/keys filter closed half the pair; this
//     translation closes the device-list half.
//   - lks_server_half / passphrase_generation: paperkey-only daemons
//     don't use lksec, so a zero PPGen + empty LksServerHalf is safe.
//
// `private_keys` stays empty — that's the PGP-only key map, not the
// device-key map. Our seeded users have no PGP keys.
//
// Paperkey/oneshot daemons authenticate via NIST tokens, not session
// tokens; `keybase device list` is one of the call sites (DevList engine
// → SyncSecretsForce → key/fetch_private with APISessionTypeREQUIRED).
// Use identifyCaller so both shapes work.
func handleKeyFetchPrivate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/fetch_private: caller not identifiable"), nil)
		return
	}
	u, _ := users.ByUsername(callerUsername)
	devices := map[string]interface{}{}
	if u != nil {
		for _, d := range u.Devices {
			// Translate internal Status (0=active, 1=revoked) to
			// upstream's wire enum (DeviceStatusActive=1, DeviceStatusDefunct=2).
			wireStatus := 1
			if d.Status != 0 {
				wireStatus = 2
			}
			devices[d.DeviceID] = map[string]interface{}{
				"type":                  d.Type,
				"ctime":                 d.CTime,
				"mtime":                 d.CTime,
				"name":                  d.Name,
				"status":                wireStatus,
				"lks_server_half":       "",
				"passphrase_generation": 0,
				"last_used_time":        d.CTime,
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"devices":      devices,
		"mtime":        0,
		"per_user_key": nil,
		"private_keys": map[string]interface{}{},
		"version":      1,
	})
}

// handleKeyFetchPrivatePGP serves GET key/fetch_private_pgp.json — returns the
// caller's armored PGP key pair as the website's keygen flow uploaded it
// (stored by handleKeyAdd in privateKeys). The website's signer modal fetches
// this so the browser can decrypt the private block with the user's passphrase
// and sign a proof or revocation statement.
//
// This is a website-only endpoint, deliberately distinct from the daemon-facing
// key/fetch_private (which returns the device-key map in libkb's
// ServerPrivateKeys shape). Folding the PGP block into that response would
// perturb a shape the real daemon parses; a separate route keeps both clean.
//
// Response: {status, has_key, private_key, public_key}. has_key=false (with
// empty blocks) when the user never ran keygen — the website surfaces that as
// "add a PGP key first". Auth: caller must be identifiable (session or NIST).
func handleKeyFetchPrivatePGP(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/fetch_private_pgp: caller not identifiable"), nil)
		return
	}
	uid := ""
	if u, exists := users.ByUsername(callerUsername); exists && u != nil {
		uid = u.UID
	}
	pk, _ := privateKeys.Get(uid)
	// has_key reports whether there's a *signable* private block. After
	// key/delete_private the entry may persist with the public key but an empty
	// armored block — the website treats that as "no key to sign with".
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"has_key":     pk.armored != "",
		"private_key": pk.armored,
		"public_key":  pk.publicKey,
	})
}

// handleKeyDeletePrivate serves POST key/delete_private.json — stops hosting the
// caller's encrypted PGP private key (the website's key/delete_private modal).
// The public key stays on record. Body: kid (informational — the lab keys the
// store by UID). Auth: caller must be identifiable.
func handleKeyDeletePrivate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/delete_private: caller not identifiable"), nil)
		return
	}
	uid := ""
	if u, exists := users.ByUsername(callerUsername); exists && u != nil {
		uid = u.UID
	}
	privateKeys.DeletePrivate(uid)
	log.Printf("key/delete_private: user=%s kid=%s", callerUsername, r.FormValue("kid"))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKeyDeletePublic serves POST key/delete_public.json — removes the
// caller's PGP key pair (the website's key/delete_public modal). Drops both the
// public and private blocks from the store. Body: kid. Auth: required.
func handleKeyDeletePublic(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/delete_public: caller not identifiable"), nil)
		return
	}
	uid := ""
	if u, exists := users.ByUsername(callerUsername); exists && u != nil {
		uid = u.UID
	}
	privateKeys.Delete(uid)
	log.Printf("key/delete_public: user=%s kid=%s", callerUsername, r.FormValue("kid"))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleMsgPost serves POST msg/post.json — the website's compose dialog
// (msg/compose → "encrypt and send a message to a user"). Body: to (one or more
// usernames, comma/space separated) + msg. Real keybase.io encrypts the body to
// each recipient's PGP key and emails it; the lab validates the recipients exist
// and records the message in each inbox (MessageStore), returning OK. An unknown
// recipient or empty message returns INPUT_ERROR, which the modal surfaces.
// Auth: sender must be identifiable.
func handleMsgPost(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	sender, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "msg/post: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	body := strings.TrimSpace(r.FormValue("msg"))
	if body == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "msg/post: empty message"), nil)
		return
	}
	recipients := strings.FieldsFunc(r.FormValue("to"), func(c rune) bool {
		return c == ',' || c == ' ' || c == '\t' || c == '\n'
	})
	if len(recipients) == 0 {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "msg/post: no recipients"), nil)
		return
	}
	// Resolve every recipient before delivering any, so a bad name fails the
	// whole send (matching the modal's all-or-nothing error path).
	type target struct{ uid, name string }
	resolved := make([]target, 0, len(recipients))
	for _, name := range recipients {
		u, exists := users.ByUsername(name)
		if !exists || u == nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "INPUT_ERROR", "msg/post: unknown user "+name), nil)
			return
		}
		resolved = append(resolved, target{uid: u.UID, name: name})
	}
	now := time.Now().Unix()
	for _, t := range resolved {
		messages.Append(t.uid, sender, body, now)
	}
	log.Printf("msg/post: %s → %v (%d bytes)", sender, recipients, len(body))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKeyFetchPerUserKeySecrets serves GET
// key/fetch_per_user_key_secrets.json?generation=N&device_id=… — the
// daemon's PerUserKeyring#sync calls this to recover the user's PUK
// encryption private key, which is needed to decrypt team boxes
// (libkb/per_user_key.go:550-569).
//
// Response shape: perUserKeySyncResp{Box, Prevs, Status}. For our
// seeded users we ship only generation 1 (no prevs) and the box's
// plaintext is the 32-byte master PUK seed, sealed under the user's
// paper-key DH pub via an armored kbcrypto.NaclEncryptionInfo packet.
func handleKeyFetchPerUserKeySecrets(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/fetch_per_user_key_secrets: caller not identifiable"),
			nil)
		return
	}
	if u, ok := users.ByUsername(callerUsername); ok && u.SelfChain {
		var gen int
		_, _ = fmt.Sscanf(r.URL.Query().Get("generation"), "%d", &gen)
		writeEnvelope(w, http.StatusOK, statusOK(),
			users.selfChainPUKResponse(u, gen, r.URL.Query().Get("device_id")))
		return
	}
	body, err := buildPerUserKeyBoxResponse(callerUsername, IntegrationPaperKeyPhrase)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCGeneric, "GENERIC", "build PUK box: "+err.Error()), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
}

// handleMerkleFirstRootWithSkips advertises a far-future seqno as the first
// merkle root with skip pointers. The daemon caches this once (per process)
// and uses it as the LEFT edge for audit probe ranges:
//
//   - In teams/audit.go:309-318, the audit clamps `low = max(low, *fss)`.
//   - scheduleProbes then computes `rng := right - left + 1`. With
//     left=999_999_999 and right small (our actual CurrentSeqno), rng is
//     negative, `int(rng) <= probesInRange` is true, and 0 probes are
//     scheduled.
//   - Both doPreProbes and doPostProbes return 0 probes with no error.
//     auditLocked treats that as a successful audit.
//
// Additionally, verifySkipSequence's `fss > right` early-out fires for
// every audit/path response, so we never need to ship a real skip
// sequence in /merkle/path. This is what makes user/team chat send work
// end-to-end despite us not implementing skip-chain verification.
//
// Daemon parses just `status` and `seqno` from this response
// (libkb/merkle_client.go:1134 firstSkipRaw struct); the rest of the body
// fields are harmless extras.
//
// Alternatives considered:
//   - Returning seqno=1 (the plan's original suggestion). Rejected: the
//     daemon caches the first response, which lands before any sigchain
//     mutations, leaving cached firstSkip=1. That defeats the early-out in
//     verifySkipSequence for any audit at start_seqno=1.
//   - Returning a status error (SCNotFound). Rejected: teams/audit.go:311
//     explicitly errors out with "cannot find a first modern merkle
//     sequence" when FirstExaminableHistoricalRoot returns nil.
//   - Returning currentSeqno (attempted 2026-06-06). Worked for subteam
//     load via the LookupLeafAtHashMeta path BUT re-introduced an
//     auditor wall on the very first chat send: with fss=currentSeqno,
//     verifySkipSequence required a real skip sequence we don't (yet)
//     fully implement, and bob's daemon failed unbox with "seqno
//     mismatch" — same wall the 999_999_999 sentinel was designed to
//     dodge. Reverted; subteam chat send (Step 23) remains walled.
func handleMerkleFirstRootWithSkips(w http.ResponseWriter, r *http.Request, _ *MerkleSigner) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"seqno": int64(999_999_999),
	})
}

// handleUserFeatures serves GET user/features.json — feature flag query.
// Daemon's rawFeatureSlot expects `{value: bool, cache_sec: int}` per
// feature; v0 emitted `{everyone, admin}` which the daemon silently
// dropped (treating each flag as the zero value, which happens to be
// "off" — the behavior we want but for the wrong reason).
//
// Now emits the correct shape with value=false + cache_sec=3600
// (one-hour TTL). Effect on the daemon's TeamLoader is unchanged
// — check_for_hidden_chain_support stays "off" so the "hidden chain
// data missing" gate doesn't fire.
func handleUserFeatures(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	feats := r.URL.Query().Get("features")
	out := map[string]interface{}{}
	for _, f := range splitCSV(feats) {
		out[f] = map[string]interface{}{
			"value":     false,
			"cache_sec": 3600,
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"features": out,
	})
}

// handleTeamGet serves GET team/get.json?id=<team_id>&low=0&... — returns the
// team's full sigchain + metadata. We replay whatever sig/multi POSTs put
// into the SigchainStore under that team_id; the daemon's unpackLinks then
// rebuilds the ChainLinkUnpacked slice and replays the chain to compute the
// team state (members, per-team keys, etc.).
//
// Required response fields (libkb/teams/loader_ctx.go::rawTeam):
//
//	id, name, status, chain: []json.RawMessage,
//	box, prevs, reader_key_masks, showcase, hidden, ratchet_blinding_keys
//
// The `box` field is a NaCl-sealed per-team-key seed for the requesting user
// (see team_keys.go::sealTeamBox). Without it the daemon's
// teams/loader2.go::unboxPerTeamSecrets bails out with "no key box from
// server" before chat conv creation can proceed.
//
// `reader_key_masks` covers the apps checkReaderKeyMaskCoverage requires:
// KBFS, CHAT, SALTPACK, GIT_METADATA, SEITAN_INVITE_TOKEN.
func handleTeamGet(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	// Daemon issues two distinct shapes:
	//   1. team/get?lookup_only=1&team=<name>  — name → id resolution. Used
	//      by GetTeamIDByName during `team add-member`, chat-to-team flows,
	//      and the post-create LookupID step. Response shape mirrors
	//      libkb/resolve.go::teamLookup: {id, name: {parts: [...]}}.
	//   2. team/get?id=<team_id>&low=… — full chain + box. The original
	//      shape used by the daemon's teamLoader to ingest a team's
	//      sigchain state. See body below.
	if r.URL.Query().Get("lookup_only") == "1" {
		// Two callers reach lookup_only:
		//   - `team add-member` and friends pass `team=<name>` to resolve
		//     name → id.
		//   - After add-member, the daemon's Resolver#resolveURL passes
		//     `id=tid:<hex>` (no `team=` param) when posting the welcome
		//     chat. We answer with the inverse mapping out of
		//     SigchainStore.ExplicitTeamName.
		// `team=<name>` is the standard wire shape (AssertionTeamName →
		// "team"). `name=<name>` is used by the team-create pre-check
		// upstream where the daemon verifies a target subteam name
		// doesn't collide before posting the new_subteam + subteam_head
		// pair. Both resolve identically.
		name := r.URL.Query().Get("team")
		if name == "" {
			name = r.URL.Query().Get("name")
		}
		if name != "" {
			teamID := sigchain.LookupExplicitTeam(name)
			if teamID == "" {
				writeEnvelope(w, http.StatusOK,
					statusErr(SCTeamNotFound, "TEAM_NOT_FOUND", fmt.Sprintf("Team %q does not exist", name)), nil)
				return
			}
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"id":   teamID,
				"name": map[string]interface{}{"parts": []interface{}{name}},
			})
			return
		}
		// `tid=<hex>` is the wire shape upstream's Resolver uses when
		// translating an AssertionTeamID to a team/get lookup (see
		// assertion.go::AssertionTeamID.ToLookup → key="tid"). `id=` is
		// the wire shape used by the post-create welcome chat send path
		// (resolveURL with the cached tid: assertion). Both resolve the
		// same way — accept either.
		teamID := r.URL.Query().Get("id")
		if teamID == "" {
			teamID = r.URL.Query().Get("tid")
		}
		if teamID != "" {
			resolvedName := sigchain.ExplicitTeamName(teamID)
			if resolvedName == "" {
				writeEnvelope(w, http.StatusOK,
					statusErr(SCTeamNotFound, "TEAM_NOT_FOUND", fmt.Sprintf("Team %q does not exist", teamID)), nil)
				return
			}
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"id":   teamID,
				"name": map[string]interface{}{"parts": []interface{}{resolvedName}},
			})
			return
		}
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "team=, name=, id=, or tid= required for lookup_only"), nil)
		return
	}
	teamID := r.URL.Query().Get("id")
	if teamID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "team_id required"), nil)
		return
	}
	// showcase_only short-circuit: the daemon's
	// teams.GetTeamShowcase (showcase_helper.go:11) posts
	// id+showcase_only=true and only reads rt.Showcase. Skip the
	// chain-rebuild path; emit just {id, name, showcase}. The team
	// name lookup is best-effort — for teams that exist only in the
	// teamShowcases store (no sigchain) we still want the showcase
	// blob to round-trip, so we fall back to an empty name parts
	// list rather than 404.
	if r.URL.Query().Get("showcase_only") == "1" || r.URL.Query().Get("showcase_only") == "true" {
		nameParts := []interface{}{}
		if n := sigchain.ExplicitTeamName(teamID); n != "" {
			nameParts = []interface{}{n}
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"id":       teamID,
			"name":     map[string]interface{}{"parts": nameParts},
			"showcase": renderTeamShowcase(teamShowcases.get(teamID)),
		})
		return
	}
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/get: caller not identifiable"), nil)
		return
	}
	links := sigchain.TeamLinks(teamID)
	// Honor the daemon's `low` query: when the caller already has cached
	// links up to seqno N, it sets low=N and expects only links at seqno > N
	// in the response. Returning the full chain here looks innocent but
	// fails the loader's prev-chain check — link 0 of the response would be
	// the genesis (prev=null), while the daemon's local "previous link_id"
	// is the cached team.root's link_id, so `link.Prev().Eq(prev)` mismatches
	// with the genesis null. Upstream serves only the new tail; mirror that.
	low := 0
	if s := r.URL.Query().Get("low"); s != "" {
		_, _ = fmt.Sscanf(s, "%d", &low)
	}
	chain := make([]map[string]interface{}, 0, len(links))
	for i, link := range links {
		seqno := i + 1
		if seqno <= low {
			continue
		}
		// Upstream's sigTeamItemRaw struct literal for non-team.root team
		// links (change_membership, settings, rotate_key, …) does NOT set
		// SigMultiItem.Version, so the daemon POSTs `version: 0` even
		// though the inner JSON body declares `body.version: 2`. The team
		// loader's AssertFields then compares the outer-link Version (2,
		// from our msgpack OuterLinkV2Partial2) against `inner.Body.Version`
		// (2, from the JSON body) and works fine — BUT importLink picks
		// V1 vs V2 codepath by reading the *envelope's* `sig_version`
		// field. If we ship sig_version=0, the daemon errors "cannot read
		// signature version from server"; if we ship sig_version=1, it
		// tries V1 NaCl parsing which doesn't match our si2 envelope.
		// Derive an effective version from sig_inner's body.version so
		// the daemon takes the V2 codepath consistently. Falls back to
		// the stored Version when the inner JSON is opaque.
		effectiveVersion := link.Version
		if effectiveVersion < 2 && link.SigInner != "" {
			var probe struct {
				Body struct {
					Version int `json:"version"`
				} `json:"body"`
			}
			if json.Unmarshal([]byte(link.SigInner), &probe) == nil && probe.Body.Version >= 2 {
				effectiveVersion = probe.Body.Version
			}
		}
		entry := map[string]interface{}{
			"sig":          link.Sig,
			"signing_kid":  link.SigningKID,
			"type":         link.Type,
			"seq_type":     link.SeqType,
			"sig_inner":    link.SigInner,
			"version":      effectiveVersion,
			"sig_version":  effectiveVersion,
			"seqno":        seqno,
			"payload_json": link.SigInner,
		}
		// V2 link replay: reconstruct si2 + link_id from the stored fields
		// so the daemon's importLinkFromServerV2Unstubbed computes the same
		// link_id and matches it against the merkle leaf's advertised tail.
		if effectiveVersion >= 2 {
			// ReplayV2Link reads link.Version internally for some defaults
			// (e.g. for V2 it looks at sig_inner). Pass a shallow copy with
			// effectiveVersion to keep the call deterministic for synthetic
			// V0-on-the-wire links.
			replay := *link
			if replay.Version < 2 {
				replay.Version = effectiveVersion
			}
			if si2, _, err := ReplayV2Link(&replay); err == nil {
				entry["si2"] = si2
			}
		}
		chain = append(chain, entry)
	}

	// Prefer the daemon-POSTed per-team-key box (stored from sig/multi's
	// per_team_key block) — that's the only one whose derived KIDs match
	// the team_root sigchain link the daemon already accepted. If none was
	// ever POSTed for this team (seeded teams in tests, etc.) fall back to
	// a synthesized one keyed off the team_id.
	var teamBox map[string]interface{}
	callerUID := ""
	if u, ok := users.ByUsername(callerUsername); ok {
		callerUID = u.UID
	}
	// Subteam-reader path: when the daemon loads a parent team purely to
	// verify a subteam's parent pointer (read_subteam_id query param set),
	// AND the caller is no longer a current member of the parent, omit the
	// box. Shipping the caller's stale gen-N box would trip putSeedChecks
	// (ftl.go:1198) because the daemon's state.PerTeamKeySeedsUnverified
	// ends up with a sparse gen→seed map — only gen=N is set (where N is
	// when the caller was last added), so iteration over [1..latestChainGen]
	// fails with "unexpected nil PerTeamKeySeedsUnverified at 1".
	//
	// Returning nil box skips unboxPerTeamSecrets, leaves
	// PerTeamKeySeedsUnverified empty, and putSeedChecks iterates zero
	// times → no error. The daemon still verifies the parent's chain
	// (which is what it actually needs for the subteam parent-pointer
	// proof). When the caller IS a current member (e.g. alice creating
	// subteams under her own parent), keep the box so subteam create
	// proceeds.
	readSubteamID := r.URL.Query().Get("read_subteam_id")
	isCurrentMember := false
	for _, memberUID := range sigchain.TeamMembers(teamID) {
		if memberUID == callerUID {
			isCurrentMember = true
			break
		}
	}
	// subteam_reader flag mirrors upstream's TeamUpdate.SubteamReader field
	// (libkb/types.go::TeamUpdate). When true, loader.go:877-882 skips the
	// addSecrets call entirely — which is exactly what walkUpToAdmin needs
	// when bob's slow-loader recursively loads the parent team during
	// subteam send (his admin's permission is granted as an implicit
	// admin from parent). Without this flag, the daemon hits
	// unboxPerTeamSecrets(nil) → "no key box from server" even though
	// it doesn't need the secrets for the proof walk.
	// A private team is not readable by a non-member (a removed member
	// included): upstream answers SCTeamReadError, which the daemon reports
	// as "You are not a member of team ..." (teams/errors.go
	// fixupTeamGetError) and chat/KBFS treat as a read error. Implicit
	// admins count as members (TeamMembers); the subteam-reader load of a
	// parent below stays allowed.
	if !isCurrentMember && (readSubteamID == "" || readSubteamID == teamID) &&
		len(links) > 0 && !keybase1.TeamID(teamID).IsPublic() {
		log.Printf("team/get: team=%s caller=%s is not a member → TEAM_READ_ERROR", teamID, callerUID)
		writeEnvelope(w, http.StatusOK, AppStatus{Code: 2623, Name: "TEAM_READ_ERROR",
			Desc: "You are not a member of this team"}, nil)
		return
	}
	subteamReaderFlag := false
	if readSubteamID != "" && readSubteamID != teamID && !isCurrentMember {
		log.Printf("team/get: omitting box for parent team=%s (caller=%s not a current member, read_subteam_id=%s)",
			teamID, callerUID, readSubteamID)
		teamBox = nil
		subteamReaderFlag = true
	} else if stored, ok := sigchain.TeamBox(teamID, callerUID); ok {
		teamBox = stored.AsJSON()
	} else if !isCurrentMember && len(sigchain.TeamLinks(teamID)) > 0 {
		// A non-member of a real (chain-backed) team gets the chain but no
		// key material, as upstream: no box and no reader key masks.
		teamBox = nil
	} else {
		recipientPub := perUserEncPublic(callerUsername)
		synth, err := sealTeamBox(teamID, recipientPub, userPerUserKeyLinkSeqno)
		if err != nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCGeneric, "GENERIC", "seal team box: "+err.Error()), nil)
			return
		}
		teamBox = synth
	}

	nameParts := []interface{}{}
	if regName := sigchain.ExplicitTeamName(teamID); regName != "" {
		nameParts = append(nameParts, regName)
	}
	// `prevs` lets the daemon walk down from `box.generation` to gen=1 via
	// decryptPrevSingle (teams/loader2.go::unboxPerTeamSecrets). Without
	// it, a member who first joined at gen>1 (e.g. bob re-added after a
	// remove-induced rotation) gets only the latest seed, and
	// putSeedChecks bails with "unexpected nil PerTeamKeySeedsUnverified
	// at 1" before any EK fetch path runs.
	//
	// The map is keyed by the generation that decrypts the entry, value
	// is the base64 prevKeySealedEncoded. Daemon expects strings (not
	// {nonce, ctext} objects) because prevKeySealedEncoded is a string
	// alias upstream (teams/keys.go:343).
	readerKeyMasks := []map[string]interface{}{}
	if teamBox != nil || subteamReaderFlag || isCurrentMember || len(sigchain.TeamLinks(teamID)) == 0 {
		readerKeyMasks = teamReaderKeyMasks(teamID, sigchain.MaxTeamPTKGeneration(teamID))
	}
	var prevsBody interface{} = nil
	if prevs := sigchain.TeamPrevs(teamID); len(prevs) > 0 {
		prevsBody = prevs
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"id":                    teamID,
		"name":                  map[string]interface{}{"parts": nameParts},
		"chain":                 chain,
		"subteam_reader":        subteamReaderFlag,
		"box":                   teamBox,
		"prevs":                 prevsBody,
		"reader_key_masks":      readerKeyMasks,
		"showcase":              renderTeamShowcase(teamShowcases.get(teamID)),
		"legacy_tlf_upgrade":    []interface{}{},
		"hidden":                []interface{}{},
		"ratchet_blinding_keys": nil,
	})
}

// handleUserHasRandomPW serves GET user/has_random_pw.json. The daemon's
// LoadPassphraseStateFromRemote (libkb/passphrase_state.go:93) calls this
// to discover whether the user has a known passphrase ("random_pw":false →
// PassphraseState_KNOWN) or only a paper-key/random one ("random_pw":true →
// PassphraseState_RANDOM). Required by `keybase pgp gen` — the command
// hard-errors with "failed to load passphrase state from any path" when
// no config/legacy/remote source returns a value (cmd_pgp_gen.go:73).
//
// Our seeded users are provisioned via `keybase oneshot --paperkey` (no
// passphrase set), so the truthful answer is random_pw=true. Once the
// emulator grows a `signup --passphrase` flow that records the choice,
// the response should switch to false for those accounts.
func handleUserHasRandomPW(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	// Accept either an X-Keybase-Session token (legacy password login) or a
	// NIST blob (paper-key / oneshot login) — identifyCaller handles both
	// shapes. Seeded users authenticate via NIST so requireSession alone
	// would reject them with SC_BAD_SESSION.
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unauthenticated caller"), nil)
		return
	}
	// Reflect the user's actual RandomPw bit when known. Bot signups
	// stamp this in handleSignup; seeded users default to false (they
	// have a PWHash). Falls back to true (paper-key-only) when the user
	// can't be found — preserves the historical default for the
	// integration test's oneshot users.
	randomPW := true
	if u, found := users.ByUsername(username); found {
		randomPW = u.RandomPw
		// Treat a missing PWHash AND non-RandomPw as still "no real
		// passphrase set" — matches the actual /key/fetch_private
		// auth surface where seeded users authenticate via NIST not
		// pwh.
		if !u.RandomPw && u.PWHash == "" {
			randomPW = true
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"random_pw": randomPW,
	})
}

// handleTeamConflictInfo serves GET team/conflict_info.json. The daemon
// calls this after team/implicit resolves a team_id, to decide whether
// the impteam display name has been forked by an SBS resolution
// conflict. Real Keybase returns {status, conflict_info} where
// conflict_info is null when no conflict has occurred (the overwhelming
// majority of impteams). Our emulator has no conflict modeling — we
// always return null. Without this endpoint the daemon's
// lookupImplicitTeamAndConflicts errors with 404, which kills the
// downstream FindConversationsLocal and breaks every chat operation
// after the first send.
func handleTeamConflictInfo(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"conflict_info": nil,
	})
}

// handleTeamImplicit serves GET team/implicit.json?display_name=<csv>&public=<0|1>
// — the daemon's chat layer resolves implicit teams ("alice,bob") into a
// team_id before chatting. Without this, baseInboxSource fails with 404
// during conv lookup, which kills any chat-send to a non-team conversation.
//
// First lookup for a given display name returns SCTeamReadError (2623):
// the daemon falls into creation mode, builds a team_root link
// (signed as the calling user), and POSTs it via sig/multi. sig/multi
// extracts the canonical display name from the link's member list and
// registers display_name → team_id in SigchainStore (see
// implicitDisplayNameFromTeamRoot in auth_handlers.go).
//
// Subsequent lookups for that same display name now resolve to the
// registered team_id. This matters for `chat api delete` (and other
// callers that strictly require an existing conversation match —
// FindConversationsLocal → GetInboxQueryLocalToRemote → LookupID).
// Without registry hits there, the daemon errors with
// "no conversations matched", even though the team and conv both exist.
//
// Response shape per teams/implicit.go::implicitTeam: {team_id, display_name,
// is_private, conflicts, status}.
func handleTeamImplicit(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, sigchain *SigchainStore) {
	dn := r.URL.Query().Get("display_name")
	pub := r.URL.Query().Get("public") == "1"
	if dn == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "display_name required"), nil)
		return
	}
	if teamID := sigchain.LookupImplicitTeam(dn, pub); teamID != "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"team_id":      teamID,
			"display_name": dn,
			"is_private":   !pub,
			"conflicts":    []interface{}{},
		})
		return
	}
	// Daemon's IsTeamReadError (teams/errors.go) only checks the int code
	// 2623 (keybase1.StatusCode_SCTeamReadError); the name string is for
	// human inspection. Use the canonical TEAM_READ_ERROR name (no
	// leading SC_) to match the rest of the codebase's UPPER_SNAKE_CASE
	// envelope-name convention.
	writeEnvelope(w, http.StatusOK,
		AppStatus{Code: 2623, Name: "TEAM_READ_ERROR",
			Desc: "team does not exist: " + dn}, nil)
}

// handleSessCheck serves GET sesscheck.json — the daemon calls this at the
// end of LoginOneshot (engine/login_oneshot.go::checkLogin) to confirm the
// session it just established is good. The check passes if the response is
// HTTP 200 with a valid Keybase envelope; we don't actually do any auth on
// our side, but returning the OK envelope completes the login flow.
func handleSessCheck(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserCard serves GET user/card.json?uid=… — the lightweight profile
// card used by the daemon's UserCard cache and many UI flows. Pulls from
// UserStore + UserStore.Followers index. Returns shape libkb.card expects.
//
// When the caller has a session, looks up userBlocks for
// (caller_username, target_uid) and surfaces the chat + follow bits
// + the top-level `blocked` field (which the daemon's card decoder
// maps to UserCard.Blocked). Unauthenticated callers get the
// upstream APISessionTypeNONE path which defaults to no-blocks (a
// fresh client without a session can't see who the would-be caller
// blocked, so false is the safe default).
func handleUserCard(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	uid := r.URL.Query().Get("uid")
	u, ok := users.ByUID(uid)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	chatBlock := false
	followBlock := false
	if caller, ok := identifyCaller(r, users, sessions); ok {
		if e := userBlocks.get(caller, uid); e != nil {
			chatBlock = e.ChatBlock
			followBlock = e.FollowBlock
		}
	}
	followers := len(users.Followers(uid))
	// Build team_showcase[] from per-user memberShowcase store +
	// per-team teamShowcases (Step 467) + best-effort fq_name
	// resolution via sigchain.ExplicitTeamName (for sigchain-created
	// teams) then teamStore.ByID (for seeded teams). Unknown team_ids
	// still emit an entry with fq_name:"" so the daemon sees the
	// non-empty array — the desktop UI just renders a blank row when
	// fq_name is empty.
	teamShowcase := []interface{}{}
	for _, teamID := range memberShowcase.listShowcased(u.Username) {
		entry := map[string]interface{}{
			"team_id":           teamID,
			"fq_name":           "",
			"open":              false,
			"team_is_showcased": false,
			"description":       "",
			"role":              0,
			"public_admins":     []interface{}{},
			"num_members":       0,
		}
		if sigchain := sigchainFromCtx(r.Context()); sigchain != nil {
			if name := sigchain.ExplicitTeamName(teamID); name != "" {
				entry["fq_name"] = name
			}
		}
		if entry["fq_name"] == "" {
			if teams := teamsFromCtx(r.Context()); teams != nil {
				if t, ok := teams.ByID(teamID); ok {
					entry["fq_name"] = t.Name
					entry["open"] = t.OpenJoin
					entry["num_members"] = len(t.Members)
				}
			}
		}
		if rec := teamShowcases.get(teamID); rec != nil {
			entry["team_is_showcased"] = rec.IsShowcased
			if rec.Description != nil {
				entry["description"] = *rec.Description
			}
		}
		teamShowcase = append(teamShowcase, entry)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"follow_summary": map[string]interface{}{
			"following": users.FollowingCount(uid),
			"followers": followers,
		},
		"profile": map[string]interface{}{
			"full_name": u.FullName,
			"location":  u.Location,
			"bio":       u.Bio,
			"website":   "",
			"twitter":   "",
		},
		"team_showcase": teamShowcase,
		// airdrop_registered comes from stellarStore.airdropRegistered
		// (Step 481). Step 481's POST stellar/airdrop/register flips
		// the bit; user/card surfaces it for the queried user.
		"airdrop_registered": func() bool {
			if store := stellarStoreFromCtx(r.Context()); store != nil {
				return store.AirdropRegistered(u.Username)
			}
			return false
		}(),
		"stellar_hidden": true,
		// `blocked` is upstream's UserCard.Blocked — populated from
		// card.UserBlocks.Chat (libkb/user_card.go:75). Mirroring
		// that so a caller's POSTed chat-block actually surfaces in
		// the desktop "blocked user" badge.
		"blocked": chatBlock,
		"user_blocks": map[string]interface{}{
			"chat":   chatBlock,
			"follow": followBlock,
		},
	})
}

// handleUserListFollowersForDisplay serves GET
// user/list_followers_for_display.json — returns the follower list for the
// queried UID. Corpus uses autoCamel=1 which switches field names to
// camelCase (csrfToken not csrf_token). Reads from UserStore.Followers,
// populated by handleFollow; un-followed users get an empty list.
func handleUserListFollowersForDisplay(w http.ResponseWriter, r *http.Request, users *UserStore, _ *Sessions) {
	targetUID := r.URL.Query().Get("uid")
	follows := []interface{}{}
	if targetUID != "" {
		for _, fuid := range users.Followers(targetUID) {
			if u, ok := users.ByUID(fuid); ok {
				follows = append(follows, map[string]interface{}{
					"uid":      u.UID,
					"username": u.Username,
					"fullName": u.FullName,
				})
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"csrfToken": randomHex(16),
		"users":     follows,
		"version":   1,
	})
}

// handleUserListFollowingForDisplay serves user/list_following_for_display.json
// — the people the given uid follows. Mirror of the followers handler, using
// the reverse direction of the follow graph.
func handleUserListFollowingForDisplay(w http.ResponseWriter, r *http.Request, users *UserStore, _ *Sessions) {
	sourceUID := r.URL.Query().Get("uid")
	following := []interface{}{}
	if sourceUID != "" {
		for _, tuid := range users.Following(sourceUID) {
			if u, ok := users.ByUID(tuid); ok {
				following = append(following, map[string]interface{}{
					"uid":      u.UID,
					"username": u.Username,
					"fullName": u.FullName,
				})
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"csrfToken": randomHex(16),
		"users":     following,
		"version":   1,
	})
}

// handlePassphraseRecover serves GET passphrase/recover.json?kid=… — corpus
// shows `{ctext, passphrase_generation, status}`. ctext is the recovery
// ciphertext stored against a given KID. Empty for unprovisioned users.
// NIST-aware via identifyCaller; legacy requireSession would reject
// paperkey/oneshot daemons' NIST tokens.
func handlePassphraseRecover(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "passphrase/recover: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"ctext":                 "",
		"passphrase_generation": 1,
	})
}

// handleKBFSFavoriteList serves GET /kbfs/favorite/list — the daemon's
// engine.FavoriteList engine hits this to populate the user's local
// favorites cache. Response shape per
// client/go/protocol/keybase1/favorite.go::FavoritesResult,
// which the FavoriteList engine decodes via libkb.API.GetDecode:
//
//	{ favorites: [], ignored: [], new: [] }
//
// Each entry is a keybase1.Folder; favorites populated from server-side
// KBFS metadata in production. We return empty lists — neither the
// `keybase favorite list` CLI nor `fs ls /keybase/private` (which falls
// through to GetFavorites for the dir-listing) cares whether the result
// is empty, only that the call doesn't error.
// handleKBFSUpgrade serves GET /kbfs/upgrade.json. Polled by the daemon's
// BackgroundTLFUpdater every ~20s with app_type=1 (KBFS) and app_type=2
// (CHAT). Production servers return a TLF that needs upgrading from V1
// MD to V2 (and similar one-time migration tasks); for the emulator we
// always return "nothing to upgrade", which the daemon treats as a
// clean no-op. Upstream parses `tlf_id` + `final` (per
// libkb/tlfupgrade.go). Empty tlf_id signals "no work". Empty response
// envelope (status=ok, no body fields) also works — the daemon's
// jsonparserw tolerates absent keys.
func handleKBFSUpgrade(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/upgrade: caller not identifiable"), nil)
		return
	}
	// Daemon decodes into a tagged union GetTLFForUpgradeRes
	// (tlfupgrade/prot.go): {typ, tlfavailable?, delay?, err?, disabled?}.
	// v0 emitted {tlf_id, final} which the daemon didn't read at all —
	// typ defaulted to 0 (TLFAVAILABLE) and the daemon's switch errored
	// "unexpected nil value for Tlfavailable__".
	//
	// Emit DISABLED (typ=3) with a far-future delay so the
	// BackgroundTLFUpdater sleeps for ~24h before retrying. gregor1.Time
	// is unix-nanos*1000; we send a literal millisecond value.
	tomorrow := time.Now().Add(24*time.Hour).UnixNano() / int64(time.Millisecond)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"typ": 3, // GetTLFForUpgradeResType_DISABLED
		"disabled": map[string]interface{}{
			"delay": tomorrow,
		},
	})
}

// handleInviteFriendsNumInvites serves GET /invite_friends/num_invites.json.
// Polled by the InviteFriendsPollBackground task; the response carries how
// many invites the user has available + display flags.
//
// Daemon's invitefriends/api.go::GetCounts decodes camelCase keys
// {numInvites, percentageChange, showNumInvites, showFire,
// tooltipMarkdown} — v0 emitted snake_case num_invites which the
// daemon silently dropped (all fields zero-valued, badge count
// renders as 0 — desired outcome but for the wrong reason).
func handleInviteFriendsNumInvites(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "invite_friends/num_invites: caller not identifiable"), nil)
		return
	}
	remaining := inviteFriends.remaining(username)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"numInvites":       remaining,
		"percentageChange": 0.0,
		"showNumInvites":   remaining > 0,
		"showFire":         false,
		"tooltipMarkdown":  "",
	})
}

// memberShowcaseStore tracks per-(username, team_id) is_showcased
// flag. POST team/member_showcase records the flag; GET reads it
// back. Unset → false (the daemon's "not showcased" default).
type memberShowcaseStore struct {
	mu        sync.RWMutex
	showcased map[string]map[string]bool // username → team_id → bool
}

func newMemberShowcaseStore() *memberShowcaseStore {
	return &memberShowcaseStore{showcased: map[string]map[string]bool{}}
}

func (s *memberShowcaseStore) set(username, teamID string, showcased bool) {
	if username == "" || teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.showcased[username] == nil {
		s.showcased[username] = map[string]bool{}
	}
	s.showcased[username][teamID] = showcased
}

func (s *memberShowcaseStore) get(username, teamID string) bool {
	if username == "" || teamID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.showcased[username]
	if !ok {
		return false
	}
	return per[teamID]
}

// listShowcased returns the team_ids the user has marked showcased
// (per their team/member_showcase POSTs). Empty slice when the user
// has touched no entries or only set is_showcased=false on them.
// Used by handleUserCard to populate the team_showcase[] array.
func (s *memberShowcaseStore) listShowcased(username string) []string {
	if username == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.showcased[username]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(per))
	for teamID, on := range per {
		if on {
			out = append(out, teamID)
		}
	}
	return out
}

var memberShowcase = newMemberShowcaseStore()

// handleTeamMemberShowcase serves GET + POST /team/member_showcase.json.
// teams.SetTeamMemberShowcase (teams/showcase_helper.go:127) POSTs
// args tid + is_showcased to flip the caller's "showcase on profile"
// preference for the given team. teams.GetTeamAndMemberShowcase
// (showcase_helper.go:66) GETs the same endpoint with tid to read it
// back. Decoded as memberShowcaseRes{IsShowcased bool}.
//
// Stored per (username, team_id) in memberShowcaseStore so the daemon's
// flip-then-fetch round-trip surfaces the chosen value rather than
// always defaulting to false (which silently broke any "tick to
// showcase" desktop UI flow).
func handleTeamMemberShowcase(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "team/member_showcase: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("tid")
	if teamID == "" {
		teamID = r.URL.Query().Get("tid")
	}
	if r.Method == http.MethodPost {
		isShowcasedStr := r.FormValue("is_showcased")
		isShowcased := isShowcasedStr == "true" || isShowcasedStr == "1"
		memberShowcase.set(username, teamID, isShowcased)
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"is_showcased": memberShowcase.get(username, teamID),
	})
}

// contactSettingsStore tracks the per-user ContactSettings posted via
// POST /account/contact_settings.json. Real Keybase persists these
// server-side; in the emulator we hold them in memory so the daemon's
// SetContactSettings → GetContactSettings round trip the same payload.
type contactSettingsStore struct {
	mu       sync.RWMutex
	settings map[string]json.RawMessage // username → raw JSON body
}

func newContactSettingsStore() *contactSettingsStore {
	return &contactSettingsStore{settings: map[string]json.RawMessage{}}
}

func (c *contactSettingsStore) set(username string, raw json.RawMessage) {
	if username == "" || len(raw) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settings[username] = append(json.RawMessage(nil), raw...)
}

func (c *contactSettingsStore) get(username string) (json.RawMessage, bool) {
	if username == "" {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	raw, ok := c.settings[username]
	return raw, ok
}

var contactSettings = newContactSettingsStore()

// handleAccountContactSettings serves GET + POST
// /account/contact_settings.json — the user's contact-settings
// preferences. Daemon-side parser (libkb/contact_settings.go::
// GetContactSettingsResponse):
//
//	{settings: ContactSettings}
//
// where ContactSettings has version, allow_followee_degrees,
// allow_good_teams, enabled, and teams[].
//
// POST records the body's settings field per-user; GET returns the
// stored body if any, else the permissive default (enabled=false →
// no contact-settings filtering, matching a fresh account).
func handleAccountContactSettings(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "account/contact_settings: caller not identifiable"), nil)
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Settings json.RawMessage `json:"settings"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		if len(body.Settings) > 0 {
			contactSettings.set(username, body.Settings)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	if raw, ok := contactSettings.get(username); ok {
		// Re-emit the stored body verbatim so version + teams[] + flag
		// round-trip byte-for-byte regardless of which fields the caller
		// touched (the daemon's GetDecode strict-decode tolerates the
		// extra fields it didn't write).
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"settings": raw,
		})
		return
	}
	version := 1
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"settings": map[string]interface{}{
			"version":                &version,
			"allow_followee_degrees": 0,
			"allow_good_teams":       true,
			"enabled":                false,
			"teams":                  []interface{}{},
		},
	})
}

// handleTeambotKey accepts POST /teambot/key.json (team_id, sig, box,
// is_ephemeral, application). The daemon posts per-bot ephemeral keys for
// restricted-bot members so they can decrypt @-mention-tagged messages.
// Our EKStore doesn't model per-bot EKs separately — the team_ek path
// already serves any team member (including bots) the latest team EK
// statement and a box keyed by recipient UID, so we accept-and-noop here.
// The daemon proceeds as if the teambot key is published successfully.
//
// Real Keybase distinguishes teambot_ek from team_ek (per-bot vs per-team
// key for restricted-bot filtering). The emulator currently treats bots
// the same as any team member at the EK layer; this stub just silences the
// 404 noise.
func handleTeambotKey(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "teambot/key: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserGetBlocks serves GET /user/get_blocks.json — returns the list
// of users the caller has blocked. Daemon-side parser (engine/user_blocks_get.go):
//
//	{blocks: [{block_uid, block_username, ctime, mtime, chat, follow}]}
//
// Empty list ⇒ CLI prints "You haven't blocked anyone yet."
//
// Reads from the per-process userBlocks store populated by POST
// user/block + POST user/set_blocks. Translates BlockedUID back to
// block_username via UserStore.ByUID so the daemon's
// UserBlocksGetResponse decoder gets both keys populated (block_uid
// is required; block_username is informational but the desktop UI
// renders it).
func handleUserGetBlocks(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	caller, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/get_blocks: caller not identifiable"), nil)
		return
	}
	entries := userBlocks.list(caller)
	out := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		blockedUsername := ""
		if u, ok := users.ByUID(e.BlockedUID); ok {
			blockedUsername = u.Username
		}
		out = append(out, map[string]interface{}{
			"block_uid":      e.BlockedUID,
			"block_username": blockedUsername,
			"ctime":          e.CTime,
			"mtime":          e.MTime,
			"chat":           e.ChatBlock,
			"follow":         e.FollowBlock,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"blocks": out,
	})
}

// handlePing serves POST + GET /ping.json. The daemon's `keybase ping`
// command hits the endpoint twice (Post then Get) and reports
// "API Server at <URL> is up" on success. No body fields required —
// just an OK envelope. No auth requirement (the daemon doesn't set
// SessionType=REQUIRED), so we don't gate via identifyCaller.
func handlePing(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleWotGet serves GET /wot/get.json?vouchee=…&voucher=… — the
// web-of-trust attestation list endpoint. Daemon-side parser:
// libkb/wot.go::apiWot { Vouches []serverWotVouch `json:"webOfTrust"` }.
//
// Reads from webOfTrust (populated by recordWotLink at sig/multi
// POST time). Filters by vouchee/voucher when the query supplies
// those args. Each returned entry round-trips the original
// vouch_expansion blob byte-for-byte so the daemon's
// ExtractExpansionObj hmac check passes.
//
// vouchee/voucher query args accept either UID or username — Step
// 381 (`keybase wot accept alice`) posts the username, while the
// daemon's FetchWotVouches({}) leaves both empty for "list all
// vouches for me." We resolve username → UID via UserStore.
func handleWotGet(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "wot/get: caller not identifiable"), nil)
		return
	}
	resolve := func(s string) string {
		if s == "" {
			return ""
		}
		if u, ok := users.ByUID(s); ok {
			return u.UID
		}
		if u, ok := users.ByUsername(s); ok {
			return u.UID
		}
		return s
	}
	voucheeUID := resolve(r.URL.Query().Get("vouchee"))
	voucherUID := resolve(r.URL.Query().Get("voucher"))
	entries := webOfTrust.list(voucheeUID, voucherUID)
	out := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		row := map[string]interface{}{
			"voucher":              e.VoucherUID,
			"voucher_eldest_seqno": e.VoucherEldestSeqno,
			"vouchee":              e.VoucheeUID,
			"vouchee_eldest_seqno": e.VoucheeEldestSeqno,
			"vouch_sig":            e.VouchSigID,
			"vouch_expansion":      e.VouchExpansionJSON,
			"status":               e.Status,
		}
		if e.ReactionSigID != "" {
			row["reaction_sig"] = e.ReactionSigID
			row["reaction_expansion"] = e.ReactionExpansionJSON
		}
		out = append(out, row)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"webOfTrust": out,
	})
}

// favoritesStore tracks per-user kbfs favorites. The daemon's
// FavoriteAdd + FavoriteIgnore engines both POST to
// /kbfs/favorite/add with status="favorite" or "ignored"; the
// FavoriteList engine GETs /kbfs/favorite/list and decodes
// {favorites:[Folder], ignored:[Folder], new:[Folder]}. New holds
// folders someone else favorited with this user in the name, until the
// user favorites or ignores them (see addNewForMembers).
type favoritesStore struct {
	mu sync.RWMutex
	// entries[username] = (favKey(type, tlf_name) → entry): a private and
	// a public folder can share a name. status flips between
	// "favorite" and "ignored" — there's no separate unfavorite
	// endpoint upstream; switching status moves the entry between
	// the two output buckets.
	entries map[string]map[string]*favoriteEntry
}

type favoriteEntry struct {
	TLFName    string
	FolderType int    // keybase1.FolderType: 1=PRIVATE, 2=PUBLIC, 3=TEAM
	Status     string // "favorite", "ignored" or "new"
}

func newFavoritesStore() *favoritesStore {
	return &favoritesStore{entries: map[string]map[string]*favoriteEntry{}}
}

func (s *favoritesStore) set(username string, e *favoriteEntry) {
	if username == "" || e == nil || e.TLFName == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries[username] == nil {
		s.entries[username] = map[string]*favoriteEntry{}
	}
	s.entries[username][favKey(e)] = e
}

func favKey(e *favoriteEntry) string { return strconv.Itoa(e.FolderType) + ":" + e.TLFName }

// addIfAbsent records e for username unless that user already has an
// entry for the folder, so "new" never overrides a user's own choice.
// Reports whether it added.
func (s *favoritesStore) addIfAbsent(username string, e *favoriteEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[username][favKey(e)]; ok {
		return false
	}
	if s.entries[username] == nil {
		s.entries[username] = map[string]*favoriteEntry{}
	}
	s.entries[username][favKey(e)] = e
	return true
}

// tlfMembers returns the usernames named in a private or public TLF name
// ("a,b#c" = writers a,b and reader c), minus a conflict suffix. Social
// assertions (alice@twitter) and email/phone are skipped: they are not
// users here.
func tlfMembers(name string) []string {
	if i := strings.Index(name, " "); i >= 0 {
		name = name[:i]
	}
	var out []string
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == ',' || r == '#' }) {
		if part != "" && !strings.ContainsAny(part, "@:") {
			out = append(out, strings.ToLower(part))
		}
	}
	return out
}

// list returns the (favorites, ignored, new) folder slices for the given
// user, each sorted by tlf_name for deterministic test output.
// FolderType=1 (PRIVATE) → private:true; 2 (PUBLIC) → private:false;
// 3 (TEAM) → private:false + folderType:3 (the daemon's Folder JSON
// shape always carries folderType so we always emit it).
func (s *favoritesStore) list(username string) (favorites, ignored, fresh []map[string]interface{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.entries[username]
	if len(m) == 0 {
		return nil, nil, nil
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		e := m[name]
		folder := map[string]interface{}{
			"name":          e.TLFName,
			"private":       e.FolderType == 1, // PRIVATE
			"created":       false,
			"folderType":    e.FolderType,
			"reset_members": []interface{}{},
		}
		switch e.Status {
		case "ignored":
			ignored = append(ignored, folder)
		case "new":
			fresh = append(fresh, folder)
		default:
			favorites = append(favorites, folder)
		}
	}
	return favorites, ignored, fresh
}

// Snapshot/Restore persist favorites.json: without it a restart empties
// every user's folder list until each daemon happens to re-add.
func (s *favoritesStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(s.entries)
}

func (s *favoritesStore) Restore(data []byte) error {
	var entries map[string]map[string]*favoriteEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	// Re-key on load, so snapshots keyed by bare name still restore.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = map[string]map[string]*favoriteEntry{}
	for user, m := range entries {
		for _, e := range m {
			if e == nil || e.TLFName == "" {
				continue
			}
			if s.entries[user] == nil {
				s.entries[user] = map[string]*favoriteEntry{}
			}
			s.entries[user][favKey(e)] = e
		}
	}
	return nil
}

var favorites = newFavoritesStore()

func handleKBFSFavoriteList(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	// Paperkey/oneshot daemons authenticate via NIST tokens; legacy
	// requireSession would reject those with SCBadSession ("unknown
	// session token"). identifyCaller handles both shapes.
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/favorite/list: caller not identifiable"), nil)
		return
	}
	favs, ignored, fresh := favorites.list(username)
	if favs == nil {
		favs = []map[string]interface{}{}
	}
	if ignored == nil {
		ignored = []map[string]interface{}{}
	}
	if fresh == nil {
		fresh = []map[string]interface{}{}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"favorites": favs,
		"ignored":   ignored,
		"new":       fresh,
	})
}

// handleKBFSFavoriteAdd serves POST /kbfs/favorite/add — the daemon's
// FavoriteAdd engine (engine/favorite_add.go) and the FavoriteIgnore
// engine (engine/favorite_ignore.go) both post to this same endpoint
// with different `status` values ("favorite" vs "ignored"). The CLI's
// `keybase favorite add` is the typical caller. Args are tlf_name,
// folder_type, status; response is a bare OK envelope.
//
// Records the (tlf_name, folder_type, status) tuple under the caller
// in the favoritesStore so a subsequent GET /kbfs/favorite/list
// surfaces the entry under the right bucket (favorites vs ignored).
// Re-posting the same TLF with a different status moves it between
// buckets (matches upstream's "set, not append" semantics).
func handleKBFSFavoriteAdd(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/favorite/add: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	tlfName := r.FormValue("tlf_name")
	if tlfName == "" {
		// Bare OK still — matches the upstream "no-op on missing tlf"
		// behavior the daemon's engine retries don't blow up on.
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	folderType, _ := strconv.Atoi(r.FormValue("folder_type"))
	status := r.FormValue("status")
	if status == "" {
		status = "favorite"
	}
	favorites.set(username, &favoriteEntry{
		TLFName:    tlfName,
		FolderType: folderType,
		Status:     status,
	})
	if status == "favorite" {
		addNewForMembers(r.Context(), users, username, tlfName, folderType)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// addNewForMembers lists a private or public folder as "new" for every
// other user named in it who has no entry for it yet, and pokes their
// daemons with a kbfs.favorites gregor item: the daemon caches favorites
// for a week and refetches early only on that item. Team folders are left
// alone (membership is not in the name).
func addNewForMembers(ctx context.Context, users *UserStore, by, tlfName string, folderType int) {
	// A space means a device-local conflict copy or a reset suffix: not a
	// folder to offer anyone else.
	if (folderType != 1 && folderType != 2) || strings.Contains(tlfName, " ") { // PRIVATE, PUBLIC
		return
	}
	// KBFS favorites every folder it opens, so a non-member browsing a
	// public folder must not announce it to the members.
	by = strings.ToLower(by)
	members := tlfMembers(tlfName)
	if !slices.Contains(members, by) {
		return
	}
	var uids []string
	for _, name := range members {
		if name == by {
			continue
		}
		u, ok := users.ByUsername(name)
		if !ok {
			continue
		}
		if favorites.addIfAbsent(name, &favoriteEntry{TLFName: tlfName, FolderType: folderType, Status: "new"}) {
			uids = append(uids, u.UID)
		}
	}
	// Off the request path: an unreachable chat server must not hold up
	// the daemon's favorites queue.
	if pusher := chatPusherFromCtx(ctx); pusher != nil && len(uids) > 0 {
		go func() {
			for _, uid := range uids {
				pusher.PushGregorItem(context.Background(), uid, "kbfs.favorites", "{}")
			}
		}()
	}
}

// defaultCloneTokenValue mirrors libkb.DefaultCloneTokenValue — the
// 32-hex sentinel the daemon posts as `prior` on a device's very
// first run (before it has received any token from the server). Used
// by the deviceCloneStore "is this the first run?" branch.
const defaultCloneTokenValue = "00000000000000000000000000000000"

// deviceCloneStore tracks the rolling clone-detection token the
// server most recently issued for each device_id, plus the count of
// distinct clones it has observed for that device. Mirrors upstream's
// `cloneDetectionResponse{Token, Clones}` round trip semantics.
//
// State machine (matches the engine/device_clone_state_test.go
// invariants — FirstRun / SuccessfulUpdate / RecoveryFromFailure*
// / CloneDetected):
//
//	state := store[device_id]
//	// First-ever POST: accept the daemon's stage as the canonical token.
//	if state == nil { state = {LastIssued: stage, Clones: 1} }
//	else if prior == state.LastIssued {
//	  // Normal advance — daemon's previous token matched ours.
//	  state.LastIssued = stage
//	}
//	else if stage == state.LastIssued {
//	  // Client lost the ack on the previous round but server had
//	  // already advanced. Recover by treating as a no-op.
//	}
//	else {
//	  // Genuine clone: incoming.prior is stale (someone else burned
//	  // it). Advance LastIssued + bump clones.
//	  state.LastIssued = stage
//	  state.Clones++
//	}
//	return {token: state.LastIssued, clones: state.Clones}
//
// Why the daemon-supplied `stage` becomes the new server token: the
// daemon mints stage as 16 random bytes (libkb/device_clone_state.go::
// UpdateDeviceCloneState line 47), so reusing it saves the server
// from minting its own randomness while keeping the daemon's
// "Prior advances to res.Token after each successful update"
// invariant.
type deviceCloneState struct {
	LastIssued string
	Clones     int
}

type deviceCloneStore struct {
	mu    sync.RWMutex
	state map[string]*deviceCloneState // device_id → state
}

func newDeviceCloneStore() *deviceCloneStore {
	return &deviceCloneStore{state: map[string]*deviceCloneState{}}
}

// advance applies one POST round to the store. Returns the
// {token, clones} pair the response envelope should carry. Idempotent
// in the recovery branch (incoming.stage already matches what we
// previously issued).
func (d *deviceCloneStore) advance(deviceID, prior, stage string) (string, int) {
	if deviceID == "" || stage == "" {
		// Empty device_id or empty stage: nothing meaningful to track.
		// Match the legacy "stable zero" behavior so daemons that fail
		// to send form fields don't choke on a status code change.
		return defaultCloneTokenValue, 1
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cur := d.state[deviceID]
	if cur == nil {
		cur = &deviceCloneState{LastIssued: stage, Clones: 1}
		d.state[deviceID] = cur
		return cur.LastIssued, cur.Clones
	}
	switch {
	case prior == cur.LastIssued:
		// Normal advance.
		cur.LastIssued = stage
	case stage == cur.LastIssued:
		// Client lost prior round's ack; server already advanced.
		// No state change — return what we have.
	default:
		// Clone: someone else burned `prior` earlier. Bump count and
		// still roll the token forward so the daemon's prior
		// continues to advance (the "despite there being a clone, the
		// prior still needs to change" invariant from upstream's
		// engine/device_clone_state_test.go::TestDeviceCloneState
		// CloneDetected).
		cur.LastIssued = stage
		cur.Clones++
	}
	return cur.LastIssued, cur.Clones
}

// snapshot returns the current {LastIssued, Clones} for a device_id —
// read-only, no rotation. Lets tests assert state without mutating.
func (d *deviceCloneStore) snapshot(deviceID string) (string, int, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	cur := d.state[deviceID]
	if cur == nil {
		return "", 0, false
	}
	return cur.LastIssued, cur.Clones, true
}

var deviceClones = newDeviceCloneStore()

// handleDeviceCloneDetectionToken serves POST /device/clone_detection_
// token.json — the daemon hits this from libkb/device_clone_state.go::
// UpdateDeviceCloneState on startup (SessionType=REQUIRED upstream
// but we don't enforce auth here so paperkey/oneshot daemons posting
// before any session is established don't bounce).
//
// Args (HTTPArgs serialized as form values):
//
//	device_id : the daemon's active DeviceID
//	prior     : the previous token the server returned (or
//	            DefaultCloneTokenValue on first run)
//	stage     : a fresh 16-byte hex random the daemon minted
//
// Response: {token: <next prior the daemon should persist>, clones:
// <count of clones the server has observed for this device_id>}.
//
// Before: returned a stable "0000…0" token + clones=0 every time, so
// the daemon's GetDeviceCloneState always saw Clones=1 (clamped from
// 0 by `if c < 1 { c = 1 }` in the reader) and never advanced the
// token. The rolling-token protocol couldn't possibly detect a clone
// because every device posted the same prior on every call.
//
// After: deviceCloneStore implements the real four-branch protocol
// (first-run / advance / recovery-from-lost-ack / clone-detected) so
// the daemon's Prior advances each round and a stale `prior` from a
// rolled-back clone gets caught with Clones++.
func handleDeviceCloneDetectionToken(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	_ = r.ParseForm()
	deviceID := r.FormValue("device_id")
	prior := r.FormValue("prior")
	stage := r.FormValue("stage")
	if prior == "" {
		prior = defaultCloneTokenValue
	}
	token, clones := deviceClones.advance(deviceID, prior, stage)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"token":  token,
		"clones": clones,
	})
}

// handleFeaturedBotsSearch serves GET /featured_bots/search.json —
// `keybase chat search-bots` calls this. SessionType=NONE upstream
// (teambot/featuredbot.go:102). Daemon's keybase1.SearchRes decodes
// {bots, isLastPage} (camelCase!). v0 emitted is_last (snake) +
// raw_score (unknown key) which the daemon silently dropped.
func handleFeaturedBotsSearch(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"bots":       []interface{}{},
		"isLastPage": true,
	})
}

// handleFeaturedBotsFeatured serves GET /featured_bots/featured.json
// — `keybase chat featured-bots` calls this. SessionType=NONE.
// Daemon's keybase1.FeaturedBotsRes decodes {bots, isLastPage}
// (camelCase). v0 emitted is_last (snake_case) — same fix as
// featured_bots/search.
func handleFeaturedBotsFeatured(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"bots":       []interface{}{},
		"isLastPage": true,
	})
}

// handleLogdumpSend serves POST /logdump/send.json — the daemon's
// status.LogSendContext (status/log_send.go:242) uploads a multipart
// body with log tarballs + traces. Real keybase.io returns
// {logdump_id: <uuid>}. The upstream APIArg uses SessionType=
// APISessionTypeOPTIONAL, so the daemon may post without
// X-Keybase-Session — we don't gate this endpoint on auth.
func handleLogdumpSend(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"logdump_id": randomHex(16),
	})
}

// handleTeamSearchSearch serves GET /teamsearch/search.json — the
// daemon's opensearch.Remote (teams/opensearch/search.go:184) hits
// this when `keybase team-search` runs with --use-remote, or as a
// fallback on a stale local index. Args: query + limit. Response:
// {results: []}. Empty list is fine for our scenario (no open teams
// to surface).
func handleTeamSearchSearch(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "teamsearch/search: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"results": []interface{}{},
	})
}

// handleTeamSearchRefresh serves GET /teamsearch/refresh.json — the
// daemon's opensearch.refreshOpenTeams + Local call this to (re)build
// the local index. Response shape is TeamSearchExport: {items,
// suggested}. Empty is sufficient.
func handleTeamSearchRefresh(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "teamsearch/refresh: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"items":     map[string]interface{}{},
		"suggested": []interface{}{},
	})
}

// handleUserPhoneNumbers handles BOTH GET and POST on
// /user/phone_numbers.json. The daemon shares the endpoint URL for
// list (GET) and add (POST) — phonenumbers/user.go:34 POSTs
// {phone_number, visibility} for AddPhoneNumber, line 67 GETs the
// list. Response on GET: `{phone_numbers: [UserPhoneNumber...]}`.
// POST returns a bare OK envelope and adds the number to
// phoneNumberStore (unverified; the daemon then calls
// /user/phone_number_verify to mark it verified).
func handleUserPhoneNumbers(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/phone_numbers: caller not identifiable"), nil)
		return
	}
	if r.Method == http.MethodPost || r.Method == http.MethodDelete {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			PhoneNumber string `json:"phone_number"`
			Visibility  int    `json:"visibility"`
		}
		if err := json.Unmarshal(body, &payload); err != nil || payload.PhoneNumber == "" {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "INPUT_ERROR", "user/phone_numbers: missing or invalid phone_number"), nil)
			return
		}
		if r.Method == http.MethodDelete {
			phoneNumbers.delete(username, payload.PhoneNumber)
		} else {
			phoneNumbers.add(username, payload.PhoneNumber)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"phone_numbers": phoneNumbers.list(username),
	})
}

// handleUserPrivate serves GET /user/private.json?uid=… — the
// daemon's libkb.LoadUserEmails (libkb/loaduser.go:510) hits this
// for `keybase account email list` and other email-related flows.
// The response is wrapped as `{them: {emails: {emails: [...]},
// phone_numbers: [...]}}`. Both lists come from their respective
// in-memory stores so /email/add writes are visible to subsequent
// reads here; v0 returned hardcoded [] which silently broke the
// add → list round trip (caller saw POST success but GET returned
// nothing).
func handleUserPrivate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/private: caller not identifiable"), nil)
		return
	}
	// Daemon's libkb.LoadUserEmails reads is_primary, is_verified, and
	// visibility via jsonw.GetInt — so we render bools as 0/1 ints
	// rather than relying on UserEmail's bool json tags.
	bint := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	emailList := []interface{}{}
	if u, found := users.ByUsername(username); found {
		for _, e := range u.Emails {
			emailList = append(emailList, map[string]interface{}{
				"email":       e.Email,
				"is_primary":  bint(e.IsPrimary),
				"is_verified": bint(e.IsVerified),
				"visibility":  e.Visibility,
			})
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"them": map[string]interface{}{
			"emails": map[string]interface{}{
				"emails": emailList,
			},
			"phone_numbers": phoneNumbers.list(username),
		},
	})
}

// homeStore tracks per-user HomeScreen state — visits counter +
// lastViewed (keybase1.Time = unix-ms) plus the active todo list
// surfaced in HomeScreen.items[]. POST /home/visit increments visits
// and stamps lastViewed=now; GET /home reflects them. POST
// /home/todo/skip with `type=<int>` prunes the matching todo from the
// list so the next GET /home shows it gone. Real Keybase persists this
// server-side so the desktop UI's "you have new home items" badge
// knows whether to surface unseen content.
type homeStore struct {
	mu    sync.RWMutex
	state map[string]*homeUserState
}

type homeUserState struct {
	Visits        int
	LastViewedMs  int64
	Todos         []int                  // HomeScreenTodoType ints, in insertion order
	Announcements []*homeAnnouncementRec // HomeScreenAnnouncement entries, in insertion order
}

// homeAnnouncementRec mirrors keybase1.HomeScreenAnnouncement
// (protocol/keybase1/home.go:272) closely enough for the daemon's
// HomeScreenItemData decoder. Each field maps 1:1 to the wire JSON
// emitted by handleHome.
type homeAnnouncementRec struct {
	ID           int    `json:"id"`
	Version      int    `json:"version"`
	AppLink      int    `json:"appLink"`
	ConfirmLabel string `json:"confirmLabel"`
	Dismissable  bool   `json:"dismissable"`
	IconURL      string `json:"iconUrl"`
	Text         string `json:"text"`
	URL          string `json:"url"`
}

func newHomeStore() *homeStore {
	return &homeStore{state: map[string]*homeUserState{}}
}

func (h *homeStore) ensure(username string) *homeUserState {
	s := h.state[username]
	if s == nil {
		s = &homeUserState{}
		h.state[username] = s
	}
	return s
}

func (h *homeStore) markVisit(username string) {
	if username == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.ensure(username)
	s.Visits++
	s.LastViewedMs = time.Now().UnixMilli()
}

func (h *homeStore) snapshot(username string) (int, int64) {
	if username == "" {
		return 0, 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.state[username]
	if s == nil {
		return 0, 0
	}
	return s.Visits, s.LastViewedMs
}

// addTodo appends todoType to the user's todo list. Idempotent: if the
// same type is already present, this is a no-op so the seed admin
// endpoint can be called twice without growing the list. The order of
// the existing list is preserved.
func (h *homeStore) addTodo(username string, todoType int) {
	if username == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.ensure(username)
	for _, t := range s.Todos {
		if t == todoType {
			return
		}
	}
	s.Todos = append(s.Todos, todoType)
}

// skipTodo removes the first entry matching todoType from the user's
// list. No-op if the type isn't present — matches the daemon's "skip
// is best-effort" semantics (the desktop UI POSTs even when the badge
// is stale).
func (h *homeStore) skipTodo(username string, todoType int) {
	if username == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.state[username]
	if s == nil {
		return
	}
	for i, t := range s.Todos {
		if t == todoType {
			s.Todos = append(s.Todos[:i], s.Todos[i+1:]...)
			return
		}
	}
}

// listTodos returns a copy of the user's todo-type list, oldest-first
// (insertion order). Empty when the user has none.
func (h *homeStore) listTodos(username string) []int {
	if username == "" {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.state[username]
	if s == nil || len(s.Todos) == 0 {
		return nil
	}
	out := make([]int, len(s.Todos))
	copy(out, s.Todos)
	return out
}

// addAnnouncement appends a HomeScreenAnnouncement entry to the user's
// list. Idempotent on the ID: re-adding the same ID overwrites the
// existing record in place (so a seed admin can update fields without
// duplicating). Order of the existing list is preserved.
func (h *homeStore) addAnnouncement(username string, rec *homeAnnouncementRec) {
	if username == "" || rec == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.ensure(username)
	for i, existing := range s.Announcements {
		if existing.ID == rec.ID {
			s.Announcements[i] = rec
			return
		}
	}
	s.Announcements = append(s.Announcements, rec)
}

// dismissAnnouncement removes the entry with matching ID from the
// user's announcement list. No-op if the ID isn't present.
func (h *homeStore) dismissAnnouncement(username string, id int) {
	if username == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.state[username]
	if s == nil {
		return
	}
	for i, a := range s.Announcements {
		if a.ID == id {
			s.Announcements = append(s.Announcements[:i], s.Announcements[i+1:]...)
			return
		}
	}
}

// listAnnouncements returns a copy of the user's announcement list,
// oldest-first (insertion order). Each entry is the *same* pointer
// stored — handleHome reads fields off it without further mutation,
// so aliasing is safe in the integration-test path.
func (h *homeStore) listAnnouncements(username string) []*homeAnnouncementRec {
	if username == "" {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.state[username]
	if s == nil || len(s.Announcements) == 0 {
		return nil
	}
	out := make([]*homeAnnouncementRec, len(s.Announcements))
	copy(out, s.Announcements)
	return out
}

var homeState = newHomeStore()

// handleHomeVisit serves POST /home/visit.json — `keybase home
// --mark-viewed` triggers Home#markViewedAPICall which POSTs to
// this endpoint with no args (Home#markViewedAPICall in
// home/home.go:374). Increments the per-user visits counter and
// stamps lastViewed=now in the homeStore. Subsequent GET /home
// reflects the new values so the daemon's
// HomeScreen{lastViewed, visits} round-trip works.
func handleHomeVisit(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "home/visit: caller not identifiable"), nil)
		return
	}
	homeState.markVisit(username)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleHomeTodoSkip serves POST /home/todo/skip.json — the daemon
// hits this when the user skips a todo item (Home#skipTodoType in
// home/home.go:273) or dismisses an announcement
// (Home#DismissAnnouncement in home/home.go:288). The two paths share
// the endpoint URL and branch on the form arg:
//
//	type=<int>         → HomeScreenTodoType to remove from items[]
//	announcement=<int> → HomeScreenAnnouncementID to remove from items[]
//
// Both branches drop the matching entry from homeStore so the next GET
// /home reflects the dismissal. Unknown IDs are no-ops (matches the
// daemon's best-effort dismiss semantics — the desktop UI POSTs even
// when the local badge is stale). Response is a bare OK envelope.
func handleHomeTodoSkip(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "home/todo/skip: caller not identifiable"), nil)
		return
	}
	_ = r.ParseForm()
	if typeStr := r.FormValue("type"); typeStr != "" {
		var t int
		if _, err := fmt.Sscanf(typeStr, "%d", &t); err == nil {
			homeState.skipTodo(username, t)
		}
	}
	if annStr := r.FormValue("announcement"); annStr != "" {
		var id int
		if _, err := fmt.Sscanf(annStr, "%d", &id); err == nil {
			homeState.dismissAnnouncement(username, id)
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleHomePoll serves GET /home/poll.json — Home#pollOnce
// (home/home.go:542) GETs this periodically to learn the next-poll
// interval. Response: {next_poll_secs: int}. We return a large
// value so the daemon doesn't churn.
func handleHomePoll(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "home/poll: caller not identifiable"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"next_poll_secs": 3600,
	})
}

// handleHome serves GET /home.json — the daemon's home/getToCache
// (home/home.go:121) calls this on `keybase home`, on app load, and
// on periodic refresh. The response is wrapped as {home:
// HomeScreen{lastViewed, version, visits, items[], followSuggestions[],
// announcementsVersion}}. items[] surfaces the per-user todo list
// stored in homeStore (seeded by /__emulator/seed_home_todo, pruned by
// /home/todo/skip); followSuggestions + announcements remain empty —
// the emulator has no people-recommender or server-pushed announcement
// pipeline. Per-user visits + lastViewed counters come from homeStore
// so the daemon's "have you marked it viewed yet?" badge tracking
// works.
//
// Each items[] entry is a HomeScreenItem with t=TODO (1) and a
// HomeScreenTodo body carrying the type int. dataExt mirrors the same
// tagged-union shape — the daemon's HomeScreenItem struct
// (protocol/keybase1/home.go:797) decodes both data + dataExt and the
// UI reads from whichever is populated.
func handleHome(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "home: caller not identifiable"), nil)
		return
	}
	visits, lastViewedMs := homeState.snapshot(username)
	todos := homeState.listTodos(username)
	announcements := homeState.listAnnouncements(username)
	items := make([]interface{}, 0, len(todos)+len(announcements))
	for _, t := range todos {
		items = append(items, map[string]interface{}{
			"badged": true,
			"data": map[string]interface{}{
				"t":    1, // HomeScreenItemType_TODO
				"todo": map[string]interface{}{"t": t},
			},
			"dataExt": map[string]interface{}{
				"t":    1,
				"todo": map[string]interface{}{"t": t},
			},
		})
	}
	for _, a := range announcements {
		annBody := map[string]interface{}{
			"id":           a.ID,
			"version":      a.Version,
			"appLink":      a.AppLink,
			"confirmLabel": a.ConfirmLabel,
			"dismissable":  a.Dismissable,
			"iconUrl":      a.IconURL,
			"text":         a.Text,
			"url":          a.URL,
		}
		items = append(items, map[string]interface{}{
			"badged": true,
			"data": map[string]interface{}{
				"t":            3, // HomeScreenItemType_ANNOUNCEMENT
				"announcement": annBody,
			},
			// HomeScreenItemDataExt only carries the TODO variant
			// upstream (protocol/keybase1/home.go:161). For
			// announcements we still emit a dataExt entry — the
			// daemon's decoder branches on dataExt.t and ignores any
			// missing variant body — so default to t:3 with no
			// payload, which is what an unset *HomeScreenTodoExt
			// would deserialize to.
			"dataExt": map[string]interface{}{
				"t": 3,
			},
		})
	}
	// announcementsVersion ticks per stored announcement so a future
	// "you have new announcements" badge can detect deltas without a
	// full items[] diff. Matches the daemon's
	// HomeScreen.AnnouncementsVersion semantics (the daemon doesn't
	// branch on the exact value, just on inequality with its cached
	// previous one).
	annVer := 0
	for _, a := range announcements {
		annVer += a.Version
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"home": map[string]interface{}{
			"lastViewed":           lastViewedMs,
			"version":              1,
			"visits":               visits,
			"items":                items,
			"followSuggestions":    []interface{}{},
			"announcementsVersion": annVer,
		},
	})
}

// handleSigNextSeqno serves GET /sig/next_seqno.json. Returns the next
// sigchain seqno the caller should use when constructing their next link,
// plus the prev-link hash to chain against and a high_skip ladder pointer.
//
// Captured shape (captures-realkeybase-20260601/api/sig-next_seqno.json):
//
//	{ "status":..., "prev":null|hex, "seqno":int, "high_skip":{"seqno":int,"hash":null|hex}, "csrf_token":str }
//
// For a brand-new user with no chain yet: prev=null, seqno=1,
// high_skip={seqno:0,hash:null}. For an N-link chain: prev=last_link_hash,
// seqno=N+1, high_skip={seqno:0,hash:null} (the daemon tolerates a zero
// high_skip when the chain is short).
//
// The daemon's libkb/sig_chain.go::SigNextSeqno reads `prev` + `seqno` and
// builds the next link's body. high_skip is the "high water mark" for
// log-pattern skip pointers within the chain — for a chain shorter than
// ~16 links, returning zero is accepted.
func handleSigNextSeqno(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	// Paperkey/oneshot daemons authenticate via NIST tokens; legacy
	// requireSession would reject those with SCBadSession. identifyCaller
	// resolves the caller's UID from either an X-Keybase-Session token or
	// a NIST blob.
	// identifyCaller returns the username (not UID); look up the user
	// record to get the actual UID for SigchainStore.UserLinks.
	callerUsername, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "sig/next_seqno: caller not identifiable"), nil)
		return
	}
	user, ok := users.ByUsername(callerUsername)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "sig/next_seqno: user gone"), nil)
		return
	}
	links := sigchain.UserLinks(user.UID)
	body := map[string]interface{}{
		"prev":      nil,
		"seqno":     1,
		"high_skip": map[string]interface{}{"seqno": 0, "hash": nil},
	}
	if n := len(links); n > 0 {
		last := links[n-1]
		body["seqno"] = n + 1
		// prev = sha256(sig_inner) for V2 links. If the link has no
		// sig_inner (V1 only carries Sig), fall back to sha256(Sig).
		seed := last.SigInner
		if seed == "" {
			seed = last.Sig
		}
		body["prev"] = sha256Hex64(seed)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
}

// handleCheckPwh serves POST /check_pwh.json. The website's logged-in
// "change passphrase" flow calls this with pdpka4 + pdpka5 form fields
// (msgpack-packed auth payloads) to re-confirm the OLD passphrase before
// applying a change. On success it returns the same `me` envelope shape
// that GET /me returns (libkb/user.go::Self loads from this response).
//
// Capture: captures-realkeybase-20260601/check_pwh-request.txt — request
// has pdpka4/pdpka5, response has {status, me{...full self object...},
// csrf_token}.
//
// When the user has a passphrase credential (PDPKA5KID, or a PWHash for pdpka4),
// the supplied pdpka5/pdpka4 is cryptographically verified (verifyPDPKA) over an
// issued login_session. Users without a credential (seeded/simplified-signup)
// are permissive — presence of a pdpka field plus a valid session is treated as
// confirmation, since there is nothing to verify against.
func handleCheckPwh(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "check_pwh requires POST"), nil)
		return
	}
	sess := requireSession(w, r, sessions)
	if sess == nil {
		return
	}
	_ = r.ParseForm()
	if r.FormValue("pdpka4") == "" && r.FormValue("pdpka5") == "" && r.FormValue("passphrase") == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "check_pwh requires pdpka4, pdpka5 or passphrase"), nil)
		return
	}
	user, ok := users.ByUID(sess.UID)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user gone"), nil)
		return
	}
	// Same rule as login: a website account proves its passphrase against
	// the server-side verifier, and an account with any passphrase
	// credential must prove it (a session alone is not enough; the website
	// uses this to confirm account deletion).
	attempted, valid := verifyPDPKA(r, user, sessions)
	if !attempted && user.PassphraseVerifier != "" && r.FormValue("passphrase") != "" {
		attempted, valid = true, checkPassphraseVerifier(user.PassphraseVerifier, r.FormValue("passphrase"))
	}
	if !attempted && hasPassphraseCredential(user) {
		attempted, valid = true, false
	}
	if attempted && !valid {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadLoginPassword, "BAD_LOGIN_PASSWORD", "check_pwh: pdpka verification failed"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"me": buildMeBody(user),
	})
}

// ─────────────────────────── adapters ─────────────────────────────────────

// Shape adapters specific to this file's handler signatures so they fit
// handlerFunc.
func adaptSigchain(f func(http.ResponseWriter, *http.Request, *UserStore, *Sessions, *SigchainStore)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, _ *TeamStore, _ *KexStore, _ *MerkleSigner, sigchain *SigchainStore) {
		f(w, r, s, sessions, sigchain)
	}
}

func adaptMisc(f func(http.ResponseWriter, *http.Request, *UserStore, *Sessions)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, _ *TeamStore, _ *KexStore, _ *MerkleSigner, _ *SigchainStore) {
		f(w, r, s, sessions)
	}
}

// Tiny shim so the unused-import detection doesn't trip on strconv when we
// add seqno parsing later. Currently a no-op.
var _ = strconv.Atoi
