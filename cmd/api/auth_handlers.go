// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/kbcrypto"
	"github.com/pgpbase/server/internal/nist"
)

// constantTimeStringEqual reports whether a and b are equal, in constant
// time. Guards login pwh comparison against timing leaks.
func constantTimeStringEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// handleLogin implements the `login` endpoint (POST). The upstream client
// expects {status, session, csrf_token, uid, me: {basics: {username,
// passphrase_generation, eldest_seqno}}} on success, or a SCBadLoginPassword
// / SCBadLoginUserNotFound envelope status on failure.
//
// Passphrase verification is defense-in-depth: real Keybase performs PDPKA
// (scrypt-derived signed challenge), which is out of scope here. We do the
// next-best thing: if the user has a stored PWHash (set on signup), compare
// it against the `pwh` form field when present. Seeded users have no
// PWHash so any login succeeds against them — preserving compatibility
// with the integration test harness (`oneshot --paperkey` users) and the
// daemon's session-based flows that don't carry a pwh.
func handleLogin(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	emailOrUsername := r.FormValue("email_or_username")
	if emailOrUsername == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "login requires email_or_username"),
			nil)
		return
	}
	user, ok := store.ByUsername(emailOrUsername)
	if ok && user.Deleted {
		// A deleted account (post /delete.json) is no longer loginable; the
		// daemon's unknown-user → recover branch gates on code 203, so report
		// it as not-found rather than a generic error.
		ok = false
	}
	if !ok {
		// Upstream protocol/keybase1/constants.go: SCBadLoginUserNotFound = 203.
		// (NOT 204 — that's SCBadLoginPassword. Earlier emulator versions
		// returned SCNotFound (901) here as a stand-in; the daemon's
		// service/login.go gates on code 203 specifically, so the right code
		// matters for any caller that does an "unknown user → recover" branch.)
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadLoginUserNotFound, "BAD_LOGIN_USER_NOT_FOUND", "no such user"),
			nil)
		return
	}
	// Defense-in-depth pwh check: signup-stored users carry a PWHash; if the
	// request supplies a pwh and the user has a stored hash, the two must
	// match. A constant-time comparison guards against timing leaks. When
	// either side is empty we accept (current behavior, needed for the
	// integration test's paperkey-only login flow and daemon paths that
	// don't post a pwh on /login.json).
	// Real PDPKA passphrase-login verification (pdpka5 preferred, pdpka4
	// fallback). When the user has a matching credential and the client supplies
	// the corresponding pdpka, it must be a valid Ed25519 signature over a
	// login_session this server issued. Seeded/paperkey users (no credential)
	// are not "attempted", preserving the permissive session-based login the
	// integration harness relies on.
	// The daemon's only login.json caller (libkb/passphrase_login.go) always
	// posts a pdpka. A user with a passphrase must prove it: a pdpka, or the
	// pwh checked below.
	attempted, ok := verifyPDPKA(r, user, sessions)
	pwhProof := user.PWHash != "" && r.FormValue("pwh") != "" // compared below
	if !attempted && !pwhProof && user.PassphraseVerifier != "" && r.FormValue("passphrase") != "" {
		// Simplified-shape (website) signup: the server holds a scrypt
		// verifier of the plaintext passphrase instead of a pwh/PDPKA key.
		attempted, ok = true, checkPassphraseVerifier(user.PassphraseVerifier, r.FormValue("passphrase"))
	}
	// A user with a passphrase credential must prove it. A real signup
	// (SelfChain) with no credential at all (bot_token signup without pwh)
	// cannot log in by passphrase; only seeded fixtures stay permissive.
	if !attempted && !pwhProof && (hasPassphraseCredential(user) || user.SelfChain) {
		attempted, ok = true, false
	}
	if attempted && !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadLoginPassword, "BAD_LOGIN_PASSWORD", "pdpka verification failed"), nil)
		return
	}
	if user.PWHash != "" {
		if got := r.FormValue("pwh"); got != "" && !constantTimeStringEqual(got, user.PWHash) {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCBadLoginPassword, "BAD_LOGIN_PASSWORD", "bad passphrase"), nil)
			return
		}
	}
	sess := sessions.Mint(user)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"session":    sess.Token,
		"csrf_token": sess.CSRF,
		"uid":        user.UID,
		"me": map[string]interface{}{
			"basics": map[string]interface{}{
				"username":              user.Username,
				"passphrase_generation": user.PPGeneration,
				"eldest_seqno":          user.eldestSeqno(),
				"status":                0,
				"id_version":            user.idVersion(),
			},
		},
	})
}

// verifyPDPKA checks a posted PDPKA passphrase signature (pdpka5 or pdpka4) for
// user. It returns (attempted, ok): attempted is true when the client supplied a
// pdpka the user has a credential to check against — pdpka5 against the
// registered PDPKA5KID, or pdpka4 against the KID derived from the stored
// PWHash. When attempted is false there is nothing to verify (permissive — this
// preserves seeded/paperkey and simplified-signup users, who carry neither
// credential). pdpka5 is preferred when both are present.
//
// The server never sees the passphrase: the scrypt/triplesec derivation is
// entirely client-side, so it only checks the resulting key + signature.
func verifyPDPKA(r *http.Request, user *User, sessions *Sessions) (attempted, ok bool) {
	if sig := r.FormValue("pdpka5"); sig != "" && user.PDPKA5KID != "" {
		return true, verifyPDPKASig(sig, user.PDPKA5KID, sessions)
	}
	if sig := r.FormValue("pdpka4"); sig != "" && user.PWHash != "" {
		kid, err := pdpka4KIDFromPWHash(user.PWHash)
		if err != nil {
			return true, false
		}
		return true, verifyPDPKASig(sig, kid, sessions)
	}
	return false, false
}

// verifyPDPKASig validates one PDPKA signature string (SignToString output: a
// base64-packed NaclSigInfo whose payload is the JSON authPayload from
// libkb/pdpka.go::computePDPKA). It (1) cryptographically verifies the Ed25519
// signature, (2) confirms the recovered signer KID equals expectedKID, (3)
// confirms body.auth.session is a login_session this server issued and consumes
// it one-time (replay protection), and (4) confirms body.type == "auth".
func verifyPDPKASig(sig, expectedKID string, sessions *Sessions) bool {
	nk, payload, _, err := kbcrypto.NaclVerifyAndExtract(sig)
	if err != nil || nk == nil {
		return false
	}
	if nk.GetKID().String() != expectedKID {
		return false
	}
	var ap struct {
		Body struct {
			Auth struct {
				Session string `json:"session"`
			} `json:"auth"`
			Type string `json:"type"`
		} `json:"body"`
	}
	if err := json.Unmarshal(payload, &ap); err != nil {
		return false
	}
	if ap.Body.Type != "auth" {
		return false
	}
	return sessions.ConsumeLoginSession(ap.Body.Auth.Session)
}

// pdpka4KIDFromPWHash derives the pdpka4 signing KID from the stored PWHash hex.
// pdpka4 is signed with an Ed25519 key seeded by the 32-byte PWHash segment
// (the daemon's seedToPDPKAKey(ps.PWHash())), so the server reproduces that
// derivation to know which KID a valid pdpka4 must carry.
func pdpka4KIDFromPWHash(pwhHex string) (string, error) {
	seed, err := hex.DecodeString(pwhHex)
	if err != nil {
		return "", err
	}
	if len(seed) < ed25519.SeedSize {
		return "", fmt.Errorf("pwh too short for pdpka4 seed")
	}
	pub, _, err := ed25519.GenerateKey(bytes.NewReader(seed))
	if err != nil {
		return "", err
	}
	var pubArr kbcrypto.NaclSigningKeyPublic
	copy(pubArr[:], pub)
	return pubArr.GetKID().String(), nil
}

// handleSignup implements the `signup` endpoint (POST). Mirrors the real
// keybase.io contract captured at LAB/pgpbase/captures-realkeybase-20260601/.
//
// Request fields (form-encoded) — both shapes accepted:
//
//	Real keybase.io shape (what the captured browser sends):
//	  username       (lowercase alpha-num + _)
//	  email
//	  pwh            (client-side hex-encoded scrypt(passphrase, salt))
//	  salt           (client-generated 32-hex random)
//	  pdpka5_kid     (client-generated per-user-key, hex KID)
//	  pwh_version    (3 today)
//	  invitation_id  (ignored — emulator doesn't gate signups)
//	  platform       (ignored — emulator doesn't differentiate)
//
//	Simplified shape (what the website's pragmatic /signup proxy sends):
//	  username, email, passphrase
//
//	Either path validates the same things; only the salt source differs
//	(client-provided vs server-generated). The pwh + pdpka5_kid fields are
//	stored but not cryptographically verified — same trade-off documented
//	in api server/auth_handlers.go:21 for /login.json.
//
// Validation:
//   - username: 2..16 chars, lowercase a-z / 0-9 / _
//   - passphrase (or pwh): at least 8 chars
//   - email: basic syntax
//   - Duplicate username → BAD_SIGNUP_USERNAME_TAKEN
//
// On success the handler:
//   - Derives UID via sha256(username)[:15] || 0x19 (UID_SUFFIX_2_HEX).
//   - Uses the client salt if provided, otherwise generates one.
//   - Auto-attaches a synthetic NaCl first device (deterministic from
//     username) so /<username>/profile renders with a device. Real
//     keybase.io expects the user to install the desktop app for this;
//     we shortcut it.
//   - Mints a session and returns the captured response envelope:
//     status, session, csrf_token, uid, me.id, me.basics{...},
//     inviter_username:null, assertion:null.
//   - me.basics.eldest_seqno is 0 (real keybase: the eldest link gets
//     posted via sig/multi after key generation).
func handleSignup(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "signup requires POST"), nil)
		return
	}
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	email := strings.TrimSpace(r.FormValue("email"))
	passphrase := r.FormValue("passphrase")
	pwh := r.FormValue("pwh") // hex pre-image used by real keybase
	clientSalt := r.FormValue("salt")
	botToken := strings.TrimSpace(r.FormValue("bot_token"))
	// engine/signup_join.go sends no_email=1 (and no email field) for
	// `keybase signup --no-email` and for GUI/mobile signups that skip the
	// email step; production accepts those. random_pw=1 marks the
	// passphrase-less signup the GUI and mobile apps do by default.
	noEmail := formBool(r.FormValue("no_email"))
	randomPw := formBool(r.FormValue("random_pw"))
	if passphrase == "" {
		// In the real-keybase path, the browser derived pwh from the
		// passphrase already; treat its length as the "passphrase length"
		// for the ≥8 check. pwh is hex (so length is even, 2× bytes).
		passphrase = pwh
	}

	if !validSignupUsername(username) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "BAD_SIGNUP_USERNAME",
				"username must be 2-16 lowercase chars (a-z, 0-9, _)"), nil)
		return
	}
	// Bot signup: bot_token replaces email + passphrase requirements.
	// Upstream's `keybase bot signup` runs Signup with RandomPw=true and
	// an out-of-band BotToken that the server validates. Our test
	// fixture accepts any non-empty token (an integration-test harness
	// that wants the SCBotSignupTokenNotFound (719) path can add a
	// strict-allowlist mode later).
	isBot := botToken != ""
	if !isBot {
		if !(noEmail && email == "") && !validSignupEmail(email) {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "BAD_SIGNUP_EMAIL", "invalid email"), nil)
			return
		}
		if len(passphrase) < 8 {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCInputError, "BAD_SIGNUP_PASSPHRASE",
					"passphrase must be at least 8 characters"), nil)
			return
		}
	}
	if _, exists := store.ByUsername(username); exists {
		// Upstream protocol/keybase1/constants.go: SCBadSignupUsernameTaken = 701.
		// The daemon's client/cmd_signup.go::handlePostError branches on the
		// "BAD_SIGNUP_USERNAME_TAKEN" name string to clear the username field
		// and re-prompt; it also pairs 701 with "BAD_SIGNUP_TEAM_NAME" (711)
		// for the same handling. Emitting SCInputError (219) here was wrong —
		// the daemon would have thrown a generic "username rejected by
		// server" instead of the specific "already taken" branch.
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSignupUsernameTaken, "BAD_SIGNUP_USERNAME_TAKEN",
				"username already taken"), nil)
		return
	}

	salt := decodeClientSalt(clientSalt)
	if salt == nil {
		salt = freshSalt()
	}

	// A simplified-shape signup carries the plaintext passphrase and no pwh:
	// keep a server-side verifier so login can demand that passphrase.
	verifier := ""
	if pwh == "" && r.FormValue("passphrase") != "" {
		v, err := newPassphraseVerifier(r.FormValue("passphrase"))
		if err != nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCGeneric, "GENERIC", "could not store passphrase"), nil)
			return
		}
		verifier = v
	}
	user := &User{
		Username:           username,
		UID:                deriveUID(username),
		Salt:               salt,
		Email:              email,
		PWHash:             pwh,                                          // stored verbatim from the real-shape signup; empty if simplified shape was used
		PDPKA5KID:          strings.TrimSpace(r.FormValue("pdpka5_kid")), // per-passphrase EdDSA pubkey; enables real PDPKA login verification
		PassphraseVerifier: verifier,
		PPGeneration:       1,
		EldestSeqno:        0, // real keybase: signup itself does not post an eldest link
		RandomPw:           isBot || randomPw,
		// Every public signup is a self-chain account: its keys are only
		// those its own chain delegates. The constant-derived bootstrap keys
		// (UserEldestKID, IntegrationPaperKeyPhrase) are public, so they are
		// reserved for the loopback-seeded test fixtures (SelfChain=false).
		SelfChain: true,
	}
	// Auto-attach a synthetic first device so the profile page renders
	// with a non-empty device list. This is the website's preservation
	// proxy for the real "install the desktop app" flow that provisions
	// a first device via kex2. Deterministic from username so repeated
	// signups (same name after delete + re-add) produce the same KIDs.
	//
	// Only for the website's simplified shape (plaintext passphrase, no
	// pwh). A real daemon signup (engine/signup_join.go always sends pwh)
	// provisions its own eldest device right after this call; a synthetic
	// device here would make sig/get serve a server-built chain with a
	// foreign eldest key, the daemon would then post its eldest at seqno
	// 5 instead of 1, and signup fails with "sigchain link not found".
	if pwh == "" {
		user.Devices = append(user.Devices, syntheticFirstDevice(username))
	}

	store.Add(user)
	sess := sessions.Mint(user)
	// Signup adds a new uid to the merkle leaf's tab map. Advance the merkle
	// clock so subsequent auditor probes that reference a seqno at-or-after
	// signup see this user. The bump uses the request-context MerkleSigner
	// (wired in main.go) and is a no-op for handlers not routed through the
	// HTTP mux (e.g. direct unit tests of handleSignup).
	bumpMerkleSeqno(r)

	now := time.Now().Unix()
	if len(user.Devices) > 0 {
		log.Printf("signup: created %s (uid=%s) with synthetic first device %s", user.Username, user.UID, user.Devices[0].DeviceID)
	} else {
		log.Printf("signup: created %s (uid=%s); awaiting daemon-provisioned eldest device", user.Username, user.UID)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"session":          sess.Token,
		"csrf_token":       sess.CSRF,
		"uid":              user.UID,
		"inviter_username": nil,
		"assertion":        nil,
		"me": map[string]interface{}{
			"id": user.UID,
			"basics": map[string]interface{}{
				"username":              user.Username,
				"username_cased":        user.Username,
				"ctime":                 now,
				"mtime":                 now,
				"last_id_change":        now,
				"id_version":            0,
				"track_version":         0,
				"status":                0,
				"salt":                  hex.EncodeToString(user.Salt),
				"passphrase_generation": user.PPGeneration,
				"eldest_seqno":          user.EldestSeqno,
				"random_pw":             user.RandomPw,
			},
		},
	})
}

// decodeClientSalt decodes a client-supplied salt hex string. Returns nil
// on parse failure or wrong length so the caller can fall back to a
// server-generated salt.
func decodeClientSalt(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil
	}
	return b
}

// syntheticFirstDevice mints a deterministic-but-fake NaCl device for the
// given user. Used during signup so the profile page renders a device row
// immediately — real keybase.io would defer this until the desktop app
// installs and provisions via kex2.
//
// The KIDs are NOT cryptographic — they're sha256-derived placeholders
// with the correct version + algorithm prefix bytes. The upstream daemon
// would reject these on signature verification, but the website never
// asks the emulator to verify them; it just renders the basics block.
func syntheticFirstDevice(username string) *Device {
	devSeed := sha256.Sum256([]byte("kbsite first device v1:" + username))
	sigSeed := sha256.Sum256([]byte("kbsite first device sig v1:" + username))
	encSeed := sha256.Sum256([]byte("kbsite first device enc v1:" + username))
	mkKID := func(algoByte byte, seed [32]byte) string {
		out := make([]byte, 35)
		out[0] = 0x01 // KIDV1
		out[1] = algoByte
		copy(out[2:34], seed[:])
		out[34] = 0x0a
		return hex.EncodeToString(out)
	}
	devIDBytes := devSeed[:15]
	deviceID := hex.EncodeToString(devIDBytes) + "18" // device_id_suffix
	return &Device{
		DeviceID:   deviceID,
		Name:       username + "'s first device",
		Type:       "desktop",
		SigningKID: mkKID(0x20, sigSeed), // KIDNaclEddsa
		EncryptKID: mkKID(0x21, encSeed), // KIDNaclDH
		CTime:      time.Now().Unix(),
		Status:     0,
	}
}

// handleRecoverUsername implements `account/recover_username.json` (POST).
// Real keybase ships the username via email; the emulator can't, so it
// returns the username inline in the success envelope as `username`.
//
// Captured endpoint name from sitewide-js.js:
//
//	pub_fns.api("account/recover_username.json")
//
// Request: email
// Response on success: status OK, username
// Response on miss: SCNotFound NO_SUCH_EMAIL
func handleRecoverUsername(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "recover_username requires POST"), nil)
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if email == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email required"), nil)
		return
	}
	u, ok := store.ByEmail(email)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NO_SUCH_EMAIL", "no account found for that email"), nil)
		return
	}
	log.Printf("recover_username: %s ← %s", u.Username, email)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"username":            u.Username,
		"email_was_delivered": false, // emulator never sends mail
	})
}

// handleResetPassword implements a simplified password recovery flow. Real
// keybase.io drives a multi-step wizard:
//
//	/_/modal/session/recover_password_username
//	/_/modal/session/recover_password_explain
//	/_/modal/session/recover_password_devices
//	/_/modal/session/recover_password_reset_pw
//	/_/modal/session/recover_password_reset_pw_success
//
// with steps that involve verifying device ownership, choosing reset path,
// etc. The emulator collapses this to a single endpoint that accepts
// username + new_passphrase and bumps PPGeneration. Modal-level captures
// would let us refine, but the backend write semantics are correct.
//
// Endpoint name approximated as `account/reset_password.json` (real
// keybase calls the multi-step wizard pieces but doesn't expose the
// single-shot version captured here; we keep it under `account/` to match
// the namespacing of recover_username).
//
// Request: username, new_passphrase
// Response: status OK
//
// Auth: REQUIRED, as the named user (session or NIST). The endpoint used to
// be anonymous and rotate the salt, which let anyone log a user out and, by
// leaving the salt-bound verifiers (PWHash, PDPKA5KID) stale, lock them out
// of passphrase login. It now only bumps the passphrase generation and logs
// out every session of the account; the salt is untouched and the supplied
// passphrase is not stored (a real recovery proof is not modeled).
func handleResetPassword(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "reset_password requires POST"), nil)
		return
	}
	caller, authed := identifyCallerUser(r, store, sessions)
	if !authed {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "reset_password: unauthenticated"), nil)
		return
	}
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	newPassphrase := r.FormValue("new_passphrase")
	if newPassphrase == "" {
		newPassphrase = r.FormValue("pwh") // real-shape compat
	}
	if username == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "username required"), nil)
		return
	}
	if len(newPassphrase) < 8 {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "BAD_SIGNUP_PASSPHRASE",
				"new passphrase must be at least 8 characters"), nil)
		return
	}
	u, ok := store.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
		return
	}
	if u.UID != caller.UID {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "reset_password: not the caller's account"), nil)
		return
	}
	// Snapshot the target generation BEFORE the bump. SetPassphraseGeneration
	// mutates u.PPGeneration through the *User pointer, so reading
	// u.PPGeneration+1 after the call would read the post-bump value AND
	// add one again — landing the response (and log) two generations
	// ahead of what was actually stored.
	newGen := u.PPGeneration + 1
	if err := store.SetPassphraseGeneration(username, newGen); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCGeneric, "GENERIC", err.Error()), nil)
		return
	}
	// Invalidate any sessions the user had — real password reset implies
	// "log out all sessions". Best-effort: revoke by UID.
	revoked := sessions.RevokeByUID(u.UID)
	log.Printf("reset_password: %s → ppgen=%d (revoked %d sessions)",
		username, newGen, revoked)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"passphrase_generation": newGen,
	})
}

// handleUserSearch implements `user/user_search.json` (GET). The website
// has been falling back to exact `user/lookup` since this endpoint was
// missing; now prefix search works.
//
// Request: q (prefix), num_wanted (limit, default 10), service (ignored;
// we only know about keybase usernames)
// Response: list — array of {username, full_name, score, services, …}
//
//	per the captured shape. The website normalizes via _normalize_search_results.
func handleUserSearch(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"list": []interface{}{}})
		return
	}
	limit := 10
	if n := r.URL.Query().Get("num_wanted"); n != "" {
		var v int
		_, _ = fmt.Sscanf(n, "%d", &v)
		if v > 0 && v <= 100 {
			limit = v
		}
	}
	matches := store.SearchUsernames(q, limit)
	list := make([]interface{}, 0, len(matches))
	for _, u := range matches {
		// Surface the stored profile fields written by
		// /profile-edit-full-name (FullName) and
		// /profile-edit-avatar (AvatarURL); previously both were
		// hardcoded empty so the website's people-search affordance
		// rendered every result as "@username, no full name" with no
		// avatar even when the user had set both.
		list = append(list, map[string]interface{}{
			"score": 1.0,
			"keybase": map[string]interface{}{
				"username":    u.Username,
				"uid":         u.UID,
				"full_name":   u.FullName,
				"picture_url": u.AvatarURL,
			},
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"list":             list,
		"query":            q,
		"num_results":      len(list),
		"results_complete": true,
	})
}

// handleProfileEditFullName implements `profile-edit-full-name.json`
// (POST). Captured in the user's HAR at 18:44:35 — sent after signup
// when the user filled in their name from the create_pair modal.
//
// Auth: requires X-Keybase-Session.
// Request: full_name
// Response: status OK
func handleProfileEditFullName(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "POST required"), nil)
		return
	}
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "authenticate first"), nil)
		return
	}
	fullName := strings.TrimSpace(r.FormValue("full_name"))
	if err := store.UpdateProfile(username, &fullName, nil, nil, nil); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", err.Error()), nil)
		return
	}
	log.Printf("profile-edit-full-name: %s → %q", username, fullName)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleProfileEditBio + handleProfileEditLocation follow the same shape
// for the other two fields. The captured HAR didn't trigger them but
// the captured sitewide-js Account class exposes both — same field
// names. Kept here so the website's UI can render all three rows.
func handleProfileEditBio(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "POST required"), nil)
		return
	}
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "authenticate first"), nil)
		return
	}
	bio := strings.TrimSpace(r.FormValue("bio"))
	if err := store.UpdateProfile(username, nil, &bio, nil, nil); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", err.Error()), nil)
		return
	}
	log.Printf("profile-edit-bio: %s → %q", username, bio)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

func handleProfileEditLocation(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "POST required"), nil)
		return
	}
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "authenticate first"), nil)
		return
	}
	location := strings.TrimSpace(r.FormValue("location"))
	if err := store.UpdateProfile(username, nil, nil, &location, nil); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", err.Error()), nil)
		return
	}
	log.Printf("profile-edit-location: %s → %q", username, location)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleProfileEditAvatar serves POST profile-edit-avatar.json. Accepts an
// `avatar_url` form field (no multipart upload — real keybase.io requires
// the client to upload the image to S3 and submit only the URL). Empty
// value clears the avatar so the website falls back to its default.
func handleProfileEditAvatar(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "POST required"), nil)
		return
	}
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "authenticate first"), nil)
		return
	}
	avatar := strings.TrimSpace(r.FormValue("avatar_url"))
	if err := store.UpdateProfile(username, nil, nil, nil, &avatar); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", err.Error()), nil)
		return
	}
	log.Printf("profile-edit-avatar: %s → %q", username, avatar)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// validSignupUsername mirrors keybase.io's enforcement and the existing
// _is_valid_username check on the website side: 2..16 lowercase
// alphanumerics + underscore. Real Keybase additionally requires the first
// character to be alphabetic; we omit that since the seeded users
// (alice/bob/carol) all start with letters anyway and a stricter rule
// risks false-rejecting legacy fixtures.
func validSignupUsername(s string) bool {
	if n := len(s); n < 2 || n > 16 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '_':
		default:
			return false
		}
	}
	return true
}

// validSignupEmail is a syntactic check only — looks for one '@' followed
// by a hostname with a dot. The emulator never sends mail, so deeper
// validation isn't useful.
func validSignupEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if strings.IndexByte(local, ' ') != -1 || strings.IndexByte(domain, ' ') != -1 {
		return false
	}
	if !strings.Contains(domain, ".") {
		return false
	}
	return true
}

// deriveUID computes the upstream-compatible UID for a username:
// sha256(username)[:15] || 0x19 (UID_SUFFIX_2_HEX). Same derivation
// userstore.Seed uses for the seeded users; the upstream daemon verifies
// this mapping (libkb/uid.go::CheckUIDAgainstUsername), so a fabricated
// UID is rejected client-side if we don't follow it.
func deriveUID(username string) string {
	sum := sha256.Sum256([]byte(username))
	b := append([]byte(nil), sum[:15]...)
	b = append(b, 0x19)
	return hex.EncodeToString(b)
}

func freshSalt() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

// handleNewSession refreshes an existing session. The upstream client uses
// this to rotate the session+csrf tokens periodically. Requires a current
// session header.
func handleNewSession(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	sess := requireSession(w, r, sessions)
	if sess == nil {
		return
	}
	user, _ := store.ByUsername(sess.Username)
	if user == nil {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "user gone"), nil)
		return
	}
	fresh := sessions.Mint(user)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"session":    fresh.Token,
		"csrf_token": fresh.CSRF,
	})
}

// handleMe returns the current user's profile. Real responses are much
// larger (sigchain, devices, keys, ...); the emulator returns just the
// basics block which is enough for the daemon's startup flow.
func handleMe(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	// Accept either an X-Keybase-Session token or a NIST blob. Paperkey/
	// oneshot daemons authenticate via NIST; legacy requireSession would
	// reject those with SCBadSession. identifyCaller returns the
	// username (not UID), matching every other NIST-aware handler.
	callerUsername, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "me: caller not identifiable"), nil)
		return
	}
	user, ok := store.ByUsername(callerUsername)
	if !ok {
		writeEnvelope(w, http.StatusOK, statusErr(SCBadSession, "BAD_SESSION", "user gone"), nil)
		return
	}
	body := map[string]interface{}{
		"me": buildMeBody(user),
	}
	// ?make_login_session=1 — the web account pages (passphrase change) fetch
	// /me AND mint a fresh login_session in one call, then sign the old
	// passphrase (old_pdpka4/5) over it for passphrase/replace. Mirror getsalt's
	// login_session + pwh_version.
	if r.URL.Query().Get("make_login_session") == "1" {
		if sess, err := sessions.IssueLoginSession(); err == nil {
			body["login_session"] = sess
			body["pwh_version"] = 3
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
}

// buildMeBody is the shared `me` body builder used by handleMe and
// handleCheckPwh. Keeps both responses in lockstep so the website's
// passphrase-change confirmation flow (check_pwh) receives the same shape
// it would from /me — including basics, devices, and public_keys.
func buildMeBody(user *User) map[string]interface{} {
	basics := map[string]interface{}{
		"uid":                   user.UID,
		"username":              user.Username,
		"username_cased":        user.Username,
		"passphrase_generation": user.PPGeneration,
		"eldest_seqno":          user.eldestSeqno(),
		"pwh_version":           3,
		"random_pw":             user.RandomPw,
		"status":                0,
		"id_version":            user.idVersion(),
	}
	if len(user.Salt) > 0 {
		basics["salt"] = hex.EncodeToString(user.Salt)
	}
	// pdpka_keys: {"4": <kid from pwh>, "5": <registered EdDSA kid>} — the real
	// /me lists whichever passphrase-derived keys exist for this user.
	pdpkaKeys := map[string]interface{}{}
	if user.PWHash != "" {
		if kid, err := pdpka4KIDFromPWHash(user.PWHash); err == nil {
			pdpkaKeys["4"] = kid
		}
	}
	if user.PDPKA5KID != "" {
		pdpkaKeys["5"] = user.PDPKA5KID
	}
	return map[string]interface{}{
		"basics":      basics,
		"id":          user.UID,
		"sigchain":    []interface{}{},
		"devices":     deviceObjects(user),
		"public_keys": publicKeysFor(user),
		"pdpka_keys":  pdpkaKeys,
		"profile": map[string]interface{}{
			"uid":       user.UID,
			"full_name": user.FullName,
			"bio":       nullableString(user.Bio),
			"location":  nullableString(user.Location),
		},
		"emails": buildEmailsBlock(user),
	}
}

// nullableString renders "" as JSON null (matching real keybase, which returns
// bio/location as null when unset rather than an empty string).
func nullableString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// buildEmailsBlock projects the user's emails into the {lookup, all} shape the
// real /me returns. Each entry carries the flags the web account page reads.
func buildEmailsBlock(user *User) map[string]interface{} {
	lookup := map[string]interface{}{}
	all := []interface{}{}
	for _, e := range user.Emails {
		obj := map[string]interface{}{
			"email":       e.Email,
			"uid":         user.UID,
			"is_verified": boolToInt(e.IsVerified),
			"is_primary":  boolToInt(e.IsPrimary),
			"visibility":  e.Visibility,
			"status":      0,
		}
		lookup[e.Email] = obj
		all = append(all, obj)
	}
	return map[string]interface{}{"lookup": lookup, "all": all}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// handleUserLookup serves `user/lookup`, used to resolve usernames → UIDs and
// fetch lightweight user records. Accepts both the plural form (`usernames=`,
// `uids=`) used by team-membership and the singular form (`username=`, `uid=`)
// used by libkb's resolver (see go/libkb/resolve.go:322 — au.ToLookup() returns
// the singular key for an assertion URL like keybase:alice).
//
// Response shape:
//   - When `multi=1`: `them` is an array (one entry per request, nullable for
//     unresolved). Used by libkb/resolve.go.
//   - When `multi` is absent: `them` is a single dict (the resolved user, or
//     null). Used by upak_loader and other single-user callers.
func handleUserLookup(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	q := r.URL.Query()
	multi := q.Get("multi") == "1"
	usernames := splitCSV(q.Get("usernames"))
	if s := q.Get("username"); s != "" {
		usernames = append(usernames, s)
	}
	uids := splitCSV(q.Get("uids"))
	if s := q.Get("uid"); s != "" {
		uids = append(uids, s)
	}
	if !multi {
		var record map[string]interface{}
		if len(usernames) > 0 {
			if u, ok := store.ByUsername(usernames[0]); ok {
				record = userLookupRecord(u)
			}
		} else if len(uids) > 0 {
			if u, ok := store.ByUID(uids[0]); ok {
				record = userLookupRecord(u)
			}
		}
		if record == nil {
			writeEnvelope(w, http.StatusOK, statusErr(SCNotFound, "NOT_FOUND", "no such user"), nil)
			return
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"them": record})
		return
	}

	var them []interface{}
	for _, name := range usernames {
		if u, ok := store.ByUsername(name); ok {
			them = append(them, userLookupRecord(u))
		} else {
			them = append(them, nil) // upstream uses null for unresolved entries
		}
	}
	for _, uid := range uids {
		if u, ok := store.ByUID(uid); ok {
			them = append(them, userLookupRecord(u))
		} else {
			them = append(them, nil)
		}
	}
	if them == nil {
		them = []interface{}{}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"them": them})
}

func userLookupRecord(u *User) map[string]interface{} {
	basics := map[string]interface{}{"username": u.Username, "passphrase_generation": u.PPGeneration, "eldest_seqno": u.eldestSeqno(), "status": 0, "id_version": u.idVersion()}
	// Production basics carry the passphrase salt; DeviceWrap#
	// SwitchConfigAndActiveDevice reads it from the freshly provisioned
	// user's lookup at the end of signup/provisioning.
	if len(u.Salt) > 0 {
		basics["salt"] = hex.EncodeToString(u.Salt)
	}
	return map[string]interface{}{
		"id":          u.UID,
		"basics":      basics,
		"profile":     map[string]interface{}{"full_name": u.FullName, "bio": u.Bio, "location": u.Location, "mtime": time.Now().Unix()},
		"devices":     deviceObjects(u),
		"public_keys": publicKeysFor(u),
	}
}

// deviceObjects renders the per-device records the upstream client reads from
// the `devices` array on a user response. Field names mirror keybase1.Device
// (protocol/keybase1/common.go) closely enough for the daemon's user loader
// to consume them.
func deviceObjects(u *User) []interface{} {
	out := make([]interface{}, 0, len(u.Devices))
	for _, d := range u.Devices {
		out = append(out, map[string]interface{}{
			"device_id":   d.DeviceID,
			"name":        d.Name,
			"type":        d.Type,
			"status":      d.Status,
			"ctime":       d.CTime,
			"mtime":       d.CTime,
			"signing_kid": d.SigningKID,
			"encrypt_kid": d.EncryptKID,
		})
	}
	return out
}

// publicKeysFor builds the `public_keys` object. `primary_kid` is the user's
// deterministic eldest signing KID (must match the merkle leaf's eldest at
// index 3, see merkle.go::UserEldestKID). `all_bundles` is `[]string` per
// upstream libkb/keyfamily.go::RawKeyFamily — each entry is a *bundle string*
// that libkb.ParseGenericKey decodes (libkb/generickey.go:107:
// `ImportKeypairFromKID(KIDFromString(bundle))`). The eldest KID is always
// first in the bundle list so the daemon's KeyFamily marks it active.
func publicKeysFor(u *User) map[string]interface{} {
	eldest, bundles := userChainKIDs(u)
	// family_keys carries the per-device metadata the website's profile /
	// devices / graph pages read (proofs.devices keys off public_keys.family_keys
	// [kid].device). The daemon only consumes primary_kid + all_bundles, so this
	// is additive.
	familyKeys := map[string]interface{}{}
	inBundles := map[string]bool{}
	for _, b := range bundles {
		inBundles[b] = true
	}
	for _, d := range u.Devices {
		if d.SigningKID != "" && d.SigningKID != eldest && !inBundles[d.SigningKID] {
			bundles = append(bundles, d.SigningKID)
			inBundles[d.SigningKID] = true
		}
		if d.EncryptKID != "" && !inBundles[d.EncryptKID] {
			bundles = append(bundles, d.EncryptKID)
			inBundles[d.EncryptKID] = true
		}
		if d.SigningKID != "" {
			familyKeys[d.SigningKID] = map[string]interface{}{
				"kid": d.SigningKID,
				"device": map[string]interface{}{
					"device_id": d.DeviceID,
					"name":      d.Name,
					"type":      d.Type,
					"ctime":     d.CTime,
					"status":    d.Status,
				},
			}
		}
	}
	// PGP keys go in as their armored public keys, which is what
	// libkb.ParseKeyFamily needs to verify links they signed or the reverse
	// signature of the link delegating them (a PGP KID does not parse).
	for _, b := range callerPGPBundles(activeSigchain.Load(), u) {
		if !inBundles[b] {
			bundles = append(bundles, b)
			inBundles[b] = true
		}
	}
	out := map[string]interface{}{
		"primary_kid": eldest,
		"all_bundles": bundles,
		"family_keys": familyKeys,
		// active_kids is the subset of all_bundles that is currently valid
		// (no revoked device or chain-revoked key; empty for a deleted
		// account). all_bundles keeps revoked keys because the daemon needs
		// them to verify older chain links; kbfs and chat authenticate
		// against active_kids (internal/userkeys). Additive: the daemon's
		// RawKeyFamily ignores unknown fields.
		"active_kids": activeKIDs(u, false),
	}
	// Surface the user's PGP key (if they ran keygen or imported one) as
	// public_keys.primary so the website profile renders the fingerprint row +
	// the "view public key" affordance. Distinct from primary_kid above, which is
	// the NaCl eldest signing KID. Bundle is the armored public block, served
	// publicly via the website's /<user>/pgp_keys.asc route.
	if bundle, kid, fp, ok := privateKeys.Public(u.UID); ok {
		out["primary"] = map[string]interface{}{
			"kid":             kid,
			"key_fingerprint": fp,
			"bundle":          bundle,
		}
	}
	return out
}

// handleUserNames implements the POST `user/names` endpoint used by
// uidmap/uidmap.go to resolve a batch of UIDs to lightweight (username,
// full_name, eldest_seqno, status) records. Response shape per
// uidmap.go:169-178.
func handleUserNames(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	uids := splitCSV(r.FormValue("uids"))
	users := map[string]map[string]interface{}{}
	for _, uid := range uids {
		u, ok := store.ByUID(uid)
		if !ok {
			continue
		}
		// Surface u.FullName written by /profile-edit-full-name.
		// Previously hardcoded "" so the daemon's uidmap-fed UIs
		// (chat sender names, mention completion, audit logs)
		// always saw blank fullnames even when the user had set
		// one.
		users[uid] = map[string]interface{}{
			"username":     u.Username,
			"full_name":    u.FullName,
			"eldest_seqno": u.eldestSeqno(),
			"status":       0,
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"users": users})
}

// handleSigMulti dispatches on HTTP method:
//
//   - GET: returns an empty sigs array (no new chain links — the daemon
//     interprets this as "I'm up to date").
//   - POST: parses the JSON body and stores each posted link in the
//     SigchainStore. This is the "Bucket A" accept-and-store surface from
//     the council review — no cryptographic validation; the client
//     re-verifies all stored links anyway. Lets `keybase team create`,
//     `keybase team add-member`, etc. report success from the daemon side.
//
// Request body shape (verified against corpus): {per_team_key?, sigs:[]}.
// Each sigs[] entry carries {sig, signing_kid, type, seq_type, sig_inner,
// team_id?, public_keys?, version}. See observed user/lookup responses for
// real instances.
//
// POST requires an authenticated caller, and every link must pass
// authorizeLinkBatch (signature by an active key of the caller, user links
// filed under the caller, team links only by a member with the role the
// link type needs) before any link is stored or any side effect runs.
func handleSigMulti(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"sigs": []interface{}{},
		})
		return
	}
	var body struct {
		PerTeamKey map[string]interface{} `json:"per_team_key,omitempty"`
		Sigs       []postedLink           `json:"sigs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "sig/multi POST: bad JSON: "+err.Error()), nil)
		return
	}
	caller, aerr := authorizeLinkBatch(r, users, sessions, sigchain, body.Sigs, true)
	if aerr != nil {
		aerr.write(w, "sig/multi")
		return
	}
	if aerr := appendLinkBatch(sigchain, caller, body.Sigs); aerr != nil {
		aerr.write(w, "sig/multi")
		return
	}
	for _, s := range body.Sigs {
		if s.dup {
			continue
		}
		uid := ""
		if s.TeamID == "" {
			uid = caller.UID
		}
		// User-side device-key delegations (sibkey, subkey, eldest) embed a
		// body.device block describing the newly-paired device. Register it
		// in UserStore so subsequent me/user_lookup responses include the
		// device in the `devices` array. Without this, kex2-paired devices
		// landed in the sigchain but never showed up in me.devices.
		if uid != "" {
			applyUserKeyLink(users, caller, s.Type, s.SigInner)
		}
		// Web-of-trust links: record vouch + react entries in wotStore so
		// subsequent /wot/get queries can list them. wot.vouch carries the
		// vouchee uid + eldest in the sig expansion blob (referenced by
		// expansion_id = body.wot_vouch); wot.react references the original
		// vouch's sig_id (we store our stable hex derived from sig).
		if uid != "" && (s.Type == "wot.vouch" || s.Type == "wot.react") {
			recordWotLink(s.Type, uid, s.Sig, s.SigInner, s.Expansions, users)
		}
		// If this is the team_root link of a new team, the POST also carries
		// per_team_key with the per-recipient sealed PTK seed. Persist those
		// so handleTeamGet can return the daemon-generated seed (the
		// derivation of which yields the KIDs already signed into team_root
		// — see team_box_store.go for why we can't synthesize our own).
		if s.TeamID != "" && body.PerTeamKey != nil {
			if err := sigchain.IngestTeamBoxes(s.TeamID, body.PerTeamKey); err != nil {
				log.Printf("sig/multi: ingest per_team_key for team %s: %v", s.TeamID, err)
			}
		}
		// Implicit teams: stash the canonical display_name → team_id mapping
		// derived from the team_root link's member list so later
		// GET team/implicit?display_name=… can resolve to this team. Without
		// this, FindConversations stays blind to the team alice already
		// created and operations that strictly require a hit (notably
		// `chat api delete`'s resolveAPIConvID) fail with "no conversations
		// matched". See sigchain_store.go::RegisterImplicitTeam for the
		// canonical-name shape.
		// team.subteam_head is structurally similar to team.root for naming
		// purposes — it's the first link in a new (sub)team's chain and
		// carries body.team.name as the full dotted path (e.g.
		// "parent.child"). Register it the same way so subsequent
		// team/get?lookup_only=1&team=parent.child resolves to the new
		// team_id and the daemon's post-create welcome chat send can find
		// the team. Subteam_head can't be implicit, so no implicit branch.
		if s.TeamID != "" && s.Type == "team.subteam_head" && s.SigInner != "" {
			if name, ok := explicitTeamNameFromTeamRoot(s.SigInner); ok {
				sigchain.RegisterExplicitTeam(name, s.TeamID)
				log.Printf("sig/multi: registered subteam %q → %s", name, s.TeamID)
				// Push the subteam's initial membership to the chat server.
				// The subteam_head's body.team.members rarely lists anyone
				// (the creator is implicit admin via parent), so we walk
				// SigchainStore.TeamMembers — which fans in parent admins
				// for subteams. For Step 27's nested subteam this captures
				// alice via the 2-hop fan-in (sub2 → sub's admins → parent's
				// admins → alice). Without this push, the chat server's
				// explicit_team snapshot for a newly-created subteam stays
				// empty until the first change_membership.
				if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
					uids := sigchain.TeamMembers(s.TeamID)
					pusher.PushExplicitTeam(r.Context(), s.TeamID, name, uids)
				}
			}
		}
		if s.TeamID != "" && s.Type == "team.root" && s.SigInner != "" {
			if name, isPublic, ok := implicitDisplayNameFromTeamRoot(s.SigInner, users); ok {
				sigchain.RegisterImplicitTeam(name, isPublic, s.TeamID)
				log.Printf("sig/multi: registered implicit team %q (public=%v) → %s", name, isPublic, s.TeamID)
			} else if name, ok := explicitTeamNameFromTeamRoot(s.SigInner); ok {
				sigchain.RegisterExplicitTeam(name, s.TeamID)
				log.Printf("sig/multi: registered explicit team %q → %s", name, s.TeamID)
				// Best-effort push of the team's UID membership to the
				// chat server so that subsequent NewConversationRemote2
				// for a TEAM-typed conv on this team_id can seed
				// cs.members from this set. Without this push, the chat
				// emulator's SeedMembersFromTLF can only resolve
				// comma-separated impteam TLFs ("alice,bob") — an
				// explicit-team TLF is a single token that produces
				// zero matches, leaving the broker broadcasting only to
				// the sender.
				if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
					uids := explicitTeamMembersFromTeamRoot(s.SigInner)
					pusher.PushExplicitTeam(r.Context(), s.TeamID, name, uids)
				}
			}
		}
		// team.change_membership: alice (or another admin) just added or
		// promoted UIDs on an existing team. The link payload carries
		// only the DELTA (UIDs being added/promoted), not the full set,
		// so we union via SigchainStore.TeamMembers and re-push the
		// updated membership to the chat server. Without this push,
		// add-member completes server-side but the chat server's
		// membership snapshot still reflects only the team_root state —
		// chat sends to a TEAM-typed conv on this team_id won't reach
		// the newly added UID. Mirrors the team.root push above.
		//
		// team.leave: bob (or any non-owner) just left the team via
		// `keybase team leave`. Upstream encodes this as a *distinct*
		// link type from change_membership (LinkTypeLeave vs
		// LinkTypeChangeMembership) so we fan it in here separately.
		// computeRoleForUID handles it by reading body.key.uid as the
		// signer; TeamMembers re-uses that walk, so by the time we call
		// it the leaving UID is gone from the set. Without firing the
		// pusher on team.leave the chat server's snapshot would still
		// hold the leaver — Step 20 catches this exact regression.
		if s.TeamID != "" && (s.Type == "team.change_membership" || s.Type == "team.leave") && s.SigInner != "" {
			if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
				if name := sigchain.ExplicitTeamName(s.TeamID); name != "" {
					uids := sigchain.TeamMembers(s.TeamID)
					pusher.PushExplicitTeam(r.Context(), s.TeamID, name, uids)
				}
			}
		}
		// team.rename_up_pointer is the subteam-side half of a subteam
		// rename. Body shape: {team: {id: <subteamID>, name: "parent.new",
		// parent: {id: <parentID>, seqno, seq_type}}}. The complementary
		// team.rename_subteam on the parent chain (see below) carries the
		// same new name in body.team.subteam.{id,name}. We honor whichever
		// arrives first: clear stale entries for this teamID and register
		// the new name. RenameExplicitTeam is idempotent so the second link
		// is a no-op when both have already landed.
		if s.TeamID != "" && s.Type == "team.rename_up_pointer" && s.SigInner != "" {
			if newName, ok := subteamNameFromRenameUpPointer(s.SigInner); ok {
				sigchain.RenameExplicitTeam(s.TeamID, newName)
				log.Printf("sig/multi: subteam renamed (up_pointer) → %q on team_id=%s", newName, s.TeamID)
				if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
					uids := sigchain.TeamMembers(s.TeamID)
					pusher.PushExplicitTeam(r.Context(), s.TeamID, newName, uids)
				}
			}
		}
		// team.rename_subteam lands on the *parent* chain and carries
		// body.team.subteam.{id,name} pointing at the *child*'s new name.
		// Use it as a redundant trigger so the registry update happens
		// even if the up_pointer link is reordered or lost.
		if s.TeamID != "" && s.Type == "team.rename_subteam" && s.SigInner != "" {
			if childID, newName, ok := childSubteamFromRenameSubteam(s.SigInner); ok {
				sigchain.RenameExplicitTeam(childID, newName)
				log.Printf("sig/multi: subteam renamed (rename_subteam) child=%s → %q (parent=%s)", childID, newName, s.TeamID)
				if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
					uids := sigchain.TeamMembers(childID)
					pusher.PushExplicitTeam(r.Context(), childID, newName, uids)
				}
			}
		}
		// team.delete_up_pointer lands on the *child* chain (the team
		// being deleted) — TeamID is the child here. Drop the name
		// registration so subsequent team/get?lookup_only=1&team=<old>
		// returns TEAM_NOT_FOUND. Push UIDs=[] to the chat server so
		// any conv state for this team_id stops broadcasting to the
		// previously-registered member set. Sigchain links remain in
		// SigchainStore.team for replay; only the name index is
		// cleared. delete_subteam (parent-side) carries body.team.
		// subteam.id pointing at the child; use it as a redundant
		// trigger so the cleanup runs even when up_pointer is reordered.
		if s.TeamID != "" && s.Type == "team.delete_up_pointer" {
			sigchain.DeleteExplicitTeam(s.TeamID)
			log.Printf("sig/multi: subteam deleted (delete_up_pointer) team_id=%s", s.TeamID)
			if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
				pusher.PushExplicitTeam(r.Context(), s.TeamID, "", nil)
			}
		}
		if s.TeamID != "" && s.Type == "team.delete_subteam" && s.SigInner != "" {
			if childID, _, ok := childSubteamFromRenameSubteam(s.SigInner); ok {
				sigchain.DeleteExplicitTeam(childID)
				log.Printf("sig/multi: subteam deleted (delete_subteam) child=%s (parent=%s)", childID, s.TeamID)
				if pusher := chatPusherFromCtx(r.Context()); pusher != nil {
					pusher.PushExplicitTeam(r.Context(), childID, "", nil)
				}
			}
		}
	}
	// Bump merkle seqno so subsequent merkle/root reflects the new chain
	// state; merkle/path requests with stale `tail` will get SCMerkleUpdateRoot
	// and the daemon will refetch.
	bumpMerkleSeqno(r)
	teams, usersN, links := sigchain.Counts()
	log.Printf("sig/multi POST: accepted %d link(s) (totals: teams=%d users=%d links=%d)",
		len(body.Sigs), teams, usersN, links)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// bumpMerkleSeqno pulls the *MerkleSigner from the request context (wired by
// main.go's dispatch) and records a new mutation: it captures the current
// merkle leaf JSON and advances the seqno + caches the signed envelope.
// Callers should invoke this after committing any change that affects the
// leaf — adding a user (signup), appending a sigchain link (sig/multi), etc.
//
// Materializing the leaf happens outside MerkleSigner.mu (LeafNodeForUsers
// re-enters the user/team stores' locks); the shim sequence preserves the
// lock-order invariant where MerkleSigner.mu is always acquired LAST.
func bumpMerkleSeqno(r *http.Request) {
	v, ok := r.Context().Value(merkleCtxKey{}).(*MerkleSigner)
	if !ok || v == nil {
		return
	}
	leafJSON, err := v.LeafNodeForUsers()
	if err != nil {
		return
	}
	_, _ = v.RecordMutation(leafJSON)
}

type merkleCtxKey struct{}

// implicitDisplayNameFromTeamRoot parses a team_root sig_inner and, when the
// link declares is_implicit, returns the canonical implicit-team display
// name plus the is_public flag. The canonical form mirrors upstream's
// FormatImplicitTeamDisplayName:
//
//	"<sorted writers joined by ','>[#<sorted readers joined by ','>]"
//
// where writers = owner∪admin∪writer (impteams typically use "owner" for
// the writer slot, but we collect all three since the daemon's chain-parse
// types permit any of them). Returns (_, _, false) when the link isn't a
// recognizable implicit-team root — caller treats that as "skip".
func implicitDisplayNameFromTeamRoot(sigInner string, users *UserStore) (string, bool, bool) {
	var parsed struct {
		Body struct {
			Team struct {
				IsImplicit bool `json:"is_implicit"`
				IsPublic   bool `json:"is_public"`
				Members    struct {
					Owner  []string `json:"owner"`
					Admin  []string `json:"admin"`
					Writer []string `json:"writer"`
					Reader []string `json:"reader"`
				} `json:"members"`
			} `json:"team"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &parsed); err != nil {
		return "", false, false
	}
	if !parsed.Body.Team.IsImplicit {
		return "", false, false
	}
	resolve := func(uv string) string {
		// uv has shape "<uid_hex>%<eldest_seqno>"; strip the suffix and
		// look up the username. Skip entries we can't resolve since the
		// canonical name must be username-based, not UID-based.
		uid := uv
		if i := strings.IndexByte(uv, '%'); i >= 0 {
			uid = uv[:i]
		}
		if u, ok := users.ByUID(uid); ok {
			return u.Username
		}
		return ""
	}
	collect := func(slots ...[]string) []string {
		seen := make(map[string]bool)
		var names []string
		for _, slot := range slots {
			for _, uv := range slot {
				if name := resolve(uv); name != "" && !seen[name] {
					seen[name] = true
					names = append(names, name)
				}
			}
		}
		sort.Strings(names)
		return names
	}
	writers := collect(parsed.Body.Team.Members.Owner, parsed.Body.Team.Members.Admin, parsed.Body.Team.Members.Writer)
	readers := collect(parsed.Body.Team.Members.Reader)
	if len(writers) == 0 {
		return "", false, false
	}
	display := strings.Join(writers, ",")
	if len(readers) > 0 {
		display += "#" + strings.Join(readers, ",")
	}
	return display, parsed.Body.Team.IsPublic, true
}

// explicitTeamNameFromTeamRoot parses a team_root sig_inner and, when the
// link is NOT implicit (is_implicit absent or false) and has a flat
// human-readable name (not the synthetic "__keybase_implicit_team__<hex>"
// shape), returns that name. Used by sig/multi to populate the explicit
// team name → team_id registry that `team/get?lookup_only=1&team=<name>`
// queries against.
//
// Returns ("", false) when the link is not a recognizable explicit
// team_root — caller skips.
func explicitTeamNameFromTeamRoot(sigInner string) (string, bool) {
	var parsed struct {
		Body struct {
			Team struct {
				IsImplicit bool   `json:"is_implicit"`
				Name       string `json:"name"`
			} `json:"team"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &parsed); err != nil {
		return "", false
	}
	if parsed.Body.Team.IsImplicit {
		return "", false
	}
	name := parsed.Body.Team.Name
	if name == "" || strings.HasPrefix(name, "__keybase_implicit_team__") {
		return "", false
	}
	return name, true
}

// subteamNameFromRenameUpPointer parses a team.rename_up_pointer sig_inner
// (the subteam-side half of a subteam rename — see RenameSubteam in
// upstream client/go/teams/rename.go) and returns the new fully-qualified
// subteam name from body.team.name. Returns ("", false) when the payload
// isn't shaped like a rename_up_pointer link.
func subteamNameFromRenameUpPointer(sigInner string) (string, bool) {
	var parsed struct {
		Body struct {
			Team struct {
				Name string `json:"name"`
			} `json:"team"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &parsed); err != nil {
		return "", false
	}
	name := parsed.Body.Team.Name
	if name == "" || strings.HasPrefix(name, "__keybase_implicit_team__") {
		return "", false
	}
	return name, true
}

// childSubteamFromRenameSubteam parses a team.rename_subteam sig_inner
// (the parent-side half of a subteam rename — body.team.subteam.{id,name}
// names the child being renamed). Returns (childID, newName, true) on
// success; (_, _, false) when the payload is missing either field.
func childSubteamFromRenameSubteam(sigInner string) (string, string, bool) {
	var parsed struct {
		Body struct {
			Team struct {
				Subteam struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"subteam"`
			} `json:"team"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &parsed); err != nil {
		return "", "", false
	}
	id := parsed.Body.Team.Subteam.ID
	name := parsed.Body.Team.Subteam.Name
	if id == "" || name == "" {
		return "", "", false
	}
	return id, name, true
}

// explicitTeamMembersFromTeamRoot parses a team_root sig_inner and returns
// the set of UIDs that appear in members.{owner,admin,writer,reader}. Each
// entry is a UV ("<uid>%<eldest>"); the UID half is taken and lowercased.
// Returns nil if the link isn't a recognizable team_root or the members
// block is empty. UnlikelimplicitTeamMembers, the existence of an unresolvable
// UID isn't treated as fatal — the team push to the chat server just
// captures whatever UIDs the link declared, and skipping a UID would silently
// produce undeliverable chats.
func explicitTeamMembersFromTeamRoot(sigInner string) []string {
	var parsed struct {
		Body struct {
			Team struct {
				IsImplicit bool `json:"is_implicit"`
				Members    struct {
					Owner  []string `json:"owner"`
					Admin  []string `json:"admin"`
					Writer []string `json:"writer"`
					Reader []string `json:"reader"`
				} `json:"members"`
			} `json:"team"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &parsed); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var uids []string
	add := func(uvs []string) {
		for _, uv := range uvs {
			uid := uv
			if i := strings.IndexByte(uv, '%'); i >= 0 {
				uid = uv[:i]
			}
			uid = strings.ToLower(strings.TrimSpace(uid))
			if uid == "" || seen[uid] {
				continue
			}
			seen[uid] = true
			uids = append(uids, uid)
		}
	}
	add(parsed.Body.Team.Members.Owner)
	add(parsed.Body.Team.Members.Admin)
	add(parsed.Body.Team.Members.Writer)
	add(parsed.Body.Team.Members.Reader)
	return uids
}

// deviceFromSibkeySigInner pulls the {device_id, name, type, signing_kid}
// tuple out of a sibkey (or subkey/eldest) sig_inner payload. The daemon
// embeds the new device record under body.device, mirroring how the
// upstream client serializes it. Returns nil if the payload isn't a
// device-delegation link or the fields are missing.
//
// body.device.status is upstream's wire enum (libkb/constants.go:
// DeviceStatusActive=1, DeviceStatusDefunct=2); Device.Status is 0=active,
// 1=revoked, so it is translated (a delegation carries Active=1, which used
// to be stored verbatim and read as "revoked").
func deviceFromSibkeySigInner(sigInner string) *Device {
	if sigInner == "" {
		return nil
	}
	var parsed struct {
		Body struct {
			Device struct {
				ID     string `json:"id"`
				KID    string `json:"kid"`
				Name   string `json:"name"`
				Status int    `json:"status"`
				Type   string `json:"type"`
			} `json:"device"`
			Sibkey struct {
				KID string `json:"kid"`
			} `json:"sibkey"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(sigInner), &parsed) != nil {
		return nil
	}
	status := 0
	if parsed.Body.Device.Status == 2 {
		status = 1
	}
	d := &Device{
		DeviceID:   parsed.Body.Device.ID,
		Name:       parsed.Body.Device.Name,
		Type:       parsed.Body.Device.Type,
		Status:     status,
		SigningKID: parsed.Body.Device.KID,
		CTime:      time.Now().Unix(),
	}
	if d.SigningKID == "" && parsed.Body.Sibkey.KID != "" {
		d.SigningKID = parsed.Body.Sibkey.KID
	}
	if d.DeviceID == "" || d.SigningKID == "" {
		return nil
	}
	return d
}

// applyUserKeyLink applies an accepted user link of u to the device records:
//
//   - eldest/sibkey register (or update) the device named in body.device,
//     but never bring a revoked device back to active;
//   - subkey records its KID as the encryption key of the device it names
//     (body.device.kid is the new subkey, libkb/kbsig.go::KeyProof), instead
//     of overwriting that device's signing key;
//   - revoke (and any link with a body.revoke section) marks the device in
//     body.device and every device owning a revoked KID as revoked.
func applyUserKeyLink(users *UserStore, u *User, typ, sigInner string) {
	var in struct {
		Body struct {
			Device struct {
				ID  string `json:"id"`
				KID string `json:"kid"`
			} `json:"device"`
			Revoke struct {
				KID  string   `json:"kid"`
				KIDs []string `json:"kids"`
			} `json:"revoke"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(sigInner), &in) != nil {
		return
	}
	switch typ {
	case "eldest", "sibkey":
		if dev := deviceFromSibkeySigInner(sigInner); dev != nil {
			for _, ex := range u.Devices {
				if ex.DeviceID == dev.DeviceID && ex.Status != 0 {
					dev.Status = ex.Status
				}
			}
			_ = users.AddDevice(u.Username, dev)
		}
	case "subkey":
		if in.Body.Device.ID != "" && in.Body.Device.KID != "" {
			users.SetDeviceEncryptKID(u.Username, in.Body.Device.ID, in.Body.Device.KID)
		}
	}
	kids := in.Body.Revoke.KIDs
	if in.Body.Revoke.KID != "" {
		kids = append(kids, in.Body.Revoke.KID)
	}
	if typ == "revoke" || len(kids) > 0 {
		devID := ""
		if typ == "revoke" {
			devID = in.Body.Device.ID
		}
		users.RevokeDeviceKeys(u.Username, devID, kids)
	}
}

// handleSigGet returns a sigchain for the requested UID. The upstream
// SigChainLoader walks sigs from a baseline (low) seqno and applies them.
// We synthesize a single signed V1-NaCl "eldest" link per seeded user (see
// sigchain_signer.go::EldestLinkV1) so the daemon goes through
// verifySubchain → InsertEldestLink instead of the PGP-only
// InsertServerEldestKey fallback. Without this, NaCl eldest keys are
// rejected during user load (libkb/sig_chain.go:934).
//
// The link is regenerated on each request from a deterministic seed (the
// same seed UserEldestKID derives from), so it survives restarts cleanly.
// We honor `low` — if the daemon already has seqno >= 1 cached, we return
// no new links.
// bootstrapChainV1 builds the synthesized V1-NaCl bootstrap links (eldest →
// sibkey → per_user_key → subkey) for a user. Each step chains off the prior
// link's id. Returns however many links built cleanly (deterministic per seed).
func bootstrapChainV1(username, uid string) []interface{} {
	var sigs []interface{}
	eldest, eldestID, err := EldestLinkV1WithID(username, uid, 0)
	if err != nil {
		return sigs
	}
	sigs = append(sigs, eldest)
	sib, err := SibkeyLinkV1(username, uid, IntegrationPaperKeyPhrase, eldestID, 0)
	if err != nil {
		return sigs
	}
	sigs = append(sigs, sib)
	sibID, _ := sib["link_id"].(string)
	puk, err := PerUserKeyLinkV1(username, uid, sibID, 0)
	if err != nil {
		return sigs
	}
	sigs = append(sigs, puk)
	pukID, _ := puk["link_id"].(string)
	if sub, err := SubkeyLinkV1(username, uid, IntegrationPaperKeyPhrase, pukID, 4, 0); err == nil {
		sigs = append(sigs, sub)
	}
	return sigs
}

// sigGetEntry renders a stored user link as an entry of sig/get's sigs array
// at seqno, the shape libkb/chain_link_parse_2.go::ImportLinkFromServer reads.
// The user chain player (user_player.go) replays the same entries.
func sigGetEntry(link *SigchainLink, seqno int) map[string]interface{} {
	// key/multi V1 posts omit "version"; the daemon's
	// ImportLinkFromServer rejects sig_version 0 ("cannot read
	// signature version from server").
	sigVersion := link.Version
	if sigVersion == 0 {
		sigVersion = 1
	}
	entry := map[string]interface{}{
		"sig":          link.Sig,
		"signing_kid":  link.SigningKID,
		"type":         link.Type,
		"seq_type":     link.SeqType,
		"sig_inner":    link.SigInner,
		"version":      sigVersion,
		"sig_version":  sigVersion,
		"seqno":        seqno,
		"payload_json": link.SigInner,
	}
	if link.Version >= 2 {
		if si2, _, err := ReplayV2Link(link); err == nil {
			entry["si2"] = si2
		}
	} else if isPGPSig(link.Sig) {
		// A PGP sig carries no KID; importLinkFromServerPGP reads the
		// signer's from the entry.
		entry["kid"] = link.SigningKID
	} else if raw, err := extractNaclSigFromPacket(link.Sig); err == nil && raw != ([64]byte{}) {
		// V1 NaCl import (chain_link_parse_2.go::importLinkFromServerV1NaCl)
		// wants the imploded form: si1 = base64 raw ed25519 sig over
		// payload_json, plus the signing kid.
		entry["si1"] = base64.StdEncoding.EncodeToString(raw[:])
		entry["kid"] = link.SigningKID
	}
	return entry
}

func handleSigGet(w http.ResponseWriter, r *http.Request, users *UserStore, _ *Sessions, sigchain *SigchainStore) {
	uid := r.URL.Query().Get("uid")
	low := r.URL.Query().Get("low")
	var sigs []interface{}

	// sig/get.json?sig_id=… — the per-link detail fetch that sitewide-js's
	// SigchainPage makes to populate the sidebar. Find the single bootstrap link
	// with that link_id across the seeded users and return just it.
	if sigID := r.URL.Query().Get("sig_id"); sigID != "" && uid == "" {
		out := []interface{}{}
		for _, u := range users.AllByUID() {
			for _, link := range bootstrapChainV1(u.Username, u.UID) {
				if m, ok := link.(map[string]interface{}); ok {
					if lid, _ := m["link_id"].(string); lid == sigID {
						out = append(out, link)
					}
				}
			}
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"sigs": out})
		return
	}

	selfChain := false
	if uid != "" {
		if u, ok := users.ByUID(uid); ok {
			selfChain = u.SelfChain
			if !selfChain && (low == "" || low == "0") {
				sigs = bootstrapChainV1(u.Username, uid)
			}
		}
	}
	var lowSeqno int
	_, _ = fmt.Sscanf(low, "%d", &lowSeqno)
	// Merge in any post-bootstrap user-chain links the daemon has POSTed via
	// sig/multi (e.g., proofs, tracking, additional sibkeys from device-add).
	// The bootstrap above provides seqnos 1–4; stored links should pick up at
	// 5+ so we serialize them after, preserving the original sig + sig_inner
	// the daemon submitted (link_id matching is recomputed on the daemon side).
	//
	// `low` matters: when the daemon already has seqnos ≤ low cached, it
	// asks for the tail starting at low+1. The bootstrap (line 1324) only
	// runs when low is empty or 0; for low > 0 we skip the bootstrap but
	// must still shift stored seqnos so they start at 5 (the first valid
	// post-bootstrap slot). Without the shift, a follow→MerkleCheckPosted
	// UserSig that re-polls the chain receives the track link as seqno 1,
	// the upak SeqnoLinkIDs map lacks an entry for seqno 5, and the check
	// errors "sigchain link not found at seqno 5".
	const bootstrapTail = 4
	if uid != "" && sigchain != nil {
		stored := sigchain.UserLinks(uid)
		baseSeqno := len(sigs)
		if selfChain {
			baseSeqno = 0
		} else if baseSeqno == 0 {
			// `low` was > 0, so we skipped the bootstrap — make stored
			// links inherit the 4-link offset they would have had if
			// bootstrap had been emitted alongside.
			baseSeqno = bootstrapTail
		}
		for i, link := range stored {
			if selfChain && i+1 <= lowSeqno {
				continue // daemon already has these (sig/get?low=N)
			}
			entry := sigGetEntry(link, baseSeqno+i+1)
			sigs = append(sigs, entry)
		}
	}
	if sigs == nil {
		sigs = []interface{}{}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"sigs": sigs,
	})
}

// handleMerkleRoot serves `GET merkle/root.json?c=…`. The upstream
// MerkleClient (libkb/merkle_client.go::fetchRootFromServerLocked) parses
// the response into a MerkleRoot with seqno + payload_json + sigs, then runs
// `key.VerifyString(sig, payload_bytes)` against a trusted KID. Devel mode
// trusts MerkleProdKIDs + MerkleTestKIDs *plus anything in KEYBASE_MERKLE_KIDS*.
// So we sign with an emulator-owned key and tell the harness to add it to the
// trust list via that env var.
func handleMerkleRoot(w http.ResponseWriter, r *http.Request, merkle *MerkleSigner) {
	body, err := merkle.IssueRoot()
	if err != nil {
		writeEnvelope(w, http.StatusInternalServerError,
			statusErr(SCGeneric, "GENERIC", "merkle root issue: "+err.Error()), nil)
		return
	}
	// Honor `last=N`: when the daemon already has a cached merkle root at
	// seqno N and is fetching the current state, it expects the response's
	// top-level `skips` field to carry the chain of intermediate root
	// payload_jsons between N and current. The daemon's
	// readSkipSequenceFromAPIRes parses each string into a MerkleRootPayload
	// and the subsequent verifySkipSequence walks the chain hash-by-hash. If
	// the list count doesn't match what computeLogPatternMerkleSkips(N, cur)
	// predicts (plus 2 bookends for thisRoot + lastRoot), the daemon errors
	// with "Wrong number of skips" and bails. Required by any flow that
	// happens after a prior merkle/root fetch — notably `team leave`, which
	// re-validates the chain before posting the leave link.
	if s := r.URL.Query().Get("last"); s != "" {
		var lastSeqno int64
		_, _ = fmt.Sscanf(s, "%d", &lastSeqno)
		// Build a shallow copy and inject the skips list so we don't
		// mutate the cached envelope map shared with other callers.
		out := make(map[string]any, len(body)+1)
		for k, v := range body {
			out[k] = v
		}
		out["skips"] = merkle.SkipSequencePayloads(lastSeqno)
		body = out
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
}

// handleMerklePath serves /_/api/1.0/merkle/path.json for both present-tense
// (current state) and historical (start_seqno=N) queries.
//
// Present-tense flow (start_seqno absent or 0):
//   - If the daemon's tail is behind our current seqno, return
//     SCMerkleUpdateRoot (300) so the daemon refetches merkle/root before
//     retrying. Without this, the daemon would hit "Hash mismatch at level=0"
//     trying to verify against a stale body.root.
//   - Otherwise ship the cached current envelope + cached current leaf.
//
// Historical flow (start_seqno=N, N in [1, CurrentSeqno()]):
//   - Look up rootEnvelopeHistory[N] + leafJSONHistory[N] (populated by
//     RecordMutation). Ship those.
//   - The daemon's checker at libkb/merkle_client.go:1902 enforces
//     `*path.root.Seqno() == start_seqno`; since we now serve the right
//     historical root, this passes.
//
// Sentinel / out-of-range start_seqno (N > CurrentSeqno): mint a fresh
// signed envelope at body.seqno=N over the CURRENT leaf snapshot via
// MerkleSigner.IssueRootAtSeqno. This satisfies the daemon's strict-equality
// checker without faking the signature — we sign our synthetic root with
// the emulator's merkle key, which the daemon trusts. Triggered by
// FastTeamChainLoader's checkpoint path
// (libkb/teams/loader_ctx.go::merkleLookupTripleInPast) when
// `root.Seqno < firstSkip`, which is always true since we advertise
// firstSkip=999_999_999 from merkle/first_root_with_skips. Without this
// branch, subteam loads (and any other path that walks parent-team merkle
// history via FastTeamChainLoader) wall at "seqno mismatch".
//
// start_seqno < 1 still falls back to current state to preserve the
// validator-replay shape check against production captures.
func handleMerklePath(w http.ResponseWriter, r *http.Request, store *UserStore, merkle *MerkleSigner) {
	q := r.URL.Query()
	uid := q.Get("uid")
	if uid == "" {
		uid = q.Get("leaf_id")
	}
	username := ""
	if u, ok := store.ByUID(uid); ok {
		username = u.Username
	}

	var startSeqno int64
	if s := q.Get("start_seqno"); s != "" {
		_, _ = fmt.Sscanf(s, "%d", &startSeqno)
	}
	startHashMeta := q.Get("start_hash_meta")
	currentSeqno := merkle.CurrentSeqno()

	// hash_meta lookup branch: daemon's FastTeamChainLoader takes the
	// LookupLeafAtHashMeta path (libkb/merkle_client.go:1838) for parent-team
	// historical lookups during subteam inflate, when our advertised
	// firstSkip is below the parent root's seqno. We reverse-lookup the
	// envelope by hash_meta in rootEnvelopeHistory and serve the matching
	// leaf snapshot. The daemon's checker at line 1843 verifies the
	// returned root's hash_meta matches; passing that is the contract.
	if startHashMeta != "" {
		env, sn, leafJSONHM, leafHashHM, ok := merkle.EnvelopeByHashMeta(startHashMeta)
		if ok {
			var path []interface{}
			if uid != "" && leafJSONHM != "" {
				path = append(path, map[string]interface{}{
					"node": map[string]interface{}{
						"val":  leafJSONHM,
						"hash": leafHashHM,
						"type": 2,
					},
					"prefix": "",
				})
			}
			var tailSeqno int64
			if tail := q.Get("tail"); tail != "" {
				_, _ = fmt.Sscanf(tail, "%d", &tailSeqno)
			}
			writeMerklePathResponse(w, env, path, uid, username, merkle.SkipSequencePayloads(tailSeqno))
			_ = sn
			return
		}
		// Fall through to seqno-based handling if hash_meta isn't found.
	}

	// Decide which seqno's snapshot to serve.
	servedSeqno := currentSeqno
	if startSeqno > 0 && startSeqno <= currentSeqno {
		servedSeqno = startSeqno
	}

	// Sentinel branch: legacy support for daemons configured with a
	// far-future firstSkip (e.g. the pre-2026-06-06 emulator). Mints a
	// signed envelope at that seqno over the current leaf snapshot via
	// IssueRootAtSeqno. Current emulators advertise firstSkip=currentSeqno
	// from merkle/first_root_with_skips so this branch is dormant in
	// practice — the daemon takes the hash_meta path above instead.
	if startSeqno > currentSeqno {
		env, leafJSONSyn, leafHashSyn, err := merkle.IssueRootAtSeqno(startSeqno)
		if err == nil && env != nil {
			var path []interface{}
			if uid != "" && leafJSONSyn != "" {
				path = append(path, map[string]interface{}{
					"node": map[string]interface{}{
						"val":  leafJSONSyn,
						"hash": leafHashSyn,
						"type": 2,
					},
					"prefix": "",
				})
			}
			writeMerklePathResponse(w, env, path, uid, username, nil)
			return
		}
	}

	// Present-tense path: if the daemon's cached tail is behind our current
	// seqno AND it isn't asking about a specific historical seqno, force a
	// refetch. (For historical queries, we serve the requested seqno
	// directly — no need for the daemon to refresh its cache first.)
	if startSeqno == 0 {
		if tail := q.Get("tail"); tail != "" {
			var tailSeqno int64
			_, _ = fmt.Sscanf(tail, "%d", &tailSeqno)
			if tailSeqno > 0 && tailSeqno < currentSeqno {
				writeEnvelope(w, http.StatusOK,
					AppStatus{Code: 300, Name: "MERKLE_UPDATE_ROOT", Desc: "client should refetch merkle/root"}, nil)
				return
			}
		}
	}

	// Look up the cached envelope + leaf snapshot for the served seqno. If
	// either is missing (shouldn't happen after the boot-time RecordMutation
	// in main.go), fall back to a freshly-computed current leaf.
	envelope, envOK := merkle.HistoricalEnvelope(servedSeqno)
	leafJSON, leafHash, leafOK := merkle.HistoricalLeaf(servedSeqno)
	if !envOK || !leafOK {
		// Best-effort fallback: synthesize from live state. This loses the
		// "exact byte-stable historical snapshot" guarantee but keeps the
		// response well-formed.
		if env, err := merkle.IssueRoot(); err == nil {
			envelope = env
		}
		if l, err := merkle.LeafNodeForUsers(); err == nil {
			leafJSON = l
			leafHash = merkle.LeafNodeHashHexUnsafe()
		}
	}

	// `path` ships a single MerkleTreeLeaf node containing the tab map
	// frozen at servedSeqno. The daemon's VerifyPath (merkle_client.go:1705)
	// hashes node.val and checks it against the response root's body.root —
	// which matches because RecordMutation derived body.root from this same
	// leaf JSON. parseV2 (line 1475) then extracts tab[leaf_id]; if the
	// entity didn't exist at servedSeqno, tab[leaf_id] is absent and the
	// daemon's parseMerkleTeamLeaf returns a nil leaf (correctly interpreted
	// by the auditor as "team didn't exist yet").
	var path []interface{}
	if uid != "" && leafJSON != "" {
		path = append(path, map[string]interface{}{
			"node": map[string]interface{}{
				"val":  leafJSON,
				"hash": leafHash,
				"type": 2,
			},
			"prefix": "",
		})
	}

	// Compute top-level skips for verifySkipSequence. The daemon hits the
	// historical path with `tail=<its cached root seqno>` AND
	// `start_seqno=<servedSeqno>`; we need to ship a skip sequence between
	// those bookends so the daemon's verify walk succeeds. For audits and
	// hash_meta lookups it's typically nil (lastRoot=nil → daemon
	// short-circuits ss-check).
	var tailSeqno int64
	if tail := q.Get("tail"); tail != "" {
		_, _ = fmt.Sscanf(tail, "%d", &tailSeqno)
	}
	skips := merkle.SkipSequencePayloads(tailSeqno)
	writeMerklePathResponse(w, envelope, path, uid, username, skips)
}

// writeMerklePathResponse shapes the merkle/path response envelope. Split
// out so the seqno, hash_meta, and sentinel paths share the same shape.
// `skips` is nil when no skip-sequence is needed (e.g. hash_meta lookups
// with no daemon-cached tail or the sentinel synth-root path); otherwise
// it carries the intermediate root payload_json strings the daemon's
// verifySkipSequence walks.
func writeMerklePathResponse(w http.ResponseWriter, envelope map[string]interface{}, path []interface{}, uid, username string, skips []string) {
	var skipsField interface{}
	if len(skips) > 0 {
		skipsField = skips
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"root":                 envelope,
		"path":                 path,
		"uid":                  uid,
		"leaf_id":              uid,
		"id_version":           merkleIDVersion(uid),
		"uid_proof_path":       nil,
		"username":             username,
		"username_cased":       username,
		"reset_chain":          nil,
		"last_blind_root_hash": "0000000000000000000000000000000000000000000000000000000000000000",
		"last_hidden_seqno":    0,
		"skips":                skipsField,
		"sigs": map[string]interface{}{
			"hints":   []interface{}{},
			"version": 0,
		},
	})
}

// handleKeyMulti accepts the daemon's batched key-delegation POST
// (libkb/delegatekeyaggregator.go::DelegatorAggregator). Body shape mirrors
// sig/multi but the contents are user-side delegations (sibkey, subkey,
// per_user_key) rather than team links. Each sigs[] entry is stored in the
// SigchainStore so subsequent sig/get + user/lookup observe the new keys.
//
// GET is treated as a "no new keys to flush" probe and returns an empty
// list, matching the daemon's idempotent retry semantics.
//
// POST requires an authenticated caller and every link must pass
// authorizeLinkBatch; links, per-user-key boxes and the stellar bundle are
// all filed under the caller.
func handleKeyMulti(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"keys": []interface{}{},
		})
		return
	}
	// key/multi is also the endpoint stellar/remote/remote.go::
	// PostWithChainlink uses to POST a new wallet bundle alongside its
	// chain link: payload = {sigs: [...], stellar: BundleEncoded}. We
	// decode both — sigs go to SigchainStore, the optional stellar
	// section goes to StellarStore. The daemon's
	// CreateWalletGated → CreateWallet → PostWithChainlink flow then
	// observes haswallet=true on the next shouldcreate poll.
	var body struct {
		PerUserKey perUserKeySection `json:"per_user_key,omitempty"`
		Sigs       []postedLink      `json:"sigs"`
		Stellar    *StellarBundle    `json:"stellar,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		// key/multi clients also submit form-encoded fields in older traces.
		// Fall through with empty body so we still answer status OK.
		log.Printf("key/multi: decode body: %v", err)
	}
	caller, aerr := authorizeLinkBatch(r, users, sessions, sigchain, body.Sigs, false)
	if aerr != nil {
		aerr.write(w, "key/multi")
		return
	}
	if aerr := appendLinkBatch(sigchain, caller, body.Sigs); aerr != nil {
		aerr.write(w, "key/multi")
		return
	}
	accepted := 0
	for _, s := range body.Sigs {
		if s.dup {
			continue
		}
		// Same device-registration hook as handleSigMulti: key/multi is the
		// daemon's batched-delegation endpoint for sibkey/subkey/eldest, and
		// where RevokeEngine posts revoke links.
		applyUserKeyLink(users, caller, s.Type, s.SigInner)
		accepted++
	}
	if len(body.PerUserKey.Boxes) > 0 || body.PerUserKey.Prev != "" {
		users.StorePUKBoxes(caller.UID, body.PerUserKey)
	}
	if accepted > 0 {
		// Same as sig/multi: advance the merkle root so the user leaf
		// reflects the new tail. Signup/provisioning posts eldest+subkey+
		// PUK here and then runs MerkleCheckPostedUserSig against the
		// tail seqno; without the bump the leaf stays at the pre-post
		// seqno and the daemon fails with "sigchain link not found".
		bumpMerkleSeqno(r)
		log.Printf("key/multi: accepted %d link(s)", accepted)
	}
	// Persist the stellar bundle if PostWithChainlink piggybacked one. It
	// belongs to the authenticated caller.
	if body.Stellar != nil {
		if store := stellarStoreFromCtx(r.Context()); store != nil {
			store.PutBundle(caller.Username, body.Stellar)
			log.Printf("key/multi: stored stellar bundle for %s (encparent=%d bytes)",
				caller.Username, len(body.Stellar.EncryptedParent))
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"keys": []interface{}{},
	})
}

// requireSession enforces the presence of X-Keybase-Session, returns the
// matching session record, or writes a BAD_SESSION envelope and returns nil.
func requireSession(w http.ResponseWriter, r *http.Request, sessions *Sessions) *Session {
	tok := r.Header.Get("X-Keybase-Session")
	if tok == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "X-Keybase-Session header missing"),
			nil)
		return nil
	}
	sess, ok := sessions.ByToken(tok)
	if !ok || sessionUserDeleted(sess) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "unknown session token"),
			nil)
		return nil
	}
	return sess
}

// sessionUserDeleted reports whether the session's account has been deleted
// (or no longer exists). requireSession is not handed a UserStore, so it
// reads the process-wide one.
func sessionUserDeleted(sess *Session) bool {
	us := activeUsers.Load()
	if us == nil {
		return false
	}
	u, ok := us.ByUID(sess.UID)
	return !ok || u.Deleted
}

// identifyCaller returns the username of the request's caller, trying two
// auth methods in order:
//
//  1. Legacy session (X-Keybase-Session set to a token minted by our /login
//     handler) — populated when the daemon went through password/passphrase
//     login.
//  2. NIST (X-Keybase-Session set to a base64 blob signed by the device key)
//     — populated when the daemon authenticated via `oneshot` with a paper
//     key. We parse out the UID and look up the user.
//
// Returns ("", false) if neither method yields a known user. No envelope is
// written; the caller chooses how to fail.
// userChainKIDs is the user's eldest KID and the keys their chain holds, in
// order. Device keys recorded outside the chain (u.Devices) come on top.
func userChainKIDs(u *User) (string, []string) {
	return userChainKIDsFrom(u, selfChainLinks(u.UID))
}

// userChainKIDsFrom is userChainKIDs for the user's stored links links: a
// self-chain user's keys are the ones its links delegated; a seeded user's
// are the bootstrap keys followed by the ones its stored links delegated.
func userChainKIDsFrom(u *User, links []*SigchainLink) (string, []string) {
	if u.SelfChain {
		// Daemon-created user: only the keys its own chain delegated.
		eldest, _ := selfChainEldest(links)
		return eldest, selfChainKIDs(links)
	}
	eldest, bundles := seededBootstrapKIDs(u.Username)
	for _, k := range selfChainKIDs(links) {
		if !slices.Contains(bundles, k) {
			bundles = append(bundles, k)
		}
	}
	return eldest, bundles
}

// seededBootstrapKIDs is the eldest KID of a seeded user and the keys its
// synthesized bootstrap links delegate: the eldest key, and the integration
// paper key's signing and encryption keys (the daemon must find the paper key
// in the key family to accept the sibkey link delegating it), derived the way
// the daemon derives them.
func seededBootstrapKIDs(username string) (string, []string) {
	eldest := UserEldestKID(username)
	return eldest, append([]string{eldest}, integrationPaperKIDs()...)
}

// integrationPaperKIDs is the integration paper key's signing and encryption
// KIDs, derived once (the derivation runs scrypt, and activeKIDs needs them
// on every authenticated request of a seeded user).
var integrationPaperKIDs = sync.OnceValue(func() []string {
	var out []string
	if _, paperKID, err := PaperKeyPrivateAndKID(IntegrationPaperKeyPhrase); err == nil {
		out = append(out, paperKID)
	}
	if _, _, paperDHKID, err := PaperKeyDHPrivateAndKID(IntegrationPaperKeyPhrase); err == nil {
		out = append(out, paperDHKID)
	}
	return out
})

// userSigningKIDs lists every key that may currently sign for u: active
// chain keys plus signing keys of non-revoked devices (see activeKIDs).
func userSigningKIDs(u *User) []string {
	return activeKIDs(u, true)
}

func identifyCaller(r *http.Request, users *UserStore, sessions *Sessions) (string, bool) {
	u, ok := identifyCallerUser(r, users, sessions)
	if !ok {
		return "", false
	}
	return u.Username, true
}

// identifyCallerUser is identifyCaller returning the user record. A deleted
// account authenticates by neither method.
func identifyCallerUser(r *http.Request, users *UserStore, sessions *Sessions) (*User, bool) {
	tok := r.Header.Get("X-Keybase-Session")
	if tok == "" {
		return nil, false
	}
	if sess, ok := sessions.ByToken(tok); ok {
		u, ok := users.ByUsername(sess.Username)
		if !ok || u.Deleted {
			return nil, false
		}
		return u, true
	}
	var user *User
	_, err := nist.Verify(tok, func(uidHex string) []string {
		u, ok := users.ByUID(uidHex)
		if !ok {
			return nil
		}
		user = u
		return userSigningKIDs(u)
	}, time.Now())
	if err != nil || user == nil || user.Deleted {
		return nil, false
	}
	return user, true
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	out := []string{}
	cur := ""
	for _, r := range s {
		if r == ',' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// formBool reads a libkb.B form value ("1"/"0"; also tolerates true/false).
func formBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "t", "yes":
		return true
	}
	return false
}
