// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"log"
	"net/http"
)

// Account reset + delete endpoints. The unmodified daemon reaches these via
// libkb.ResetAccount → POST /_/api/1.0/nuke.json and libkb.DeleteAccount →
// POST /_/api/1.0/delete.json (client/go/libkb/reset_delete.go). Both endpoints
// are built dynamically (the endpoint string is a parameter to
// resetOrDeleteAccount), which is why a literal grep for `Endpoint: "..."` never
// surfaced them and earlier route-table audits missed them — an unrouted
// `keybase account reset`/`delete` would have hit the 404 fallback in main.go.
//
// Auth: REQUIRED. resetOrDeleteAccount posts with APISessionTypeREQUIRED. When
// the user supplies a passphrase the daemon also attaches a pdpka login package
// (pdpka5_* args); when not (random_pw accounts) it relies on the NIST session
// token alone. We authenticate via identifyCaller, which accepts both a minted
// session token and a raw NIST token, and we do not re-verify the optional
// pdpka args — the emulator's login path is already permissive about passphrase
// proof (see handleLogin's defense-in-depth pwh note), so gating delete on full
// PDPKA would be stricter than login itself.
//
// Response: the daemon discards the body (`_, err = API.Post(arg)`); it only
// cares that the envelope status is OK. So a statusOK() envelope is the complete
// contract on the response side.

// handleAccountNuke serves POST /nuke.json (libkb.ResetAccount). "Nuke" is the
// immediate account-reset path: upstream wipes the account's keys/devices and
// bumps the eldest, after which the user must re-provision from scratch. The
// daemon, on success, tears down its local secret state and logs out.
//
// We acknowledge the reset (so the daemon's reset flow completes cleanly) but
// deliberately do NOT model the server-side eldest rotation + sigchain reset:
// no current scenario re-provisions an account after a reset, and synthesizing
// a fresh eldest chain here without a consumer would be unverifiable crypto
// plumbing (cf. the project's crypto-deferral practice). When a
// reset-then-reprovision scenario lands, this is where that state transition
// belongs — rotate User.EldestSeqno, clear Devices, and reset the user's
// SigchainStore tail.
func handleAccountNuke(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "nuke: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
	log.Printf("nuke: acknowledged account reset for %s (server-side eldest rotation not modeled)", username)
}

// handleAccountDelete serves POST /delete.json (libkb.DeleteAccount). Unlike a
// reset, a delete is terminal: the account is gone. We flag the user deleted in
// the UserStore (retaining a tombstone so the UID stays resolvable, matching
// upstream) so getsalt/login subsequently refuse it and a re-login fails.
func handleAccountDelete(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "delete: unauthenticated"), nil)
		return
	}
	u, found := store.ByUsername(username)
	if !found {
		// identifyCaller already resolved the username from the store, so this
		// is unreachable in practice; report it defensively rather than panic.
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "delete: unknown user "+username), nil)
		return
	}
	store.MarkDeleted(u.UID)
	// Log out every session of the account. NIST callers are refused by
	// identifyCaller's Deleted check (and their keys drop out of active_kids).
	revoked := sessions.RevokeByUID(u.UID)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
	log.Printf("delete: marked account %s (uid=%s) deleted (revoked %d sessions)", username, u.UID, revoked)
}
