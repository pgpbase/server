// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/kbcrypto"
)

// atoiDefault parses s as an int, returning def on any parse error (used for
// optional integer query params).
func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// emailErrorStatus maps an UserStore email-CRUD sentinel error to the
// upstream-spec status code + name pair the daemon expects. Falls back
// to SCGeneric/GENERIC for any error that isn't one of our sentinels.
func emailErrorStatus(err error) AppStatus {
	switch {
	case errors.Is(err, ErrEmailCannotDeletePrimary):
		return statusErr(SCEmailCannotDeletePrimary, "EMAIL_CANNOT_DELETE_PRIMARY", err.Error())
	case errors.Is(err, ErrEmailUnknown):
		return statusErr(SCEmailUnknown, "EMAIL_UNKNOWN", err.Error())
	case errors.Is(err, ErrEmailTaken):
		return statusErr(SCEmailTaken, "EMAIL_TAKEN", err.Error())
	default:
		return statusErr(SCGeneric, "GENERIC", err.Error())
	}
}

// Auxiliary handlers — endpoints the daemon hits at startup or during
// common operations that we previously didn't serve (they were returning
// 404 / "not implemented" envelopes). Implementing them properly
// (small but real state, not stubs) closes concrete API gaps so the
// daemon doesn't log errors during normal use.

// handleMerkleFirstRootWithHidden serves GET merkle/first_root_with_hidden.
// Sibling of merkle/first_root_with_skips — the daemon caches it as the
// first merkle root whose tree carries a hidden-chain root hash, and uses
// it as the LEFT edge to short-circuit hidden-chain probe scheduling
// (libkb/merkle_client.go:1196-1214). We return the same far-future
// sentinel (999_999_999) for the same reason the skip-chain variant uses
// it: any audit's `rng := right - left + 1` goes negative and the
// scheduler emits 0 probes.
//
// Daemon only parses `seqno` from the response. Session: NONE.
func handleMerkleFirstRootWithHidden(w http.ResponseWriter, r *http.Request, _ *MerkleSigner) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"seqno": int64(999_999_999),
	})
}

// handleDeviceCheckName serves POST device/check_name. The daemon hits
// this from provision flows before adding a new device to the user's
// chain — it wants to know whether the proposed device name is already
// in use under the user (libkb constraint: device names are unique per
// user). Real server responds with SCDeviceNameInUse or SCInputError
// on conflict; on free name it returns OK.
//
// Auth: NONE (the daemon calls it without a session during provision).
// Request: {username, devicename}.
func handleDeviceCheckName(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	_ = r.ParseForm()
	username := r.FormValue("username")
	devicename := r.FormValue("devicename")
	if devicename == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "device/check_name: empty devicename"), nil)
		return
	}
	if username != "" {
		if u, ok := store.ByUsername(username); ok {
			for _, dev := range u.Devices {
				if dev.Name == devicename {
					writeEnvelope(w, http.StatusOK,
						statusErr(SCDeviceNameInUse, "DEVICE_NAME_IN_USE",
							"device name already in use for "+username), nil)
					return
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// SCDeviceNameInUse mirrors upstream
// keybase1.StatusCode_SCDeviceNameInUse = 1408. The daemon's device.go
// provisioning code branches on this status code to surface
// DeviceNameInUseError to the user. v0 incorrectly set this to 706
// (which is actually SCDuplicate) — the daemon would have mapped that
// to a generic "duplicate" error rather than the device-name-specific
// branch with its "pick a different device name" UX.
const SCDeviceNameInUse = 1408

// accountLockdownStore tracks the per-user account-lockdown setting +
// history. Production Keybase persists the toggle and records each
// state change in a per-account history list for the desktop UI.
// Emulator: we keep the toggle but a single-entry history (the most
// recent flip) — enough to satisfy the daemon's GetLockdownResponse
// shape (libkb account.go: ret.Status + ret.History []HistoryEntry).
type accountLockdownStore struct {
	mu      sync.RWMutex
	enabled map[string]bool                     // username → enabled flag
	history map[string][]map[string]interface{} // username → history entries
}

func newAccountLockdownStore() *accountLockdownStore {
	return &accountLockdownStore{
		enabled: map[string]bool{},
		history: map[string][]map[string]interface{}{},
	}
}

func (a *accountLockdownStore) snapshot(username string) (bool, []map[string]interface{}) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	hist := a.history[username]
	out := make([]map[string]interface{}, len(hist))
	copy(out, hist)
	return a.enabled[username], out
}

func (a *accountLockdownStore) set(username string, enabled bool, deviceID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enabled[username] = enabled
	// keybase1.LockdownHistory's json tags are status/ctime/device_id (the
	// Go field name CreationTime maps to wire-tag "ctime", not the
	// snake_case "creation_time" the Go name would suggest). The daemon's
	// GetLockdownMode reads per the tag, so v0's "creation_time" was
	// silently dropped — every history entry decoded with ctime=0.
	// deviceName is filled by the daemon from its local active-devices
	// cache, not from the wire response.
	a.history[username] = append(a.history[username], map[string]interface{}{
		"status":    enabled,
		"ctime":     time.Now().Unix(),
		"device_id": deviceID,
	})
}

// accountLockdown is the package-level singleton store. Reset by tests
// via the /reset hook in emulator_admin.go → resetAuxiliaryStores().
var accountLockdown = newAccountLockdownStore()

// resetAuxiliaryStores clears every in-memory singleton store created in
// this file. Wired from handleEmulatorReset so integration tests that
// POST /reset start from a clean baseline. The team/user stores have
// their own reset paths driven directly by handleEmulatorReset; this
// covers everything else added since the API completeness refocus.
func resetAuxiliaryStores() {
	accountLockdown = newAccountLockdownStore()
	tlfPseudonyms = newTlfPseudonymStore()
	botTokens = newBotTokenStore()
	autoreset = newAutoresetStore()
	userBlocks = newUserBlockStore()
	phoneNumbers = newPhoneNumberStore()
	kbfsGit = newKBFSGitStore()
	inviteFriends = newInviteFriendsInviteStore()
	reportConversations = newReportConversationStore()
	sentInvitations = newSentInvitationStore()
	webOfTrust = newWotStore()
	homeState = newHomeStore()
	specialKeys = newSpecialKeyStore()
	problemSets = newProblemSetStore()
	stellarAssets = newStellarAssetRegistry()
	inflationDestinations = newInflationDestinationRegistry()
	avatars = newAvatarStore()
	teamAvatars = newTeamAvatarStore()
	subscriptions = newSubscriptionStore()
	privateKeys = newPrivateKeyStore()
	messages = newMessageStore()
	teambotBoxes = newTeambotBoxStore()
	pubsubBus = newPubsubEventBus()
	endangeredTLFs = newEndangeredTLFStore()
}

// handleAccountLockdown serves both GET and POST on account/lockdown.
//
//	GET  → {enabled: <bool>, history: [{status, creation_time, device_id}…]}
//	POST → toggle the enabled flag (form: enabled=true|false)
//
// Daemon's GetLockdownResponse decodes {enabled: bool, history: []}
// — v0 emitted `status` (top-level bool) which the daemon silently
// dropped. Effect was that the daemon's lockdown read always saw
// false regardless of stored state.
//
// APISessionTypeREQUIRED.
func handleAccountLockdown(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "account/lockdown: unauthenticated"), nil)
		return
	}
	switch r.Method {
	case http.MethodPost:
		_ = r.ParseForm()
		enabledStr := r.FormValue("enabled")
		enabled := enabledStr == "true" || enabledStr == "1"
		deviceID := ""
		if u, ok := store.ByUsername(username); ok && len(u.Devices) > 0 {
			deviceID = u.Devices[0].DeviceID
		}
		accountLockdown.set(username, enabled, deviceID)
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
	default:
		enabled, hist := accountLockdown.snapshot(username)
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"enabled": enabled,
			"history": hist,
		})
	}
}

// tlfPseudonymStore stores KBFS TLF pseudonyms. Production maps each
// pseudonym (HMAC-SHA256 of TLF metadata under a per-TLF HMAC key) to
// the underlying {name, id, key_gen, hmac_key} — the daemon's
// libkb/pseudonym.go recomputes the HMAC after retrieval and rejects
// any tampering, so we must round-trip stored data byte-for-byte.
//
// Backed by an in-memory map; lost on restart (the daemon refetches
// after losing its cached set, but if persistence becomes load-bearing
// we'd snapshot to disk like SigchainStore does).
type tlfPseudonymStore struct {
	mu      sync.RWMutex
	entries map[string]tlfPseudonymRecord // pseudonym (hex) → record
}

type tlfPseudonymRecord struct {
	Name    string `json:"tlf_name"`
	ID      string `json:"tlf_id"`
	KeyGen  int    `json:"tlf_key_gen"`
	HmacKey string `json:"hmac_key"`
}

func newTlfPseudonymStore() *tlfPseudonymStore {
	return &tlfPseudonymStore{entries: map[string]tlfPseudonymRecord{}}
}

func (s *tlfPseudonymStore) put(entries []tlfPseudonymInputEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		s.entries[e.Pseudonym] = tlfPseudonymRecord{
			Name:    e.Name,
			ID:      e.ID,
			KeyGen:  e.KeyGen,
			HmacKey: e.HmacKey,
		}
	}
}

func (s *tlfPseudonymStore) get(pseudonym string) (tlfPseudonymRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.entries[pseudonym]
	return rec, ok
}

// tlfPseudonymInputEntry mirrors upstream's tlfPseudonymReq
// (libkb/pseudonym.go:55-62) — the wire shape on PUT.
type tlfPseudonymInputEntry struct {
	Pseudonym string `json:"tlf_pseudonym"`
	Name      string `json:"tlf_name"`
	ID        string `json:"tlf_id"`
	KeyGen    int    `json:"tlf_key_gen"`
	HmacKey   string `json:"hmac_key"`
}

// tlfPseudonyms is the package-level singleton.
var tlfPseudonyms = newTlfPseudonymStore()

// handleKbfsPseudonymPut serves POST kbfs/pseudonym/put. Body is a JSON
// payload with `tlf_pseudonyms`: array of {tlf_pseudonym, tlf_name,
// tlf_id, tlf_key_gen, hmac_key}. We store each record verbatim so the
// daemon's GET-then-verify round trip succeeds.
//
// Auth: REQUIRED.
func handleKbfsPseudonymPut(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/pseudonym/put: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/pseudonym/put: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		TlfPseudonyms []tlfPseudonymInputEntry `json:"tlf_pseudonyms"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/pseudonym/put: bad JSON: "+err.Error()), nil)
		return
	}
	tlfPseudonyms.put(payload.TlfPseudonyms)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKbfsPseudonymGet serves POST kbfs/pseudonym/get. Body is
// {tlf_pseudonyms: [<hex>, …]}. Response is {tlf_pseudonyms: [
// {err: null, info: {tlf_name, untrusted_current_name, tlf_id,
// tlf_key_gen, hmac_key}} | {err: {code, name, desc}, info: null} …]}
// in the SAME order as the request (the daemon's
// checkAndConvertTlfPseudonymFromServer pairs by index).
//
// Auth: REQUIRED.
func handleKbfsPseudonymGet(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/pseudonym/get: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/pseudonym/get: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		TlfPseudonyms []string `json:"tlf_pseudonyms"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/pseudonym/get: bad JSON: "+err.Error()), nil)
		return
	}
	results := make([]map[string]interface{}, 0, len(payload.TlfPseudonyms))
	for _, p := range payload.TlfPseudonyms {
		rec, ok := tlfPseudonyms.get(p)
		if !ok {
			results = append(results, map[string]interface{}{
				"err": map[string]interface{}{
					"code": SCNotFound,
					"name": "PSEUDONYM_NOT_FOUND",
					"desc": "pseudonym not found: " + p,
				},
				"info": nil,
			})
			continue
		}
		results = append(results, map[string]interface{}{
			"err": nil,
			"info": map[string]interface{}{
				"tlf_name":               rec.Name,
				"untrusted_current_name": rec.Name,
				"tlf_id":                 rec.ID,
				"tlf_key_gen":            rec.KeyGen,
				"hmac_key":               rec.HmacKey,
			},
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"tlf_pseudonyms": results,
	})
}

// botTokenStore keeps a per-user list of bot tokens. Bot tokens are
// random 16-byte hex strings the daemon hands to chatbots for
// authentication (keybase1.BotToken in upstream). Each user gets their
// own set; operations are scoped to the calling user via
// identifyCaller.
// botTokenEntry pairs the hex token string with the Keybase-time
// (milliseconds since unix epoch) ctime that the daemon's
// BotTokenInfo expects. Stored per-username in the in-memory
// bot-token store.
type botTokenEntry struct {
	Token string `json:"bot_token"`
	Ctime int64  `json:"ctime"`
}

type botTokenStore struct {
	mu     sync.RWMutex
	tokens map[string][]botTokenEntry // username → tokens
}

func newBotTokenStore() *botTokenStore {
	return &botTokenStore{tokens: map[string][]botTokenEntry{}}
}

func (b *botTokenStore) list(username string) []botTokenEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]botTokenEntry, len(b.tokens[username]))
	copy(out, b.tokens[username])
	return out
}

func (b *botTokenStore) create(username string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens[username] = append(b.tokens[username], botTokenEntry{
		Token: tok,
		Ctime: time.Now().UnixMilli(),
	})
	return tok, nil
}

func (b *botTokenStore) delete(username, tok string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := b.tokens[username]
	for i, e := range list {
		if e.Token == tok {
			b.tokens[username] = append(list[:i], list[i+1:]...)
			return true
		}
	}
	return false
}

var botTokens = newBotTokenStore()

// handleBotTokenList serves GET bot/token/list →
// {bot_tokens: [{bot_token, ctime}, …]}. Daemon's bot.ListTokens
// (upstream bot/service_helper.go:14) decodes into
// []keybase1.BotTokenInfo via the bot_tokens envelope key; each
// entry has bot_token (hex) + ctime (keybase1.Time, ms since
// epoch). v0 returned `tokens: [hex...]` which the daemon
// silently dropped because the key didn't match.
func handleBotTokenList(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "bot/token/list: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"bot_tokens": botTokens.list(username),
	})
}

// handleBotTokenCreate serves POST bot/token/create →
// {bot_token: <hex>}. Daemon's bot.CreateToken
// (bot/service_helper.go:24) unpacks .Token from the envelope.
func handleBotTokenCreate(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "bot/token/create: unauthenticated"), nil)
		return
	}
	tok, err := botTokens.create(username)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCGeneric, "GENERIC", "bot/token/create: "+err.Error()), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"bot_token": tok,
	})
}

// handleBotTokenDelete serves POST bot/token/delete with form arg
// `bot_token=<hex>`. Returns OK if the token was found + removed,
// SCNotFound otherwise.
func handleBotTokenDelete(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "bot/token/delete: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	tok := r.FormValue("bot_token")
	if tok == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "bot/token/delete: missing bot_token"), nil)
		return
	}
	if !botTokens.delete(username, tok) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "bot/token/delete: token not found"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleContactsLookup serves POST contacts/lookup. The daemon's
// BulkLookupContacts (upstream contacts/lookup.go:13) posts a JSON
// payload of {contacts: [{e: email, p: phone}], token, supports_tokens}
// and expects {resolutions: {key: result}, resolved_freshness_ms,
// unresolved_freshness_ms, token}.
//
// Each contact entry has at most one of `e` (email) or `p` (raw
// phone number). The response's resolution key uses upstream's
// "e:<email>" / "p:<number>" convention (contacts/interface.go:52-58)
// and the value is {uid, coerced, err}. Unresolved contacts are
// simply omitted from the map; the daemon's
// ContactLookupResults.FindComponent returns ok=false in that case.
//
// Previously we returned an empty resolutions map regardless of the
// posted contacts — every contact lookup came back unresolved,
// turning the desktop UI's "your contact alice@example.com is on
// Keybase as @alice" affordance into a dead path. Now we walk the
// emails per contact through UserStore.ByEmail and each phone
// number through phoneNumbers.findByNumber so the lookup actually
// resolves seeded + signup'd users.
func handleContactsLookup(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "contacts/lookup: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Contacts []struct {
			Email       string `json:"e"`
			PhoneNumber string `json:"p"`
		} `json:"contacts"`
		Token interface{} `json:"token"`
	}
	_ = json.Unmarshal(body, &payload)
	resolutions := map[string]interface{}{}
	for _, c := range payload.Contacts {
		switch {
		case c.Email != "":
			if u, ok := store.ByEmail(c.Email); ok {
				resolutions["e:"+c.Email] = map[string]interface{}{
					"uid":     u.UID,
					"coerced": c.Email,
				}
			}
		case c.PhoneNumber != "":
			if uname := phoneNumbers.findByNumber(c.PhoneNumber); uname != "" {
				if u, ok := store.ByUsername(uname); ok {
					resolutions["p:"+c.PhoneNumber] = map[string]interface{}{
						"uid":     u.UID,
						"coerced": c.PhoneNumber,
					}
				}
			}
		}
	}
	out := map[string]interface{}{
		"resolutions":             resolutions,
		"resolved_freshness_ms":   7_200_000, // 2 hours
		"unresolved_freshness_ms": 600_000,   // 10 minutes
	}
	if payload.Token != nil {
		out["token"] = payload.Token
	}
	writeEnvelope(w, http.StatusOK, statusOK(), out)
}

// handleContactsResolved serves POST contacts/resolved. Upstream's
// SendEncryptedContactResolutionToServer (resolution_notice.go:120)
// is a fire-and-forget notification — the daemon tells the server
// "I've resolved these encrypted contact blobs locally, please cache
// them on your side." Emulator: accept-and-discard.
func handleContactsResolved(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "contacts/resolved: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// SCStellarNeedDisclaimer mirrors upstream
// keybase1.StatusCode_SCStellarNeedDisclaimer (libkb/constants.go:377).
// The daemon's wallet bootstrap interprets this status as
// "user hasn't accepted the disclaimer, no wallet bundle on file" —
// the wallet UI stays gated off and bootstrap exits cleanly.
const SCStellarNeedDisclaimer = 3109

// handleStellarAcctBundle serves both GET and POST on stellar/acctbundle.
//
//	POST → upload a new bundle. The daemon's stellar/remote/remote.go::
//	      postBundle marshals payload["stellar"] = {encrypted_parent,
//	      visible_parent, version_parent, account_bundles}; we parse the
//	      JSON body, extract the nested object, and stash it in
//	      stellarStore keyed by the caller's username. The emulator does
//	      no Stellar crypto — the daemon already boxed the secrets with
//	      the user's PerUserKey before posting, so all we store are
//	      opaque base64 strings.
//	GET  → wallet bundle for the calling user. Three branches in order:
//	      (a) disclaimer not accepted → SCStellarNeedDisclaimer (3109);
//	          daemon's stellarsvc service.go:89 synthesizes the same
//	          code client-side too, but emitting it here covers the
//	          paths that read the bundle before the local cache learns
//	          the disclaimer state
//	      (b) accepted but no bundle posted → SCStellarMissingAccount
//	          (3105); upstream stellar.go:324 branches on this to mean
//	          "go mint and post one"
//	      (c) bundle present → flat envelope with the encrypted_parent
//	          / visible_parent / version_parent / account_bundles
//	          fields the daemon's fetchAcctRes decodes into
//	          bundle.BundleEncoded
//
// Auth: REQUIRED. Daemon hits this 3 times during the integration
// test's wallet bootstrap (logged as "unknown endpoint" pre-fix).
func handleStellarAcctBundle(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/acctbundle: unauthenticated"), nil)
		return
	}
	stellar := stellarStoreFromCtx(r.Context())
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Stellar StellarBundle `json:"stellar"`
		}
		// Tolerate empty body / parse failure for backwards compatibility
		// with any caller that posted without a body — accept-and-discard
		// rather than rejecting, but log the parse failure for debugging.
		if len(body) > 0 {
			if err := json.Unmarshal(body, &payload); err == nil && stellar != nil {
				stellar.PutBundle(username, &payload.Stellar)
			}
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	if stellar == nil || !stellar.AcceptedDisclaimer(username) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCStellarNeedDisclaimer, "STELLAR_NEED_DISCLAIMER",
				"user has not accepted the stellar disclaimer"), nil)
		return
	}
	b := stellar.Bundle(username)
	if b == nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCStellarMissingAccount, "STELLAR_MISSING_ACCOUNT",
				"no stellar account for caller"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"encrypted_parent": b.EncryptedParent,
		"visible_parent":   b.VisibleParent,
		"version_parent":   b.VersionParent,
		"account_bundles":  b.AccountBundles,
	})
}

// handleStellarAccountSeqno serves GET stellar/accountseqno
// (stellar/remote/remote.go:291). Returns the on-chain seqno for the
// caller's account ID. The emulator doesn't model accounts; we return
// SCStellarMissingAccount so the daemon errors out cleanly instead of
// using a stale seqno.
func handleStellarAccountSeqno(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/accountseqno: unauthenticated"), nil)
		return
	}
	// Upstream stellar/remote/remote.go::seqnoResult decodes {seqno: string}.
	// When the caller's stellarStore bundle owns the requested account_id,
	// return seqno=0 (the initial seqno for a not-yet-funded account) so
	// the daemon's submit-payment guard doesn't reject the account as
	// unknown. account_ids we don't know about still get
	// SCStellarMissingAccount.
	accountID := r.URL.Query().Get("account_id")
	if accountID != "" {
		if stellar := stellarStoreFromCtx(r.Context()); stellar != nil {
			if b := stellar.Bundle(username); b != nil {
				if _, ok := b.AccountBundles[accountID]; ok {
					writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
						"seqno": "0",
					})
					return
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK,
		statusErr(SCStellarMissingAccount, "STELLAR_MISSING_ACCOUNT",
			"no stellar account for caller"), nil)
}

// SCStellarMissingAccount mirrors upstream
// keybase1.StatusCode_SCStellarMissingAccount = 3105.
const SCStellarMissingAccount = 3105

// handleTeambotBox serves GET teambot/box. Daemon's bot keyer
// (teambot/bot_keyer.go::remoteFetch) fetches a per-bot encryption key
// wrapped for a teambot's userEK on each team load, decoding
// TeambotKeyBoxedResponse {result: {box, sig}}. A {result: null} response
// means "no key for this bot yet" — the daemon retries a few times then
// gives up.
//
// Backed by the seeded TeambotBoxStore keyed by (team_id, application,
// generation); the emulator has no bot-key minting, so the harness seeds
// boxes via /__emulator/seed_teambot_box.
//
// Args: {team_id, application, generation, is_ephemeral}.
// Auth: REQUIRED.
func handleTeambotBox(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "teambot/box: unauthenticated"), nil)
		return
	}
	q := r.URL.Query()
	teamID := q.Get("team_id")
	app := atoiDefault(q.Get("application"), 0)
	generation := atoiDefault(q.Get("generation"), 0)
	if rec, ok := teambotBoxes.Get(teamID, app, generation); ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"result": map[string]interface{}{
				"box": rec.Box,
				"sig": rec.Sig,
			},
		})
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": nil,
	})
}

// handleDeviceForUsers serves POST device/for_users
// (libkb/all_provisioned_usernames.go:46-57). The daemon posts
// {user_configs: [{uid, device_id}, ...]} listing every locally-
// provisioned user and expects {user_configs: [{uid, device_id,
// username, ok}, ...]} back — `ok=false` means the device was
// revoked or the user was reset, and the daemon de-provisions
// locally. APISessionTypeNONE (this fires before any session).
func handleDeviceForUsers(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		UserConfigs []struct {
			UID      string `json:"uid"`
			DeviceID string `json:"device_id"`
		} `json:"user_configs"`
	}
	_ = json.Unmarshal(body, &payload)
	out := make([]map[string]interface{}, 0, len(payload.UserConfigs))
	for _, cfg := range payload.UserConfigs {
		entry := map[string]interface{}{
			"uid":       cfg.UID,
			"device_id": cfg.DeviceID,
			"username":  "",
			"ok":        false,
		}
		if u, ok := store.ByUID(cfg.UID); ok {
			entry["username"] = u.Username
			// ok=true iff the device exists AND is still ACTIVE
			// (Status==0 per keybase1.DeviceStatusActive). A revoked
			// device (Status==1, DeviceStatusDefunct) flips to
			// ok=false so the daemon's
			// AllProvisionedUsernames walk de-provisions it
			// locally — matching the handler-doc contract and the
			// upstream "device revoked or user reset" semantics.
			for _, dev := range u.Devices {
				if dev.DeviceID == cfg.DeviceID && dev.Status == 0 {
					entry["ok"] = true
					break
				}
			}
		}
		out = append(out, entry)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"user_configs": out,
	})
}

// handleDeviceError serves POST device/error
// (libkb/secret_store.go:478). Fire-and-forget telemetry from the
// daemon (secret-store-failed-to-prime events, etc). Accept-and-
// discard.
func handleDeviceError(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// SCKeyNotFound mirrors keybase1.StatusCode_SCKeyNotFound = 901.
// libkb/key_lookup.go branches on this code to map the error to
// NotFoundError{}.
const SCKeyNotFound = 901

// handleKeyBasics serves GET key/basics?kid=<kid> (or fingerprint or
// pgp_key_id). Returns {username, uid} for the user that owns the
// given key (libkb/key_lookup.go:69). Emulator only supports KID
// lookup right now since our test users have no PGP keys; KID maps
// to a device's signing or encryption KID across all seeded users.
//
// Returns SCKeyNotFound if no user matches.
func handleKeyBasics(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	kid := r.URL.Query().Get("kid")
	if kid == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCKeyNotFound, "KEY_NOT_FOUND",
				"key/basics: only kid lookup is supported by emulator"), nil)
		return
	}
	if u, ok := store.ByKID(kid); ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"username": u.Username,
			"uid":      u.UID,
		})
		return
	}
	writeEnvelope(w, http.StatusOK,
		statusErr(SCKeyNotFound, "KEY_NOT_FOUND", "no user owns kid "+kid), nil)
}

// handleKeyOwnerDevice serves GET key/owner/device?kid=<kid> →
// {uid, device_id, device_name, device_ctime}. Daemon's
// DeviceWithKeys.Populate (libkb/device_with_keys.go:126) calls it
// after rotating a paper key to fill in device metadata from a
// signing KID alone.
//
// Auth: NONE (this fires during provisioning before any session).
func handleKeyOwnerDevice(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	kid := r.URL.Query().Get("kid")
	if kid == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCKeyNotFound, "KEY_NOT_FOUND", "key/owner/device: missing kid"), nil)
		return
	}
	u, ok := store.ByKID(kid)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCKeyNotFound, "KEY_NOT_FOUND", "no device owns kid "+kid), nil)
		return
	}
	for _, dev := range u.Devices {
		if dev.SigningKID == kid || dev.EncryptKID == kid {
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"uid":          u.UID,
				"device_id":    dev.DeviceID,
				"device_name":  dev.Name,
				"device_ctime": dev.CTime,
			})
			return
		}
	}
	writeEnvelope(w, http.StatusOK,
		statusErr(SCKeyNotFound, "KEY_NOT_FOUND", "no device matched kid "+kid), nil)
}

// handleEmailAdd serves POST email/add (emails/user.go:12). Adds a new
// email to the caller's account. Body: {email, visibility}. First email
// becomes primary automatically.
func handleEmailAdd(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "email/add: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Email      string `json:"email"`
		Visibility int    `json:"visibility"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Email == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email/add: missing or invalid email"), nil)
		return
	}
	if err := store.AddEmail(username, payload.Email, payload.Visibility); err != nil {
		writeEnvelope(w, http.StatusOK, emailErrorStatus(err), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleEmailDelete serves POST email/delete (emails/user.go:35). Refuses
// to delete the primary email.
func handleEmailDelete(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "email/delete: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Email == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email/delete: missing email"), nil)
		return
	}
	if err := store.DeleteEmail(username, payload.Email); err != nil {
		writeEnvelope(w, http.StatusOK, emailErrorStatus(err), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleEmailSetPrimary serves POST email/set-primary (emails/user.go:56).
func handleEmailSetPrimary(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "email/set-primary: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Email == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email/set-primary: missing email"), nil)
		return
	}
	if err := store.SetPrimaryEmail(username, payload.Email); err != nil {
		writeEnvelope(w, http.StatusOK, emailErrorStatus(err), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleEmailSetVisibility serves POST email/set-visibility (emails/user.go:84).
func handleEmailSetVisibility(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "email/set-visibility: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	// Upstream emails/user.go has two callers:
	//   SetVisibilityEmail     → {email, visibility}     (single email)
	//   SetVisibilityAllEmail  → {all: true, visibility} (every email)
	// v0 only handled the single-email shape and rejected the all-true
	// form as "missing email", so the daemon's `keybase account email
	// set-visibility --all` flow errored out.
	var payload struct {
		Email      string `json:"email"`
		Visibility int    `json:"visibility"`
		All        bool   `json:"all"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email/set-visibility: bad JSON: "+err.Error()), nil)
		return
	}
	if payload.All {
		// Apply visibility to every email the user has on file. Look the
		// user up to enumerate addresses, then call SetEmailVisibility for
		// each one. Per-email errors swallowed for the all-form (matches
		// upstream behavior — it's a best-effort batch).
		if u, found := store.ByUsername(username); found {
			for _, e := range u.Emails {
				_ = store.SetEmailVisibility(username, e.Email, payload.Visibility)
			}
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	if payload.Email == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "email/set-visibility: missing email (and no all:true flag)"), nil)
		return
	}
	if err := store.SetEmailVisibility(username, payload.Email, payload.Visibility); err != nil {
		writeEnvelope(w, http.StatusOK, emailErrorStatus(err), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleEmailSendVerify serves POST email/send-verify
// (emails/user.go:70). Real Keybase emails a verification link and
// the user clicks it (which hits a separate /email/verify endpoint)
// to flip is_verified. The emulator has no outbound mail channel —
// we short-circuit both halves and mark the email verified
// immediately so the next /user/private GET (which surfaces
// {email, is_verified, …} for the caller) reflects the new state.
//
// Body: JSON {email: <addr>}. Empty/unknown email is a quiet OK
// (matches the existing smoke-probe pattern).
func handleEmailSendVerify(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "email/send-verify: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(body, &payload)
	if payload.Email != "" {
		_ = store.SetEmailVerified(username, payload.Email)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handlePassphraseSign serves POST passphrase/sign
// (engine/passphrase_change.go:187). The daemon posts the new
// passphrase's signed challenge as part of the password-change flow.
// Real server validates the PDPKA sig against the user's stored pwh;
// emulator accepts the signature, bumps the user's passphrase
// generation, and returns OK. The next /login challenge will then
// reflect the new generation.
func handlePassphraseSign(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	u, ok := identifyCallerUser(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "passphrase/sign: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		PWH        string `json:"pwh"`
		PDPKA5KID  string `json:"pdpka5_kid"`
		Sig        string `json:"sig"`
		SigningKID string `json:"signing_kid"`
	}
	_ = json.Unmarshal(body, &payload)
	gen, err := verifyUpdatePassphraseProof(u, payload.Sig, payload.SigningKID, payload.PWH, payload.PDPKA5KID)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCKeyBadSig, "KEY_BAD_SIG", "passphrase/sign: "+err.Error()), nil)
		return
	}
	// Same credential swap as passphrase/replace: the proof stands in for
	// the old passphrase (the user forgot it but still holds a device).
	u.PWHash = payload.PWH
	u.PDPKA5KID = strings.TrimSpace(payload.PDPKA5KID)
	u.PassphraseVerifier = ""
	u.RandomPw = false
	_ = store.SetPassphraseGeneration(u.Username, gen)
	sessions.RevokeByUIDExcept(u.UID, r.Header.Get("X-Keybase-Session"))
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// verifyUpdatePassphraseProof checks the forced passphrase update's proof
// (engine/passphrase_change.go forceUpdatePassphrase,
// libkb/kbsig.go UpdatePassphraseProof): a NaCl signature by one of u's
// active signing keys over an update_passphrase_hash statement for u that
// names exactly the posted pwh and pdpka5_kid and a generation above the
// current one (so an old proof can't be replayed). Returns that generation.
func verifyUpdatePassphraseProof(u *User, sig, signingKID, pwh, pdpka5KID string) (int, error) {
	if sig == "" || pwh == "" || pdpka5KID == "" {
		return 0, fmt.Errorf("sig, pwh and pdpka5_kid are required")
	}
	if signingKID == "" || !slicesContains(userSigningKIDs(u), signingKID) {
		return 0, fmt.Errorf("signing_kid is not an active key of %s", u.Username)
	}
	nk, signed, _, err := kbcrypto.NaclVerifyAndExtract(sig)
	if err != nil || nk == nil || nk.GetKID().String() != signingKID {
		return 0, fmt.Errorf("signature does not verify under signing_kid")
	}
	var p struct {
		Body struct {
			Type string `json:"type"`
			Key  struct {
				UID string `json:"uid"`
			} `json:"key"`
			Update struct {
				Hash      string `json:"hash"`
				PDPKA5KID string `json:"pdpka5_kid"`
				Gen       int    `json:"passphrase_generation"`
			} `json:"update_passphrase_hash"`
		} `json:"body"`
	}
	if json.Unmarshal(signed, &p) != nil || p.Body.Type != "update_passphrase_hash" {
		return 0, fmt.Errorf("not an update_passphrase_hash statement")
	}
	if !strings.EqualFold(p.Body.Key.UID, u.UID) {
		return 0, fmt.Errorf("statement is for another user")
	}
	if p.Body.Update.Hash != pwh || p.Body.Update.PDPKA5KID != strings.TrimSpace(pdpka5KID) {
		return 0, fmt.Errorf("statement does not match the posted pwh and pdpka5_kid")
	}
	if p.Body.Update.Gen <= u.PPGeneration {
		return 0, fmt.Errorf("passphrase generation %d is not newer than %d", p.Body.Update.Gen, u.PPGeneration)
	}
	return p.Body.Update.Gen, nil
}

// handlePassphraseReplace serves POST passphrase/replace
// (engine/passphrase_change.go:286). The daemon posts the new pwh
// (scrypt of new passphrase) + the signed update. Emulator: accept
// and update the stored PWHash if supplied; this lets the next
// /login flow accept the new password AND flips the user's
// RandomPw bit to false so /user/has_random_pw flips from
// random_pw:true (the "no real passphrase set" path that signup
// without pwh AND bot signups both land on) → random_pw:false.
// Upstream's PassphraseChange is the ONE write-side endpoint that
// transitions a user out of the random_pw state; mirroring that
// here closes the POST → /user/has_random_pw read-back loop.
func handlePassphraseReplace(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "passphrase/replace: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		PWH           string `json:"pwh"`
		PDPKA5KID     string `json:"pdpka5_kid"`
		OldPDPKA4     string `json:"old_pdpka4"`
		OldPDPKA5     string `json:"old_pdpka5"`
		OldPassphrase string `json:"old_passphrase"`
		NewPassphrase string `json:"new_passphrase"`
	}
	_ = json.Unmarshal(body, &payload)
	u, ok := store.ByUsername(username)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "passphrase/replace: user gone"), nil)
		return
	}
	// Verify the OLD passphrase before replacing it. The daemon's standard
	// update (engine/passphrase_change.go::runStandardUpdate) always posts
	// old_pdpka4/5, signatures over a login_session from me.json?
	// make_login_session; a website (simplified-signup) account proves it
	// with old_passphrase against its server-side verifier. A user who holds
	// any passphrase credential must supply a valid proof: a session or NIST
	// alone is not enough to take over the passphrase. A mismatch is the real
	// BAD_LOGIN_PASSWORD (204, "bad passphrase") envelope.
	_ = r.ParseForm()
	if payload.OldPDPKA4 != "" {
		r.Form.Set("pdpka4", payload.OldPDPKA4)
	}
	if payload.OldPDPKA5 != "" {
		r.Form.Set("pdpka5", payload.OldPDPKA5)
	}
	attempted, valid := verifyPDPKA(r, u, sessions)
	if !attempted && u.PassphraseVerifier != "" && payload.OldPassphrase != "" {
		attempted, valid = true, checkPassphraseVerifier(u.PassphraseVerifier, payload.OldPassphrase)
	}
	if (attempted && !valid) || (!attempted && hasPassphraseCredential(u)) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadLoginPassword, "BAD_LOGIN_PASSWORD", "bad passphrase"), nil)
		return
	}
	if payload.PWH == "" && payload.NewPassphrase != "" {
		// Website (simplified-shape) account: it has no client-side scrypt,
		// so the new passphrase becomes a fresh server-side verifier, as at
		// its signup, and replaces any pwh/PDPKA5 credential.
		if len(payload.NewPassphrase) < 8 {
			writeEnvelope(w, http.StatusOK, statusErr(SCInputError, "BAD_SIGNUP_PASSPHRASE",
				"new passphrase must be at least 8 characters"), nil)
			return
		}
		v, err := newPassphraseVerifier(payload.NewPassphrase)
		if err != nil {
			writeEnvelope(w, http.StatusOK, statusErr(SCGeneric, "GENERIC", err.Error()), nil)
			return
		}
		u.PWHash, u.PDPKA5KID, u.PassphraseVerifier, u.RandomPw = "", "", v, false
		_ = store.SetPassphraseGeneration(u.Username, u.PPGeneration+1)
		sessions.RevokeByUIDExcept(u.UID, r.Header.Get("X-Keybase-Session"))
	}
	if payload.PWH != "" {
		// Replace every passphrase credential: the new pwh, the new PDPKA5
		// key (so the old passphrase's pdpka5 stops logging in), and drop the
		// old server-side verifier. The salt stays: the daemon derived the
		// new pwh and pdpka5 key from the current salt.
		u.PWHash = payload.PWH
		u.PDPKA5KID = strings.TrimSpace(payload.PDPKA5KID)
		u.PassphraseVerifier = ""
		u.RandomPw = false
		_ = store.SetPassphraseGeneration(u.Username, u.PPGeneration+1)
		// Log out every other session; the caller's own session (if it used
		// one rather than a NIST) stays valid.
		sessions.RevokeByUIDExcept(u.UID, r.Header.Get("X-Keybase-Session"))
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKeyRevoke serves POST key/revoke (libkb/post.go:139). Daemon's
// DeletePrimary calls this during account-deletion. The flow walks the
// user's devices and revokes each by KID; for the emulator we mark the
// device record's Status to 1 (revoked, matches upstream
// keybase1.DeviceStatusDefunct=1).
//
// Args (POST form): {revoke_primary, revocation_type, kid?} — we accept
// any combination and silently advance.
func handleKeyRevoke(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "key/revoke: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	kid := r.FormValue("kid")
	if u, ok := store.ByUsername(username); ok && kid != "" {
		for _, dev := range u.Devices {
			if dev.SigningKID == kid || dev.EncryptKID == kid {
				dev.Status = 1
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKbfsBumpRekey serves POST kbfs/bump_rekey
// (systests/rekey_test.go:342). Real server forces an immediate rekey
// scan + nudges all relevant TLFs to send key request. Emulator
// accept-and-discard — KBFS rekey loop isn't modeled.
func handleKbfsBumpRekey(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/bump_rekey: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleInvitationRequest serves POST invitation_request
// (libkb/post.go:125). Real server emails an invitation. Emulator
// accept-and-discard.
func handleInvitationRequest(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		// invitation_request is REQUIRED-session in current upstream but the
		// daemon may invoke it without one in some flows; permit either.
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleInvitationBypassRequest serves GET invitation_bypass_request
// (libkb/post.go:253). Returns a deterministic invitation_id used by
// the signup flow when no real invite is required. Auth: NONE.
func handleInvitationBypassRequest(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"invitation_id": "emulator-bypass-invitation",
	})
}

// handleInvitationCheck serves GET invitation/check?invitation_id=<id>
// (libkb/post.go:241). Real server validates the code; emulator accepts
// any code as valid.
func handleInvitationCheck(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	if r.URL.Query().Get("invitation_id") == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "invitation/check: missing invitation_id"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleImageUsernamePicLookups serves GET
// /image/username_pic_lookups?usernames=<csv>&formats=<csv> —
// the daemon's avatars.SimpleSource.LoadUsers
// (avatars/simple.go:77) hits this to resolve per-username avatar
// URLs. Response shape:
//
//	{pictures: [{<format>: <url>, ...}]}
//
// One pictures[] entry per input username, in order. Each entry
// is a map from AvatarFormat ("square_192", "square_360", etc.)
// to URL. A user with no avatar gets an empty map at that index;
// the daemon's makeRes preserves the order so an empty entry at
// index i still pairs to the i-th input username.
//
// Pairs with POST /profile-edit-avatar which writes
// User.AvatarURL. Without registration both ends of the round
// trip were dormant — the POST stored the URL but no GET
// surfaced it back to the daemon's avatar cache.
//
// Auth: NONE (SessionType=OPTIONAL upstream — the avatar loader
// runs before any session in some flows).
func handleImageUsernamePicLookups(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	usernames := splitCSV(r.URL.Query().Get("usernames"))
	formats := splitCSV(r.URL.Query().Get("formats"))
	pictures := make([]map[string]string, 0, len(usernames))
	for _, name := range usernames {
		rec := map[string]string{}
		if u, ok := store.ByUsername(name); ok && u.AvatarURL != "" {
			// The emulator doesn't run image-resize pipelines, so we
			// emit the same URL for every requested format. Real Keybase
			// would resize server-side and return distinct per-format
			// URLs; the daemon's makeRes only checks presence + key.
			for _, f := range formats {
				rec[f] = u.AvatarURL
			}
		}
		pictures = append(pictures, rec)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"pictures": pictures,
	})
}

// handleImageTeamAvatarLookups serves GET
// /image/team_avatar_lookups?team_names=<csv>&formats=<csv> — the
// daemon's avatars.SimpleSource.LoadTeams (avatars/simple.go:89)
// equivalent for teams. The emulator doesn't model team avatars
// (no separate Team.AvatarURL field), so we emit empty maps per
// requested team. The order-preserved empty entries still satisfy
// the daemon's makeRes len() check.
//
// Auth: NONE.
func handleImageTeamAvatarLookups(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	teamNames := splitCSV(r.URL.Query().Get("team_names"))
	pictures := make([]map[string]string, 0, len(teamNames))
	for range teamNames {
		pictures = append(pictures, map[string]string{})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"pictures": pictures,
	})
}

// handleImageSetPreference serves POST image/set_preference
// (engine/user_config.go:73). Daemon posts {key: value} pairs to
// store image-quality preferences (avatar size, etc). Emulator
// accept-and-discard — the preferences are client-side only in real
// use; the post is just a "sync to other devices" mechanism.
func handleImageSetPreference(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "image/set_preference: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleAccountEmailUpdateSigned serves POST account/email_update_signed
// (engine/email_change.go:88). Daemon posts a signed email-change
// statement (sig + signing_kid + new email). Emulator accepts the
// signature without validation and replaces the primary email if
// supplied.
//
// Note: this is the legacy email-change path; new code uses the
// email/* CRUD endpoints introduced earlier in this file. We support
// both because the daemon picks one based on server feature flags.
func handleAccountEmailUpdateSigned(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "account/email_update_signed: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	newEmail := r.FormValue("email")
	if newEmail != "" {
		_ = store.AddEmail(username, newEmail, 0 /* private */)
		_ = store.SetPrimaryEmail(username, newEmail)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleTeambotKeyNeeded serves POST teambot/key_needed
// (teambot/notify.go:21). Fire-and-forget notification: the daemon
// tells the server "I need a teambot key for {team, app, generation};
// please prompt the bot owner." We have no bots so just accept-and-
// discard.
func handleTeambotKeyNeeded(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "teambot/key_needed: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserUsernameAvailable serves GET user/username_available?username=X.
// Daemon's SignupHandler.CheckUsernameAvailable (service/signup.go:33)
// hits this to validate a proposed signup name. Response shape:
// {available: bool, reason: string}. The daemon turns reasons into
// status codes client-side, so the server only needs to classify:
//
//	"invalid"      → fails validSignupUsername charset/length
//	"user"         → an existing UserStore user holds it
//	available=true → otherwise
//
// We don't model the "reserved", "user_deleted", or "team" cases —
// the emulator has no reservation list, no soft-deleted users, and
// teams live in their own namespace.
//
// Auth: NONE (APISessionTypeNONE).
func handleUserUsernameAvailable(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	username := r.URL.Query().Get("username")
	if username == "" {
		username = r.FormValue("username")
	}
	if !validSignupUsername(username) {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"available": false,
			"reason":    "invalid",
		})
		return
	}
	if _, taken := store.ByUsername(username); taken {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"available": false,
			"reason":    "user",
		})
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"available": true,
		"reason":    "",
	})
}

// autoresetEntry tracks one user's position in the account-reset
// pipeline. Real Keybase walks users through three phases
// (START → VERIFIED → READY) with timed delays in between; the
// daemon's engine/account_reset.go consumes EventType + EventTime
// + DelaySecs to drive the UI prompts.
//
// Emulator behavior: autoreset/enter places the user in START with
// a zero delay (so ReadyTime() is "now") — enough for the daemon to
// see a non-nil ResetID and proceed. autoreset/cancel clears the
// entry. autoreset/status reports the current state.
type autoresetEntry struct {
	ResetID   string
	EventTime string // RFC3339
	DelaySecs int
	EventType int // 0=NONE, 1=START, 2=VERIFIED, 3=READY (libkb.AutoresetEvent*)
	HasWallet bool
}

type autoresetStore struct {
	mu      sync.RWMutex
	entries map[string]*autoresetEntry // username → entry
}

func newAutoresetStore() *autoresetStore {
	return &autoresetStore{entries: map[string]*autoresetEntry{}}
}

func (a *autoresetStore) get(username string) (autoresetEntry, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	e, ok := a.entries[username]
	if !ok {
		return autoresetEntry{}, false
	}
	return *e, true
}

func (a *autoresetStore) enter(username string) autoresetEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	e := &autoresetEntry{
		ResetID:   hex.EncodeToString(buf),
		EventTime: time.Now().UTC().Format(time.RFC3339),
		DelaySecs: 0,
		EventType: autoresetEventStart,
		HasWallet: false,
	}
	a.entries[username] = e
	return *e
}

func (a *autoresetStore) cancel(username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.entries, username)
}

const (
	autoresetEventNone     = 0
	autoresetEventStart    = 1
	autoresetEventVerified = 2
	autoresetEventReady    = 3
)

var autoreset = newAutoresetStore()

// handleAutoresetEnter serves POST autoreset/enter
// (engine/account_reset.go:148). Args: username, self.
//
// Auth: OPTIONAL — daemon will sometimes call without a session if
// passphrase load failed; we honor either form. If a session is
// present we override the form `username` with the authenticated
// username (you can't enter a reset pipeline for someone else).
func handleAutoresetEnter(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	_ = r.ParseForm()
	username := r.FormValue("username")
	if sessUser, ok := identifyCaller(r, store, sessions); ok {
		username = sessUser
	}
	if username == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "autoreset/enter: missing username"), nil)
		return
	}
	if _, ok := store.ByUsername(username); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "autoreset/enter: unknown user "+username), nil)
		return
	}
	entry := autoreset.enter(username)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"reset_id":   entry.ResetID,
		"event_time": entry.EventTime,
		"delay_secs": entry.DelaySecs,
		"event_type": entry.EventType,
		"has_wallet": entry.HasWallet,
	})
}

// handleAutoresetStatus serves GET autoreset/status
// (engine/account_reset.go:223). Response is
// {reset_id, event_time, delay_secs, event_type, has_wallet} — same
// shape as accountResetStatusResponse in the daemon. When there's no
// pipeline entry we return reset_id=null so the daemon sees the
// "no pending reset" path.
//
// Auth: REQUIRED.
func handleAutoresetStatus(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "autoreset/status: unauthenticated"), nil)
		return
	}
	entry, present := autoreset.get(username)
	if !present {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"reset_id":   nil,
			"event_time": "",
			"delay_secs": 0,
			"event_type": autoresetEventNone,
			"has_wallet": false,
		})
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"reset_id":   entry.ResetID,
		"event_time": entry.EventTime,
		"delay_secs": entry.DelaySecs,
		"event_type": entry.EventType,
		"has_wallet": entry.HasWallet,
	})
}

// handleAutoresetCancel serves POST autoreset/cancel
// (libkb/reset_delete.go:9). Args: src (free-form string like "app"
// for telemetry). Removes the user's pending reset entry.
//
// Auth: REQUIRED.
func handleAutoresetCancel(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "autoreset/cancel: unauthenticated"), nil)
		return
	}
	autoreset.cancel(username)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserKeys serves GET user/keys?uid=<uid>&load_deleted=<bool>.
// Daemon's auth.userKeyAPI.GetUser (auth/user_keys_api.go:65) calls
// it to populate {username, public_keys: {sibkeys, subkeys}, deleted}
// for an arbitrary uid — used by the chat key-loader to map uids to
// signing/encryption keys without round-tripping the full sigchain.
//
// We project each ACTIVE device into the public-key shape: signing
// KIDs go to sibkeys (the keys that sign sigchain links — upstream
// calls them "sibling keys"), encryption KIDs go to subkeys (the
// per-device DH keys used for box encryption). Devices with
// Status != 0 (revoked, per keybase1.DeviceStatusActive=0) are
// filtered out so a /key/revoke POST is actually observable here —
// the daemon's chat box-recipient logic uses the sibkeys/subkeys
// arrays to pick whom to box for, and including a revoked device's
// KID would result in messages boxed for a key the device no
// longer has access to.
//
// Auth: NONE.
func handleUserKeys(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	uid := r.URL.Query().Get("uid")
	if uid == "" {
		uid = r.FormValue("uid")
	}
	if uid == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/keys: missing uid"), nil)
		return
	}
	u, ok := store.ByUID(uid)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "user/keys: no such uid "+uid), nil)
		return
	}
	sibkeys := make([]string, 0, len(u.Devices))
	subkeys := make([]string, 0, len(u.Devices))
	for _, d := range u.Devices {
		if d.Status != 0 {
			// Revoked / deleted — keybase1.DeviceStatusDefunct=1. Daemon's
			// chat recipient picker reads the active arrays, so excluding
			// the revoked KIDs keeps messages from being boxed for a key
			// the device no longer holds.
			continue
		}
		if d.SigningKID != "" {
			sibkeys = append(sibkeys, d.SigningKID)
		}
		if d.EncryptKID != "" {
			subkeys = append(subkeys, d.EncryptKID)
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"username": u.Username,
		"public_keys": map[string]interface{}{
			"sibkeys": sibkeys,
			"subkeys": subkeys,
		},
		"deleted": false,
	})
}

// userBlockEntry mirrors keybase1.UserBlock plus a follow-block flag.
// Real Keybase tracks chat-block and follow-block independently per
// (blocker, blocked) pair; either flag false means the corresponding
// channel is not blocked.
type userBlockEntry struct {
	BlockedUID  string
	ChatBlock   bool
	FollowBlock bool
	CTime       int64 // unix seconds when first set
	MTime       int64 // unix seconds of last update
}

// userBlockStore tracks per-user blocks. Real Keybase persists these
// server-side because blocks survive client reinstalls; in the
// emulator we hold them in memory, which is enough to satisfy the
// daemon's write→read round trips during a single test run.
type userBlockStore struct {
	mu sync.RWMutex
	// blocks[blockerUsername][blockedUID] = entry
	blocks map[string]map[string]*userBlockEntry
}

func newUserBlockStore() *userBlockStore {
	return &userBlockStore{blocks: map[string]map[string]*userBlockEntry{}}
}

// get returns the block entry for (blocker, blockedUID) or nil if
// there's no entry (or either input is empty). Used by handleUserCard
// to surface user_blocks.chat / user_blocks.follow / blocked when
// the caller has the queried user blocked.
func (s *userBlockStore) get(blocker, blockedUID string) *userBlockEntry {
	if blocker == "" || blockedUID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.blocks[blocker]
	if m == nil {
		return nil
	}
	if e, ok := m[blockedUID]; ok {
		cp := *e
		return &cp
	}
	return nil
}

func (s *userBlockStore) ensure(blocker string) map[string]*userBlockEntry {
	m, ok := s.blocks[blocker]
	if !ok {
		m = map[string]*userBlockEntry{}
		s.blocks[blocker] = m
	}
	return m
}

// set toggles a single chat-block + follow-block pair for blocker→
// blockedUID. unblock=true clears the entry entirely (matches the
// upstream daemon's idempotent "unblock means remove" semantics).
func (s *userBlockStore) set(blocker, blockedUID string, unblock bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.ensure(blocker)
	if unblock {
		delete(m, blockedUID)
		return
	}
	now := time.Now().Unix()
	if e, ok := m[blockedUID]; ok {
		e.MTime = now
		e.ChatBlock = true
		return
	}
	m[blockedUID] = &userBlockEntry{
		BlockedUID: blockedUID,
		ChatBlock:  true,
		CTime:      now,
		MTime:      now,
	}
}

// setBulk applies a /user/set_blocks payload — each entry may set
// chat-block and/or follow-block independently. nil pointer leaves
// the corresponding flag untouched (the upstream `chat`/`follow`
// fields are *bool, omitempty).
func (s *userBlockStore) setBulk(blocker, blockedUID string, chat, follow *bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.ensure(blocker)
	now := time.Now().Unix()
	e, ok := m[blockedUID]
	if !ok {
		e = &userBlockEntry{BlockedUID: blockedUID, CTime: now}
		m[blockedUID] = e
	}
	if chat != nil {
		e.ChatBlock = *chat
	}
	if follow != nil {
		e.FollowBlock = *follow
	}
	e.MTime = now
}

// list returns every block entry the given blocker has recorded, sorted
// by ctime (oldest first) for deterministic test output.
func (s *userBlockStore) list(blocker string) []*userBlockEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.blocks[blocker]
	out := make([]*userBlockEntry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CTime == out[j].CTime {
			return out[i].BlockedUID < out[j].BlockedUID
		}
		return out[i].CTime < out[j].CTime
	})
	return out
}

var userBlocks = newUserBlockStore()

// handleUserBlock serves POST user/block. Args: block_uid (the UID
// to block), unblock (bool — true means clear the existing block).
// Daemon's service/user.go:714 hits this for the chat-block toggle
// surfaced in the desktop UI.
//
// Auth: REQUIRED.
func handleUserBlock(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	blocker, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/block: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	blockedUID := r.FormValue("block_uid")
	if blockedUID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/block: missing block_uid"), nil)
		return
	}
	unblockStr := r.FormValue("unblock")
	unblock := unblockStr == "true" || unblockStr == "1"
	userBlocks.set(blocker, blockedUID, unblock)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserSetBlocks serves POST user/set_blocks (JSON payload).
// Body: {blocks: [{block_uid, chat?, follow?} ...]}. Daemon's
// UserBlocksSet engine (engine/user_blocks_set.go:74) bulk-applies
// chat + follow blocks; the response is a bare OK envelope.
//
// Auth: REQUIRED.
func handleUserSetBlocks(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	blocker, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/set_blocks: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/set_blocks: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		Blocks []struct {
			BlockUID string `json:"block_uid"`
			Chat     *bool  `json:"chat,omitempty"`
			Follow   *bool  `json:"follow,omitempty"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/set_blocks: bad JSON: "+err.Error()), nil)
		return
	}
	for _, b := range payload.Blocks {
		if b.BlockUID == "" {
			continue
		}
		userBlocks.setBulk(blocker, b.BlockUID, b.Chat, b.Follow)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// phoneNumberEntry is one row in the per-user phone-number table.
// Mirrors keybase1.UserPhoneNumber's wire fields enough that the
// daemon's GetPhoneNumbers decode succeeds round-trip.
type phoneNumberEntry struct {
	PhoneNumber string `json:"phone_number"`
	Verified    bool   `json:"verified"`
	Superseded  bool   `json:"superseded"`
	Visibility  int    `json:"visibility"` // 0=private, 1=public
	CTime       int64  `json:"ctime"`
}

// phoneNumberStore holds per-user phone-number lists. Real Keybase
// runs a verification SMS+code round trip; the emulator skips the
// SMS half and accepts any code as valid (the daemon doesn't replay
// the code, just posts it).
type phoneNumberStore struct {
	mu      sync.RWMutex
	entries map[string][]*phoneNumberEntry // username → list
}

func newPhoneNumberStore() *phoneNumberStore {
	return &phoneNumberStore{entries: map[string][]*phoneNumberEntry{}}
}

func (s *phoneNumberStore) list(username string) []*phoneNumberEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.entries[username]
	out := make([]*phoneNumberEntry, len(src))
	for i, e := range src {
		c := *e
		out[i] = &c
	}
	return out
}

// add inserts a new phone number for the user (unverified, private).
// Idempotent: if the number already exists we leave it alone.
func (s *phoneNumberStore) add(username, number string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries[username] {
		if e.PhoneNumber == number {
			return
		}
	}
	s.entries[username] = append(s.entries[username], &phoneNumberEntry{
		PhoneNumber: number,
		Visibility:  0,
		CTime:       time.Now().Unix(),
	})
}

// delete removes a phone number from the user's list. Returns true
// when an entry was removed, false if the number wasn't present (the
// daemon doesn't distinguish in its error path so callers can ignore).
func (s *phoneNumberStore) delete(username, number string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.entries[username]
	for i, e := range list {
		if e.PhoneNumber == number {
			s.entries[username] = append(list[:i], list[i+1:]...)
			return true
		}
	}
	return false
}

// verify marks an existing phone number as verified. No-op if the
// number isn't in the user's list — matches the upstream behavior
// where the API rejects unknown numbers but the rejection isn't
// load-bearing for our test users.
func (s *phoneNumberStore) verify(username, number string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries[username] {
		if e.PhoneNumber == number {
			e.Verified = true
			return
		}
	}
}

// findByNumber returns the first username whose phone-number list
// contains the given number. "" if no user has it. Used by
// contacts/lookup to resolve phone-based contact entries to Keybase
// users. Iterates over every user's list — adequate for our test-
// scale store (single-digit users per run).
func (s *phoneNumberStore) findByNumber(number string) string {
	if number == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for username, list := range s.entries {
		for _, e := range list {
			if e.PhoneNumber == number {
				return username
			}
		}
	}
	return ""
}

// setVisibility updates the visibility for one number (or all when
// number=="" and all=true). visibility is keybase1.IdentityVisibility:
// 0=PRIVATE, 1=PUBLIC.
func (s *phoneNumberStore) setVisibility(username, number string, visibility int, all bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries[username] {
		if all || e.PhoneNumber == number {
			e.Visibility = visibility
		}
	}
}

var phoneNumbers = newPhoneNumberStore()

// handleUserPhoneNumberVerify serves POST user/phone_number_verify
// (phonenumbers/user.go:51). JSON body: {phone_number,
// verification_code}. The emulator accepts any code — we don't model
// the SMS send/receive — and marks the number as verified.
//
// Auth: REQUIRED.
func handleUserPhoneNumberVerify(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/phone_number_verify: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_verify: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		PhoneNumber      string `json:"phone_number"`
		VerificationCode string `json:"verification_code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_verify: bad JSON: "+err.Error()), nil)
		return
	}
	if payload.PhoneNumber == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_verify: missing phone_number"), nil)
		return
	}
	// Auto-add unknown numbers so the verify path is idempotent against
	// our seeded users that never went through /user/phone_numbers POST.
	phoneNumbers.add(username, payload.PhoneNumber)
	phoneNumbers.verify(username, payload.PhoneNumber)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleUserPhoneNumberVisibility serves POST user/phone_number_visibility
// (phonenumbers/user.go:113 + :135). JSON body either
// {phone_number, visibility} (single-number form) or
// {visibility, all:true} (apply-to-all form).
//
// Auth: REQUIRED.
func handleUserPhoneNumberVisibility(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "user/phone_number_visibility: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_visibility: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		PhoneNumber string `json:"phone_number"`
		Visibility  int    `json:"visibility"`
		All         bool   `json:"all"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_visibility: bad JSON: "+err.Error()), nil)
		return
	}
	if !payload.All && payload.PhoneNumber == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "user/phone_number_visibility: missing phone_number"), nil)
		return
	}
	phoneNumbers.setVisibility(username, payload.PhoneNumber, payload.Visibility, payload.All)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleSelfCheck serves POST selfcheck (libkb/logout.go:140). The
// daemon calls this on startup to ask the server "should this device
// log itself out?" — typically used when an admin has revoked the
// device server-side and the client needs to clean up local secrets.
// Daemon POSTs {uid, device_id}; we resolve the (uid, device_id)
// pair against UserStore and answer logout:true when the device's
// Status != 0 (revoked / defunct — see libkb/constants.go's
// DeviceStatus enum). All other states (active device, unknown
// uid, unknown device_id under a known uid) → logout:false. The
// upstream daemon's LogoutSelfCheck consumes the bool: true ⇒
// LogoutKillSecrets (full local-secrets wipe), false ⇒ no-op.
//
// Closes the key/revoke → selfcheck round trip — Step 472 wired
// the Device.Status flip; this projects that flip onto the
// startup-handshake decision so a revoked device actually nukes
// its own secrets rather than continuing to operate against a
// chain that no longer trusts it.
//
// Auth: REQUIRED.
func handleSelfCheck(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "selfcheck: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	uid := r.FormValue("uid")
	deviceID := r.FormValue("device_id")
	logout := false
	if uid != "" && deviceID != "" {
		if u, ok := store.ByUID(uid); ok {
			for _, dev := range u.Devices {
				if dev.DeviceID == deviceID && dev.Status != 0 {
					logout = true
					break
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"logout": logout,
	})
}

// kbfsGitRepo mirrors upstream's git.ServerResponseRepo wire shape
// (client/go/git/get.go:18). Encrypted_metadata + nonce are stored
// verbatim — the daemon does the actual unboxing client-side using
// the team's PerTeamKey, so the server needs no key material.
type kbfsGitRepo struct {
	TeamID                string `json:"team_id"`
	RepoID                string `json:"repo_id"`
	CTime                 string `json:"ctime"`
	MTime                 string `json:"mtime"`
	EncryptedMetadata     string `json:"encrypted_metadata"`
	EncryptionVersion     int    `json:"encryption_version"`
	Nonce                 string `json:"nonce"`
	KeyGeneration         int    `json:"key_generation"`
	LastModifyingUID      string `json:"last_writer_uid"`
	LastModifyingDeviceID string `json:"last_writer_device_id"`
	ChatConvID            string `json:"chat_conv_id"`
	ChatDisabled          bool   `json:"chat_disabled"`
	IsImplicit            bool   `json:"is_implicit"`
	Role                  int    `json:"role"`
}

// kbfsGitStore holds per-team git repo metadata. Real Keybase
// persists this server-side (it's how `keybase git list` shows
// repos created on other devices); the emulator's in-memory map
// is enough to round-trip a single test run's put → get → settings
// → delete sequence.
//
// Keyed by (team_id, repo_id) so a team can host multiple repos and
// a get-by-team_id filter still scans efficiently. No `repos[teamID]
// == nil` sentinel — absent team means absent map, returned as the
// empty list.
type kbfsGitStore struct {
	mu    sync.RWMutex
	repos map[string]map[string]*kbfsGitRepo // teamID → repoID → repo
}

func newKBFSGitStore() *kbfsGitStore {
	return &kbfsGitStore{repos: map[string]map[string]*kbfsGitRepo{}}
}

func (s *kbfsGitStore) put(teamID, repoID, encryptedMetadata, nonce string,
	keyGen int, writerUID, writerDeviceID string,
) *kbfsGitRepo {
	s.mu.Lock()
	defer s.mu.Unlock()
	team, ok := s.repos[teamID]
	if !ok {
		team = map[string]*kbfsGitRepo{}
		s.repos[teamID] = team
	}
	now := time.Now().UTC().Format(time.RFC3339)
	r, ok := team[repoID]
	if !ok {
		r = &kbfsGitRepo{
			TeamID:            teamID,
			RepoID:            repoID,
			CTime:             now,
			EncryptionVersion: 1,
			Role:              4, // keybase1.TeamRole_WRITER
		}
		team[repoID] = r
	}
	r.MTime = now
	r.EncryptedMetadata = encryptedMetadata
	r.Nonce = nonce
	r.KeyGeneration = keyGen
	r.LastModifyingUID = writerUID
	r.LastModifyingDeviceID = writerDeviceID
	return r
}

// list returns every repo across all teams (teamID=="") or just the
// repos for one team. Output is a copy so callers can iterate
// without holding the lock.
func (s *kbfsGitStore) list(teamID string) []*kbfsGitRepo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*kbfsGitRepo{}
	if teamID != "" {
		for _, r := range s.repos[teamID] {
			c := *r
			out = append(out, &c)
		}
		return out
	}
	for _, team := range s.repos {
		for _, r := range team {
			c := *r
			out = append(out, &c)
		}
	}
	return out
}

func (s *kbfsGitStore) get(teamID, repoID string) (*kbfsGitRepo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	team, ok := s.repos[teamID]
	if !ok {
		return nil, false
	}
	r, ok := team[repoID]
	if !ok {
		return nil, false
	}
	c := *r
	return &c, true
}

func (s *kbfsGitStore) del(teamID, repoID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	team, ok := s.repos[teamID]
	if !ok {
		return false
	}
	if _, ok := team[repoID]; !ok {
		return false
	}
	delete(team, repoID)
	return true
}

func (s *kbfsGitStore) setSettings(teamID, repoID, chatConvID string, chatDisabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	team, ok := s.repos[teamID]
	if !ok {
		return false
	}
	r, ok := team[repoID]
	if !ok {
		return false
	}
	r.ChatConvID = chatConvID
	r.ChatDisabled = chatDisabled
	return true
}

var kbfsGit = newKBFSGitStore()

// handleKBFSGitTeamPut serves POST kbfs/git/team/put
// (client/go/git/put.go:47). The daemon hits this when the user
// creates or pushes to a team git repo — it encrypts the repo
// metadata (name, settings) client-side and posts the ciphertext +
// nonce here. We store every field verbatim so subsequent get
// rounds yield byte-identical encrypted_metadata for the daemon
// to unbox.
//
// Auth: REQUIRED.
func handleKBFSGitTeamPut(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/git/team/put: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("team_id")
	repoID := r.FormValue("repo_id")
	if teamID == "" || repoID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/git/team/put: missing team_id or repo_id"), nil)
		return
	}
	keyGen := 1
	if g := r.FormValue("key_generation"); g != "" {
		fmt.Sscanf(g, "%d", &keyGen)
	}
	writerUID := r.FormValue("uid")
	writerDeviceID := r.FormValue("device_id")
	if writerUID == "" {
		if u, ok := store.ByUsername(username); ok {
			writerUID = u.UID
		}
	}
	kbfsGit.put(teamID, repoID,
		r.FormValue("encrypted_metadata"),
		r.FormValue("nonce"),
		keyGen, writerUID, writerDeviceID)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKBFSGitTeamGet serves GET kbfs/git/team/get
// (client/go/git/get.go:126). Lists every team git repo for the
// caller. Optional team_id query parameter filters to a single
// team. Response: `{repos: [<kbfsGitRepo>, ...]}`.
//
// Auth: REQUIRED.
func handleKBFSGitTeamGet(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/git/team/get: unauthenticated"), nil)
		return
	}
	teamID := r.URL.Query().Get("team_id")
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"repos": kbfsGit.list(teamID),
	})
}

// handleKBFSGitTeamDelete serves POST kbfs/git/team/delete
// (client/go/git/delete.go:41). Removes one repo's metadata; the
// daemon's `keybase git delete <repo>` triggers it. Returns OK
// envelope regardless of whether the repo existed — matching the
// upstream daemon's idempotent delete semantics.
//
// Auth: REQUIRED.
func handleKBFSGitTeamDelete(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/git/team/delete: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("team_id")
	repoID := r.FormValue("repo_id")
	if teamID == "" || repoID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/git/team/delete: missing team_id or repo_id"), nil)
		return
	}
	kbfsGit.del(teamID, repoID)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKBFSGitTeamSettings serves both GET and POST on
// kbfs/git/team/settings (client/go/git/settings.go:80, 128). The
// daemon GETs to read the chat_disabled + chat_conv_id pair and
// POSTs to update them. We return the canonical fields the daemon's
// SettingsResponse expects (chat_conv_id + chat_disabled).
//
// Auth: REQUIRED.
func handleKBFSGitTeamSettings(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/git/team/settings: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	teamID := r.FormValue("team_id")
	repoID := r.FormValue("repo_id")
	if teamID == "" || repoID == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kbfs/git/team/settings: missing team_id or repo_id"), nil)
		return
	}
	switch r.Method {
	case http.MethodPost:
		chatDisabled := r.FormValue("chat_disabled") == "true" || r.FormValue("chat_disabled") == "1"
		chatConvID := r.FormValue("chat_conv_id")
		if !kbfsGit.setSettings(teamID, repoID, chatConvID, chatDisabled) {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCNotFound, "NOT_FOUND",
					"kbfs/git/team/settings: no such repo"), nil)
			return
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
	default:
		repo, ok := kbfsGit.get(teamID, repoID)
		if !ok {
			// Match upstream's "no settings yet" path: empty conv id
			// + chat enabled (the daemon converts an empty conv id
			// into "use #general" client-side).
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"chat_conv_id":  "",
				"chat_disabled": false,
			})
			return
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"chat_conv_id":  repo.ChatConvID,
			"chat_disabled": repo.ChatDisabled,
		})
	}
}

// handleDowngradeKey serves POST downgrade/key
// (libkb/downgrade_leases.go:55). Daemon's key revocation flow
// (engine/revoke.go) calls RequestDowngradeLeaseByKID to acquire a
// merkle-seqno-anchored lease before posting the revoke sigchain
// link. The lease is the production server's atomic-transition
// gate; the emulator doesn't model concurrency so we always grant
// at the current seqno (same approach as handleDowngradeTeam).
//
// Args: kids=<csv of KIDs>.
// Response per libkb.Lease: {merkle_seqno, downgrade_lease_id,
// hash_meta}. The daemon then calls FetchRootFromServerByMinSeqno
// against merkle/root (already wired).
//
// Auth: REQUIRED.
func handleDowngradeKey(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, merkle *MerkleSigner) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "downgrade/key requires POST"), nil)
		return
	}
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "downgrade/key: unauthenticated"), nil)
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

// handleDowngradeSig serves POST downgrade/sig
// (libkb/downgrade_leases.go:84). Sibling of downgrade/key — same
// lease shape, but the daemon asks by sig_id (the sigchain link
// being downgraded/cancelled) rather than KID. Used when revoking
// a previously-posted signature without revoking its underlying
// key — e.g. retracting a follow without nuking the user's signing
// key. The emulator response is identical to downgrade/key.
//
// Args: sig_ids=<csv of sig IDs>.
//
// Auth: REQUIRED.
func handleDowngradeSig(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, merkle *MerkleSigner) {
	if r.Method != http.MethodPost {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "downgrade/sig requires POST"), nil)
		return
	}
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "downgrade/sig: unauthenticated"), nil)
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

// handleAccountLocationSuggest serves GET account/location_suggest
// (service/account.go:282). Daemon hits this during phone-number
// add to pre-fill the country dropdown — a best-effort IP geolocation
// lookup. The daemon falls back to arg.DefaultCountry on:
//   - HTTP error (we don't trigger)
//   - country_code field absent (we don't trigger)
//   - country_code field == "-" (the "unknown" sentinel)
//
// We always return "-" so the daemon takes the DefaultCountry path
// — the emulator has no real IP geolocation, and any non-"-" value
// would lie to the daemon about its location.
//
// Auth: NONE.
func handleAccountLocationSuggest(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"country_code": "-",
	})
}

// inviteFriendsInitialQuota is the default number of friend-invite
// slots every user starts with. Real Keybase used to gate signups
// behind a per-user invite quota the user earned by engagement; we
// pick a small fixed number so the GET num_invites endpoint has a
// meaningful surface to round-trip against the POST.
const inviteFriendsInitialQuota = 5

// inviteFriendsInviteStore tracks per-user invite assertions plus
// the remaining invite count. Real Keybase sends an invite
// email/SMS server-side per assertion and decrements a per-user
// quota; the emulator has no outbound message channel but does
// model the quota so the daemon's invite-friends UI (which polls
// invite_friends/num_invites for the badge counter) sees the count
// actually drop after a POST.
type inviteFriendsInviteStore struct {
	mu         sync.RWMutex
	assertions map[string][]string // username → assertions ever invited
	used       map[string]int      // username → total assertions used (idempotent counter)
}

func newInviteFriendsInviteStore() *inviteFriendsInviteStore {
	return &inviteFriendsInviteStore{
		assertions: map[string][]string{},
		used:       map[string]int{},
	}
}

// record appends the assertions to the user's invite list and
// bumps the used-count. The wire response of invite_friends/invite
// stays a bare OK envelope (the daemon doesn't read fields back),
// so we don't return the new total here.
func (s *inviteFriendsInviteStore) record(username string, assertions []string) {
	if username == "" || len(assertions) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assertions[username] = append(s.assertions[username], assertions...)
	s.used[username] += len(assertions)
}

// remaining returns the number of invite slots the user has left.
// Floored at 0 so over-quota POSTs don't surface a negative count
// (real Keybase would reject before consuming).
func (s *inviteFriendsInviteStore) remaining(username string) int {
	if username == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rem := inviteFriendsInitialQuota - s.used[username]
	if rem < 0 {
		return 0
	}
	return rem
}

var inviteFriends = newInviteFriendsInviteStore()

// handleInviteFriendsInvite serves POST invite_friends/invite
// (service/invite_friends.go:95). JSON body: {assertions:
// [<email/phone assertion strings>...]}. Real keybase.io sends an
// invite per assertion; we record but don't deliver. The daemon
// reads no fields back, just an OK envelope.
//
// Auth: REQUIRED.
func handleInviteFriendsInvite(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "invite_friends/invite: unauthenticated"), nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "invite_friends/invite: read body: "+err.Error()), nil)
		return
	}
	var payload struct {
		Assertions []string `json:"assertions"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "invite_friends/invite: bad JSON: "+err.Error()), nil)
		return
	}
	inviteFriends.record(username, payload.Assertions)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// reportConversationStore holds abuse-report submissions. Real
// Keybase queues these for human review; the emulator stores the
// payload in memory for inspection (no read-back endpoint yet, but
// the store is the audit trail).
type reportConversationEntry struct {
	Reporter string `json:"reporter"`
	Reported string `json:"reported_username"`
	Reason   string `json:"reason"`
	Comment  string `json:"comment"`
	ConvID   string `json:"conv_id,omitempty"`
	CTime    int64  `json:"ctime"`
}

type reportConversationStore struct {
	mu      sync.RWMutex
	entries []*reportConversationEntry
}

func newReportConversationStore() *reportConversationStore {
	return &reportConversationStore{}
}

func (s *reportConversationStore) record(e *reportConversationEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
}

var reportConversations = newReportConversationStore()

// handleReportConversation serves POST report/conversation
// (service/user_report.go:71). Args: username (reported user),
// reason (enum-ish abuse reason), comment (free-text), conv_id
// (optional — chat conv if the report is conversation-scoped),
// plus transcript fields when IncludeTranscript=true. The daemon
// reads no fields back.
//
// Auth: REQUIRED.
func handleReportConversation(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	reporter, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "report/conversation: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	username := r.FormValue("username")
	if username == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "report/conversation: missing username"), nil)
		return
	}
	reportConversations.record(&reportConversationEntry{
		Reporter: reporter,
		Reported: username,
		Reason:   r.FormValue("reason"),
		Comment:  r.FormValue("comment"),
		ConvID:   r.FormValue("conv_id"),
		CTime:    time.Now().Unix(),
	})
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleProfileEdit serves POST profile-edit
// (engine/profile_edit.go:26). Bundled write — updates bio,
// full_name, and location atomically. Per-field endpoints
// (profile-edit-bio / -full-name / -location) already exist; this
// is the variant the daemon's ProfileEdit engine uses by default
// for the "save profile" desktop button.
//
// Args: bio, full_name, location (all strings; empty means
// "clear" upstream, but we treat empty as "leave alone" to match
// the per-field handlers' semantics).
//
// Auth: REQUIRED.
func handleProfileEdit(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "profile-edit: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	bio := r.FormValue("bio")
	fullName := r.FormValue("full_name")
	location := r.FormValue("location")
	var bioP, nameP, locP *string
	if bio != "" {
		bioP = &bio
	}
	if fullName != "" {
		nameP = &fullName
	}
	if location != "" {
		locP = &location
	}
	if err := store.UpdateProfile(username, nameP, bioP, locP, nil); err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "profile-edit: "+err.Error()), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleSigPosted serves POST sig/posted (libkb/post.go:165).
// Daemon's checkPostedAPICall queries proof posting status by sig
// ID — used after `keybase prove` to check whether the server has
// verified the proof yet. Response:
//
//	{proof_ok: <bool>, proof_res: {status: <int>, state: <int>}}
//
// Status maps to keybase1.ProofStatus (200=OK, lower codes are
// transient errors); state maps to keybase1.ProofState
// (NONE=0, OK=1, TEMP_FAILURE=2, PERM_FAILURE=3, ...).
//
// The emulator never verifies proofs (no outbound HTTP fetcher,
// per remotes/check above). We return proof_ok=false with
// status=NONE (=0) so the daemon treats every prove as still
// unverified — the realistic outcome for our environment.
//
// Auth: REQUIRED.
func handleSigPosted(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "sig/posted: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"proof_ok": false,
		"proof_res": map[string]interface{}{
			"status": 0,
			"state":  0,
		},
	})
}

// handleSigHints serves GET sig/hints (libkb/sig_hints.go:163).
// Daemon's SigHints.Refresh reads `hints` for a user — these are
// server-side annotations on sigchain links (proof URLs, human-
// readable descriptions of the link's intent) that aren't part of
// the link itself.
//
// Args: uid, low (current cached version).
// Response: {version: <int>, hints: [<hint>...]}.
//
// The emulator doesn't surface any hints; returning an empty
// hints array signals "no new hints since version `low`," which
// the daemon's RefreshWith handles as a no-op.
//
// Auth: NONE.
func handleSigHints(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	low := r.URL.Query().Get("low")
	if low == "" {
		low = "0"
	}
	var version int
	fmt.Sscanf(low, "%d", &version)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"version": version,
		"hints":   []interface{}{},
	})
}

// handleSendResetPw serves POST send-reset-pw
// (engine/passphrase_recover.go:196). Daemon's recover-passphrase
// flow asks the server to email a reset link to the user. Args:
// email_or_username. Returns OK on success, BAD_LOGIN_USER_NOT_FOUND
// (SC=204) when the lookup fails — both are AppStatusCodes the
// daemon expects.
//
// The emulator has no outbound mail; we just verify the user exists
// (since the daemon branches on user-not-found) and return OK.
//
// Auth: NONE (no session — the user has forgotten their passphrase).
func handleSendResetPw(w http.ResponseWriter, r *http.Request, store *UserStore, _ *Sessions) {
	_ = r.ParseForm()
	emailOrUsername := r.FormValue("email_or_username")
	if emailOrUsername == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "send-reset-pw: missing email_or_username"), nil)
		return
	}
	if _, ok := store.ByUsername(emailOrUsername); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadLoginUserNotFound, "BAD_LOGIN_USER_NOT_FOUND",
				"send-reset-pw: no such user"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// sentInvitationEntry mirrors libkb.Invitation. Real Keybase
// generates a 7-character short_code and a UUID invitation_id for
// each send; the emulator does the same and stores both for
// completeness even though no read endpoint exposes them.
type sentInvitationEntry struct {
	ID        string
	ShortCode string
	Email     string
	Message   string
	Sender    string
	CTime     int64
}

type sentInvitationStore struct {
	mu      sync.RWMutex
	entries []*sentInvitationEntry
}

func newSentInvitationStore() *sentInvitationStore {
	return &sentInvitationStore{}
}

func (s *sentInvitationStore) record(e *sentInvitationEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
}

var sentInvitations = newSentInvitationStore()

// handleSendInvitation serves POST send_invitation
// (libkb/invite.go:56). Generates an invitation_id (16-hex) and a
// short_code (8-char human-readable, hex). Daemon decodes both
// fields and returns them via SendInvitation → Invitation struct.
//
// Args: email (optional — empty form is for assertion-based or
// code-only invites), assertion (optional), invitation_message,
// note_to_self.
//
// Auth: REQUIRED.
func handleSendInvitation(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	sender, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "send_invitation: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	id := randomHex(8)    // 16-char hex invitation id
	short := randomHex(4) // 8-char hex short code
	sentInvitations.record(&sentInvitationEntry{
		ID:        id,
		ShortCode: short,
		Email:     r.FormValue("email"),
		Message:   r.FormValue("invitation_message"),
		Sender:    sender,
		CTime:     time.Now().Unix(),
	})
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"invitation_id": id,
		"short_code":    short,
	})
}

// wotVouchEntry mirrors the relevant slice of upstream's
// serverWotVouch (libkb/wot.go:88). Status reflects the daemon's
// derived state — PROPOSED for a bare vouch, ACCEPTED/REJECTED
// once a wot.react with matching sig_id lands, REVOKED if the
// vouch carries a revokes pointer (we don't model that yet).
type wotVouchEntry struct {
	VoucherUID         string
	VoucherEldestSeqno int
	VoucheeUID         string
	VoucheeEldestSeqno int
	VouchSigID         string // stable hex sig_id; daemon doesn't validate derivation
	VouchExpansionJSON string // raw {obj, key} inner blob the daemon EmbedExpansionObj posted
	// Reaction state — populated by a later wot.react link referencing this vouch.
	ReactionSigID         string
	ReactionExpansionJSON string
	Status                int // 1=PROPOSED, 2=ACCEPTED, 3=REJECTED, 4=REVOKED (keybase1.WotStatusType)
}

type wotStore struct {
	mu      sync.RWMutex
	entries []*wotVouchEntry
}

func newWotStore() *wotStore {
	return &wotStore{}
}

func (s *wotStore) record(e *wotVouchEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
}

func (s *wotStore) markReaction(vouchSigID string, reactionSigID, reactionExpansion string, reaction string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.VouchSigID == vouchSigID {
			e.ReactionSigID = reactionSigID
			e.ReactionExpansionJSON = reactionExpansion
			switch reaction {
			case "accept":
				e.Status = 2 // ACCEPTED
			case "reject":
				e.Status = 3 // REJECTED
			}
			return
		}
	}
}

// list returns vouches filtered by vouchee/voucher UID (empty means
// "no filter"). Returns deep copies so callers don't hold the lock.
func (s *wotStore) list(voucheeUID, voucherUID string) []*wotVouchEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*wotVouchEntry{}
	for _, e := range s.entries {
		if voucheeUID != "" && e.VoucheeUID != voucheeUID {
			continue
		}
		if voucherUID != "" && e.VoucherUID != voucherUID {
			continue
		}
		c := *e
		out = append(out, &c)
	}
	return out
}

var webOfTrust = newWotStore()

// stableSigID derives the daemon-compatible 66-character sig_id
// for a sig/multi entry. The format matches upstream's
// keybase1.SigIDBase.ToSigID(SigIDSuffixParameters) for user sigs:
//
//	sig_id_base = sha256(base64Decode(sig)).hex   (64 chars)
//	sig_id      = sig_id_base + "0f"              (66 chars)
//
// The "0f" suffix is what SigIDSuffixParameters.String() returns
// when IsUserSig=true (any link type that doesn't start with
// "teams."). wot.vouch and wot.react are both user sigs.
//
// Falls back to "22" (V2 team-sig suffix) if the input isn't valid
// base64 — defensive guard only; the daemon's client always
// base64-encodes the sig packet before posting.
func stableSigID(sig string) string {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		// Defensive: hash the string itself; sig_id will be 66 chars
		// either way so the daemon's length check passes.
		sum := sha256.Sum256([]byte(sig))
		return hex.EncodeToString(sum[:]) + "22"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) + "0f"
}

// recordWotLink captures a wot.vouch or wot.react sig/multi entry
// into webOfTrust. The link's body.wot_vouch (or body.wot_react)
// field is the expansion_id — a hex pointer into the Expansions
// map the daemon posted alongside the link. We pull the matching
// blob, parse out the vouchee uid + eldest from
// vouchExpansion.user, and record. For wot.react, we look up the
// referenced wot.vouch by sig_id and mark its status.
func recordWotLink(linkType, signerUID, sig, sigInner string, expansions map[string]json.RawMessage, users *UserStore) {
	if sigInner == "" {
		return
	}
	var inner struct {
		Body struct {
			WotVouch string `json:"wot_vouch,omitempty"`
			WotReact string `json:"wot_react,omitempty"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(sigInner), &inner); err != nil {
		return
	}
	var expansionID string
	switch linkType {
	case "wot.vouch":
		expansionID = inner.Body.WotVouch
	case "wot.react":
		expansionID = inner.Body.WotReact
	}
	if expansionID == "" {
		return
	}
	raw, ok := expansions[expansionID]
	if !ok {
		return
	}
	// The expansion blob the daemon posts is the inner {obj, key} dict.
	// What it expects back in vouch_expansion is the OUTER dict
	// `{<expansion_id>: {obj, key}}` — see libkb/id_table.go's
	// ExtractExpansionObj which parses it as map[string]sigExpansion.
	// Re-wrap before storing.
	outerJSON, err := json.Marshal(map[string]json.RawMessage{expansionID: raw})
	if err != nil {
		return
	}
	expansionJSON := string(outerJSON)
	var outer struct {
		Obj json.RawMessage `json:"obj"`
	}
	if err := json.Unmarshal(raw, &outer); err != nil {
		return
	}
	if linkType == "wot.vouch" {
		var statement struct {
			User struct {
				Eldest struct {
					Seqno int `json:"seqno"`
				} `json:"eldest"`
				UID string `json:"uid"`
			} `json:"user"`
		}
		if err := json.Unmarshal(outer.Obj, &statement); err != nil {
			return
		}
		entry := &wotVouchEntry{
			VoucherUID:         signerUID,
			VoucheeUID:         statement.User.UID,
			VoucheeEldestSeqno: statement.User.Eldest.Seqno,
			VouchSigID:         stableSigID(sig),
			VouchExpansionJSON: expansionJSON,
			Status:             1, // PROPOSED
		}
		if u, ok := users.ByUID(signerUID); ok {
			entry.VoucherEldestSeqno = u.EldestSeqno
		}
		webOfTrust.record(entry)
		return
	}
	// wot.react: statement.sig_id references the original vouch's sig_id.
	var statement struct {
		SigID    string `json:"sig_id"`
		Reaction string `json:"reaction"`
	}
	if err := json.Unmarshal(outer.Obj, &statement); err != nil {
		return
	}
	webOfTrust.markReaction(statement.SigID, stableSigID(sig), expansionJSON, statement.Reaction)
}

// handleSigPostAuth serves POST sig/post_auth (libkb/post.go:104).
// Alternate auth path where the caller already holds a signing key: instead
// of passphrase + login_session, the client posts a signed auth statement
// and the server mints a session for it. The upstream daemon defines
// PostAuthProof but never calls it (grep of client/go), so this endpoint can
// be strict without a compatibility cost.
//
// Args: uid, sig, signing_kid.
// Response: {session, auth_id, csrf_token, uid, username,
// passphrase_generation} — matches PostAuthProofRes (post.go:88).
//
// The sig must verify under signing_kid, which must be one of the user's
// active signing keys (activeKIDs: no revoked device or chain-revoked key),
// and its payload must be an auth statement (body.type == "auth", the
// SignToString/NaclSigInfo shape PDPKA uses) over a login_session this server
// issued (consumed one-time, so a captured sig cannot be replayed), naming
// this uid when it names one. Anything else mints no session. A deleted
// account is refused like an unknown uid.
//
// Auth: NONE (the client is establishing auth via this very call).
func handleSigPostAuth(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	_ = r.ParseForm()
	uid := r.FormValue("uid")
	if uid == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "sig/post_auth: missing uid"), nil)
		return
	}
	u, ok := store.ByUID(uid)
	if !ok || u.Deleted {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "sig/post_auth: no such uid"), nil)
		return
	}
	if !verifyPostAuthSig(u, r.FormValue("sig"), r.FormValue("signing_kid"), sessions) {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "sig/post_auth: signature verification failed"), nil)
		return
	}
	sess := sessions.Mint(u)
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"session":               sess.Token,
		"auth_id":               randomHex(16),
		"csrf_token":            sess.CSRF,
		"uid":                   u.UID,
		"username":              u.Username,
		"passphrase_generation": u.PPGeneration,
	})
}

// verifyPostAuthSig reports whether sig is an auth statement for u signed by
// signingKID, an active signing key of u, over an issued login_session.
func verifyPostAuthSig(u *User, sig, signingKID string, sessions *Sessions) bool {
	if signingKID == "" || !slicesContains(userSigningKIDs(u), signingKID) {
		return false
	}
	nk, payload, _, err := kbcrypto.NaclVerifyAndExtract(sig)
	if err != nil || nk == nil || nk.GetKID().String() != signingKID {
		return false
	}
	var ap struct {
		Body struct {
			Auth struct {
				Session string `json:"session"`
			} `json:"auth"`
			Key struct {
				UID string `json:"uid"`
			} `json:"key"`
			Type string `json:"type"`
		} `json:"body"`
	}
	if json.Unmarshal(payload, &ap) != nil || ap.Body.Type != "auth" {
		return false
	}
	if ap.Body.Key.UID != "" && !strings.EqualFold(ap.Body.Key.UID, u.UID) {
		return false
	}
	return sessions.ConsumeLoginSession(ap.Body.Auth.Session)
}

func slicesContains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// handleKBFSProblemSets serves POST kbfs/problem_sets
// (service/rekey_master.go:164). The daemon's rekeyMaster polls
// this in the background to detect TLFs that need rekeying after
// a device change. Args: clear (bool — also clears the gregor
// messages that triggered the poll). Response shape:
// {problem_set: <ProblemSet>}, decoded as keybase1.ProblemSet
// (protocol/keybase1/rekey.go): {user, kid, tlfs:[{tlf, score,
// solution_kids}]}.
//
// The emulator has no rekey state machine — TLFs are seeded by the
// integration harness via /__emulator/seed_problem_set. With no seeded
// problems the handler returns an empty ProblemSet (tlfs:[]), which the
// daemon's rekey loop reads as "nothing to fix" and goes back to sleep.
// clear=true drops the user's problem set first.
//
// Auth: REQUIRED.
func handleKBFSProblemSets(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, store, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/problem_sets: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	if v := r.FormValue("clear"); v == "1" || v == "true" {
		problemSets.Clear(username)
	}
	uid := ""
	if u, ok := store.ByUsername(username); ok {
		uid = u.UID
	}
	kid, tlfs, _ := problemSets.Get(username)
	wireTLFs := make([]interface{}, 0, len(tlfs))
	for _, t := range tlfs {
		solutionKIDs := t.SolutionKIDs
		if solutionKIDs == nil {
			solutionKIDs = []string{}
		}
		wireTLFs = append(wireTLFs, map[string]interface{}{
			"tlf": map[string]interface{}{
				"id":        t.TLFID,
				"name":      t.TLFName,
				"writers":   []string{},
				"readers":   []string{},
				"isPrivate": t.IsPrivate,
			},
			"score":         t.Score,
			"solution_kids": solutionKIDs,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"problem_set": map[string]interface{}{
			"user": map[string]interface{}{
				"uid":      uid,
				"username": username,
			},
			"kid":  kid,
			"tlfs": wireTLFs,
		},
	})
}

// handleKBFSUnkeyedTLFsFromPair serves GET kbfs/unkeyed_tlfs_from_pair
// (service/rekey_master.go:613). Pre-revoke warning: given a
// (self_device_id, target_device_id) pair, returns the TLFs that would
// become unreadable if target_device is revoked. The daemon's
// RekeyHandler2.GetRevokeWarning decodes {tlfs: []keybase1.TLF} and shows
// them in the desktop "revoke device" confirmation dialog.
//
// Backed by the seeded EndangeredTLFStore keyed by target_device_id; an
// empty list surfaces as "no endangered TLFs" (safe revoke). The emulator
// has no TLF key-coverage computation, so the harness seeds endangered TLFs
// via /__emulator/seed_endangered_tlf.
//
// Auth: REQUIRED.
func handleKBFSUnkeyedTLFsFromPair(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "kbfs/unkeyed_tlfs_from_pair: unauthenticated"), nil)
		return
	}
	targetDeviceID := r.URL.Query().Get("target_device_id")
	tlfs := endangeredTLFs.Get(targetDeviceID)
	wire := make([]interface{}, 0, len(tlfs))
	for _, t := range tlfs {
		wire = append(wire, map[string]interface{}{
			"id":        t.ID,
			"name":      t.Name,
			"writers":   []string{},
			"readers":   []string{},
			"isPrivate": t.IsPrivate,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"tlfs": wire,
	})
}

// handleSigRevoke serves POST sig/revoke (engine/revoke_sigs.go:105).
// The daemon's revoke-sigs flow first acquires a downgrade lease
// via downgrade/sig (already implemented), then posts the actual
// revoke link here. Args: signing_kid, sig, downgrade_lease_id.
//
// Production keybase.io decodes the sig packet to extract the
// embedded revoke pointer (sig_inner.body.revoke.sig_id), validates
// the lease, and applies the revoke to the user's sigchain. The
// emulator accepts the sig + bumps the merkle seqno so a
// subsequent MerkleCheckPostedUserSig finds the new tail.
//
// Full sigchain mutation (extracting + storing the revoke link)
// is deferred until a scenario actually drives `keybase revoke
// device` or similar — the integration test doesn't today, so
// accept-and-bump is sufficient.
//
// Auth: REQUIRED.
func handleSigRevoke(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "sig/revoke: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	if r.FormValue("sig") == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "sig/revoke: missing sig"), nil)
		return
	}
	bumpMerkleSeqno(r)
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleKeySpecial serves GET key/special?kid=<kid>
// (libkb/special_keys.go:91). The daemon's SpecialKeyRing loads
// "special" PGP keys (e.g. the keybase verify-bot key, root signing
// key for various keybase-managed proofs) from this endpoint when
// they're not in the local PGP DB cache. Response: {bundle:
// <armored PGP block>} on hit (SpecialKeyRing.Load reads
// res.Body.AtKey("bundle") → GetOneKey); KEY_NOT_FOUND on miss;
// INPUT_ERROR on empty kid.
//
// The emulator has no built-in special-key registry; KIDs are seeded
// by the integration harness via /__emulator/seed_special_key. A KID
// the harness never seeded returns KEY_NOT_FOUND — the daemon's caller
// (SpecialKeyRing.Load) propagates that as a verify failure rather than
// crashing, so the unseeded path is still safe.
//
// Auth: NONE.
func handleKeySpecial(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	kid := r.URL.Query().Get("kid")
	if kid == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "key/special: missing kid"), nil)
		return
	}
	if bundle, ok := specialKeys.Get(kid); ok {
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"bundle": bundle,
		})
		return
	}
	writeEnvelope(w, http.StatusOK,
		statusErr(SCKeyNotFound, "KEY_NOT_FOUND",
			"key/special: no special key for "+kid+" in emulator"), nil)
}

// handleRemotesCheck serves GET remotes/check?hostname=<host>
// (externals/proof_service_web.go:99). Daemon hits this during
// `keybase prove generic_web_site` to check that the server can
// see the proof at hostname. Response: {results: {first: <hostname>}}
// on success; missing field on no-find.
//
// The emulator never can see the proof — we have no outbound HTTP
// fetcher. Return {results: {}} so the daemon's
// `res.Body.AtPath("results.first").GetString()` returns
// WebUnreachableError, which the prove flow surfaces to the user.
//
// Auth: REQUIRED.
func handleRemotesCheck(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "remotes/check: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"results": map[string]interface{}{},
	})
}

// handlePubsubPoll serves GET pubsub/poll
// (auth/user_keys_api.go:102). Long-poll endpoint for cache-
// invalidation events: the daemon subscribes to feeds like
// "user.key_change" and gets a server-state cursor (instance_id +
// latest_sync_stamp) plus any matching messages since
// last_sync_stamp.
//
// Backed by the seeded PubsubEventBus: returns the events on the requested
// feed with sync_stamp greater than last_sync_stamp, each carrying a UID,
// plus the feed's current high-water cursor (which the daemon adopts as its
// next last_sync_stamp). Empty until the harness injects events via
// /__emulator/seed_pubsub_event. Long-polling: the daemon supplies
// wait_for_msec but we return immediately (its poller sleeps locally on an
// empty response).
//
// Args: {feed, last_sync_stamp, instance_id, wait_for_msec}.
// Auth: NONE (the daemon poll runs unauthenticated, per the
// auth.userKeyAPI.PollForChanges call site).
func handlePubsubPoll(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions) {
	q := r.URL.Query()
	instanceID := q.Get("instance_id")
	if instanceID == "" {
		// First call: synthesize a stable ID. Subsequent calls keep
		// the same one since the daemon echoes whatever we returned.
		instanceID = "emulator-pubsub"
	}
	feed := q.Get("feed")
	since := atoiDefault(q.Get("last_sync_stamp"), 0)
	events, high := pubsubBus.Poll(feed, since)
	messages := make([]interface{}, 0, len(events))
	for _, e := range events {
		messages = append(messages, map[string]interface{}{
			"sync_stamp": e.Seq,
			"message": map[string]interface{}{
				"uid": e.UID,
			},
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"server_state": map[string]interface{}{
			"instance_id":       instanceID,
			"latest_sync_stamp": high,
		},
		"messages": messages,
	})
}

// handleDeviceUpdateLksClientHalf serves POST
// device/update_lks_client_half (libkb/bug_3964_repairman.go:129).
// The daemon's bug 3964 repair flow re-encrypts the device's
// local-key-storage client half against a new server half + ppgen,
// then posts it here so the server side stays in sync. Real Keybase
// updates a per-device LKS table; the emulator doesn't model LKS at
// all (oneshot daemons skip lksec) so we accept-and-discard.
//
// Args: ppgen, kid, lks_client_half.
//
// Auth: REQUIRED.
func handleDeviceUpdateLksClientHalf(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, store, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "device/update_lks_client_half: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}
