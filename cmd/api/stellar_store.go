// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"
)

// stellarStoreCtxKey carries a *StellarStore through request context, mirroring
// ekCtxKey / chatPusherCtxKey. main.go stamps the value on every incoming
// request; stellar handlers pull it out.
type stellarStoreCtxKey struct{}

func stellarStoreFromCtx(ctx context.Context) *StellarStore {
	v, _ := ctx.Value(stellarStoreCtxKey{}).(*StellarStore)
	return v
}

// StellarBundle is the wire shape the daemon POSTs to /stellar/acctbundle
// and reads back on GET — mirrors stellar/bundle/boxer.go::BundleEncoded.
// The emulator does no Stellar crypto of its own; the daemon boxes the
// account secrets using the user's PerUserKey before POSTing, so all we
// store are opaque base64 strings.
type StellarBundle struct {
	EncryptedParent string            `json:"encrypted_parent"`
	VisibleParent   string            `json:"visible_parent"`
	VersionParent   int               `json:"version_parent"`
	AccountBundles  map[string]string `json:"account_bundles"`
}

// StoredPayment is the persisted record of one submitpayment POST. The
// emulator has no horizon connection so we don't model network state —
// we just remember the post body so subsequent recentpayments /
// pendingpayments / paymentdetail / details_plus_payments queries
// surface a coherent history. Mirrors stellar1.PaymentSummaryDirect
// closely enough that the daemon's decoder accepts it.
//
//   - SenderAccountID is the first sorted account_id from the user's
//     bundle at submission time (the daemon's PaymentDirectPost only
//     encodes the sender's account inside SignedTransaction, which we
//     don't parse — see comment in handleStellarSubmitPayment).
//   - TxID is the 64-hex transaction id we synthesize per call; the
//     daemon's wallet UI looks it up via paymentdetail.
//   - KbTxID is the 32-hex KeybaseTransactionID; matches the daemon's
//     KeybaseID field in PaymentResult.
//   - To{UID,EldestSeqno} is the recipient's UserVersion when the post
//     carried one (To: <UV>); zero-valued for stellar-address sends.
//   - DisplayAmount + DisplayCurrency are the local-currency totals
//     the daemon recorded on the way out.
//   - Ctime is unix millis at submission.
type StoredPayment struct {
	// Type selects the PaymentSummary discriminator. "direct" + "path"
	// + "multi" render as PaymentSummaryDirect (typ:2 DIRECT); "relay"
	// renders as PaymentSummaryRelay (typ:3 RELAY) and reads the
	// ToAssertion / RelayAccount / TeamID / BoxB64 fields.
	Type              string `json:"type,omitempty"`
	KbTxID            string `json:"kb_tx_id"`
	TxID              string `json:"tx_id"`
	SenderAccountID   string `json:"sender_account_id"`
	FromDeviceID      string `json:"from_device_id"`
	FromUID           string `json:"from_uid"`
	FromEldestSeqno   int    `json:"from_eldest_seqno"`
	ToAccountID       string `json:"to_account_id,omitempty"`
	ToUID             string `json:"to_uid,omitempty"`
	ToEldestSeqno     int    `json:"to_eldest_seqno,omitempty"`
	Amount            string `json:"amount"`
	DisplayAmount     string `json:"display_amount"`
	DisplayCurrency   string `json:"display_currency"`
	NoteB64           string `json:"note_b64,omitempty"`
	SignedTransaction string `json:"signed_transaction,omitempty"`
	CtimeMs           int64  `json:"ctime_ms"`
	BatchID           string `json:"batch_id,omitempty"`
	// Relay-only fields. ToAssertion is the username/SBS the sender
	// targeted; RelayAccount holds the temporary stellar account that
	// receives the balance until the recipient claims. TeamID is the
	// implicit team used for the BoxB64 key.
	ToAssertion  string `json:"to_assertion,omitempty"`
	RelayAccount string `json:"relay_account,omitempty"`
	TeamID       string `json:"team_id,omitempty"`
	BoxB64       string `json:"box_b64,omitempty"`
	// Claim state — only meaningful for relay payments. Once a recipient
	// posts stellar/submitrelayclaim against this payment's KbTxID, the
	// server flips Claimed=true and records the claimer + claim
	// stellarID + direction. nextautoclaim filters out claimed payments
	// so a recipient sees each pending claim only once.
	Claimed        bool   `json:"claimed,omitempty"`
	ClaimerUID     string `json:"claimer_uid,omitempty"`
	ClaimerEldest  int    `json:"claimer_eldest_seqno,omitempty"`
	ClaimStellarID string `json:"claim_stellar_id,omitempty"`
	ClaimDir       int    `json:"claim_dir,omitempty"`
	ClaimCtimeMs   int64  `json:"claim_ctime_ms,omitempty"`
}

// StoredRequest is the persisted form of a POST stellar/submitrequest
// (RequestPost). The wallet's "you asked X for Y" UI fetches it back
// via stellar/requestdetails by request_id. Keyed by request_id (16-
// hex) in the store; FromUsername is preserved so the daemon's
// fromUser field can resolve to the right keybase1.UserVersion.
type StoredRequest struct {
	ID           string `json:"id"`
	FromUsername string `json:"from_username"`
	FromUID      string `json:"from_uid"`
	FromEldest   int    `json:"from_eldest_seqno"`
	ToUID        string `json:"to_uid,omitempty"`
	ToEldest     int    `json:"to_eldest_seqno,omitempty"`
	ToAssertion  string `json:"to_assertion,omitempty"`
	Amount       string `json:"amount"`
	Asset        string `json:"asset,omitempty"`    // serialized XLM-or-issuer code
	Currency     string `json:"currency,omitempty"` // OutsideCurrencyCode like "USD"
	CtimeMs      int64  `json:"ctime_ms"`
	Cancelled    bool   `json:"cancelled,omitempty"`
}

// StellarStore holds per-user wallet state the emulator needs to answer
// the daemon's wallet probes coherently:
//
//   - accepteddisclaimer bit (set on POST stellar/disclaimer, surfaced in
//     stellar/disclaimer GET + stellar/shouldcreate)
//   - posted wallet bundle (set on POST stellar/acctbundle, surfaced on
//     GET stellar/acctbundle as BundleEncoded — the daemon does
//     DecodeAndUnbox client-side)
//   - per-account display-currency preference (set by POST
//     stellar/accountcurrency, read by GET)
//   - submitted payment history (recorded by POST stellar/submitpayment,
//     read by GET stellar/recentpayments / pendingpayments /
//     paymentdetail / details_plus_payments)
//
// Keyed by username (the same identity identifyCaller returns) so two
// daemons signed in as different users observe their own state.
type StellarStore struct {
	mu sync.RWMutex

	// acceptedDisclaimer[username] = true once the user has POSTed
	// stellar/disclaimer.
	acceptedDisclaimer map[string]bool

	// bundles[username] = latest posted StellarBundle. Nil entry =
	// disclaimer accepted but no bundle posted yet (the daemon should
	// see SCStellarMissingAccount, the "go mint one" signal).
	bundles map[string]*StellarBundle

	// accountCurrency[username][accountID] = display-currency code the
	// caller picked for that account (set by POST stellar/accountcurrency,
	// read by GET stellar/accountcurrency). Per-account so a user with
	// multiple accounts can have one in USD and another in EUR. Unset
	// → default "USD" returned by the handler.
	accountCurrency map[string]map[string]string

	// payments[username] = ordered list of submitted payments, oldest
	// first. RecordPayment appends; PaymentsForAccount filters by
	// SenderAccountID. The daemon's recentpayments query returns
	// newest-first so handlers reverse on read.
	payments map[string][]*StoredPayment

	// requests[requestID] = posted payment request (one user asks
	// another to pay them). Keyed by request_id (16-hex) so the
	// recipient's wallet UI fetches it back via stellar/requestdetails
	// without needing to know who posted it. Cancellation flips the
	// Cancelled bit (the daemon's wallet UI treats that as "no longer
	// pending"); the record stays around for audit.
	requests map[string]*StoredRequest

	// readPayments[username][accountID] = most_recent_id (a stellar
	// TransactionID) posted by the daemon's stellar/markasread. The
	// wallet UI uses this to badge transactions newer than this
	// marker as "unread"; handleStellarDetails embeds it under
	// readTransactionID and counts payments newer than the marker
	// for unreadPayments.
	readPayments map[string]map[string]string

	// autoClaimLocks[username] = the lock token the server is
	// currently holding for that user. Empty / missing entry =
	// lock free. Posted by stellar/acquireautoclaimlock and cleared
	// by stellar/releaseautoclaimlock; serializes auto-claim
	// attempts across that user's devices (so a relay payment isn't
	// claimed twice when several of the user's devices are online).
	// Transient by design — NOT snapshotted (a server restart drops
	// every active lock, matching real-keybase behavior where the
	// lock has a TTL and drops on its own).
	autoClaimLocks map[string]string

	// airdropRegistered[username] = true once the user has POSTed
	// stellar/airdrop/register. Read back by stellar/airdrop/
	// status_check.AlreadyRegistered and surfaced in
	// user/card.airdrop_registered (which the daemon's id_table.go
	// maps to UserCard.RegisteredForAirdrop). Cleared on POST with
	// remove=true.
	airdropRegistered map[string]bool

	// inflationDest[username][accountID] = the inflation destination
	// address the user last voted for via POST stellar/setinflation.
	// The real daemon posts ONLY the signed XDR transaction (sig) — the
	// destination address lives inside the SetOptions op we can't decode,
	// so the probe supplies account_id + destination explicitly. Same
	// precedent as StoredPayment.SenderAccountID (derived, not XDR-parsed).
	// Surfaced through stellar/details.inflationDestination so the wallet
	// UI's "you're voting for X" panel reads back the choice. Empty entry
	// → details emits inflationDestination:null (no vote cast).
	inflationDest map[string]map[string]string

	// trustlines[username][accountID] = ordered list of non-native asset
	// trustlines the user established via POST stellar/change_trustline.
	// Surfaced as extra (non-native) Balance entries in stellar/balances +
	// stellar/details so the daemon's GetTrustlinesLocal (which reads
	// Balances and filters out native XLM) sees them. The real daemon posts
	// only the opaque signed ChangeTrust XDR; the probe supplies asset +
	// issuer + limit explicitly (same derive-not-parse precedent as
	// inflationDest / StoredPayment.SenderAccountID). limit=="0" deletes.
	trustlines map[string]map[string][]Trustline

	// balances[accountID] = native XLM balance in stroops (1 XLM = 1e7
	// stroops). Real bookkeeping: Fund credits an account, and
	// stellar/submitpayment debits the transaction's source account and
	// credits each payment/create-account destination by the amount parsed
	// from the signed XDR envelope (unlike the rest of the stellar state, the
	// XLM amount IS recoverable — it's in the signed transaction). Default 0
	// for any account never funded, so balances for users without a wallet
	// stay empty.
	balances map[string]int64

	// assetBalances[accountID]["CODE|ISSUER"] = non-native asset balance in
	// stroops (7 decimals, like XLM). Moved by non-native Payment ops parsed
	// from the signed XDR; surfaced as the amount of each trustline Balance.
	assetBalances map[string]map[string]int64
}

func assetBalanceKey(code, issuer string) string { return code + "|" + issuer }

// Trustline is one non-native asset the user has a trustline for. Mirrors
// the daemon-visible fields of a stellar1.Balance credit asset: a code
// (e.g. "USD"), the issuer's Stellar account id, and the trust limit. The
// emulator does no Stellar bookkeeping — the surfaced balance is always
// "0" (unfunded trustline).
type Trustline struct {
	Asset  string `json:"asset"`
	Issuer string `json:"issuer"`
	Limit  string `json:"limit"`
}

func NewStellarStore() *StellarStore {
	return &StellarStore{
		acceptedDisclaimer: map[string]bool{},
		bundles:            map[string]*StellarBundle{},
		accountCurrency:    map[string]map[string]string{},
		payments:           map[string][]*StoredPayment{},
		requests:           map[string]*StoredRequest{},
		readPayments:       map[string]map[string]string{},
		autoClaimLocks:     map[string]string{},
		airdropRegistered:  map[string]bool{},
		inflationDest:      map[string]map[string]string{},
		trustlines:         map[string]map[string][]Trustline{},
		balances:           map[string]int64{},
		assetBalances:      map[string]map[string]int64{},
	}
}

// Fund credits an account by stroops (1 XLM = 1e7 stroops). Used to seed an
// account with starting XLM so payments out of it have something to move.
func (s *StellarStore) Fund(accountID string, stroops int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.balances[accountID] += stroops
}

// Credit / Debit adjust an account's native balance by stroops. Debit allows
// the balance to go negative (the emulator does not enforce funding — real
// Stellar would reject an underfunded transaction before it ever reached here).
func (s *StellarStore) Credit(accountID string, stroops int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.balances[accountID] += stroops
}

func (s *StellarStore) Debit(accountID string, stroops int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.balances[accountID] -= stroops
}

// BalanceStroops returns an account's native XLM balance in stroops (0 if the
// account was never funded).
func (s *StellarStore) BalanceStroops(accountID string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.balances[accountID]
}

// CreditAsset / DebitAsset adjust an account's non-native (code+issuer) asset
// balance by stroops. FundAsset is an alias for Credit used to seed a holding.
func (s *StellarStore) CreditAsset(accountID, code, issuer string, stroops int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.assetBalances[accountID]
	if m == nil {
		m = map[string]int64{}
		s.assetBalances[accountID] = m
	}
	m[assetBalanceKey(code, issuer)] += stroops
}

func (s *StellarStore) DebitAsset(accountID, code, issuer string, stroops int64) {
	s.CreditAsset(accountID, code, issuer, -stroops)
}

// AssetBalanceStroops returns an account's balance for a non-native asset in
// stroops (0 if never credited).
func (s *StellarStore) AssetBalanceStroops(accountID, code, issuer string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m := s.assetBalances[accountID]; m != nil {
		return m[assetBalanceKey(code, issuer)]
	}
	return 0
}

// SetTrustline adds or updates a trustline for (username, accountID). A
// limit of "0" deletes the matching (asset, issuer) trustline instead —
// mirroring the daemon's DeleteTrustlineLocal which posts a ChangeTrust op
// with limit 0. Empty username/accountID/asset is a no-op.
func (s *StellarStore) SetTrustline(username, accountID, asset, issuer, limit string) {
	if username == "" || accountID == "" || asset == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trustlines[username] == nil {
		s.trustlines[username] = map[string][]Trustline{}
	}
	cur := s.trustlines[username][accountID]
	// Find an existing (asset, issuer) entry.
	idx := -1
	for i, t := range cur {
		if t.Asset == asset && t.Issuer == issuer {
			idx = i
			break
		}
	}
	if limit == "0" {
		if idx >= 0 {
			cur = append(cur[:idx], cur[idx+1:]...)
			s.trustlines[username][accountID] = cur
		}
		return
	}
	if idx >= 0 {
		cur[idx].Limit = limit
		return
	}
	s.trustlines[username][accountID] = append(cur, Trustline{Asset: asset, Issuer: issuer, Limit: limit})
}

// Trustlines returns a copy of the trustlines for (username, accountID),
// in insertion order. Nil when none.
func (s *StellarStore) Trustlines(username, accountID string) []Trustline {
	if username == "" || accountID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.trustlines[username]
	if !ok {
		return nil
	}
	src := per[accountID]
	if len(src) == 0 {
		return nil
	}
	out := make([]Trustline, len(src))
	copy(out, src)
	return out
}

// SetInflationDestination records the inflation destination address the
// user voted for on the given account. Empty values are no-ops. Overwrites
// any prior vote for that (username, accountID).
func (s *StellarStore) SetInflationDestination(username, accountID, dest string) {
	if username == "" || accountID == "" || dest == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflationDest[username] == nil {
		s.inflationDest[username] = map[string]string{}
	}
	s.inflationDest[username][accountID] = dest
}

// InflationDestination returns the destination the user voted for on the
// given account. The second return is false when no vote has been
// recorded — stellar/details then emits inflationDestination:null.
func (s *StellarStore) InflationDestination(username, accountID string) (string, bool) {
	if username == "" || accountID == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.inflationDest[username]
	if !ok {
		return "", false
	}
	v, ok := per[accountID]
	return v, ok
}

// SetAirdropRegistered flips the per-user registration bit. Pass
// true on stellar/airdrop/register without remove, false on
// stellar/airdrop/register with remove=true.
func (s *StellarStore) SetAirdropRegistered(username string, registered bool) {
	if username == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.airdropRegistered == nil {
		s.airdropRegistered = map[string]bool{}
	}
	if registered {
		s.airdropRegistered[username] = true
	} else {
		delete(s.airdropRegistered, username)
	}
}

// AirdropRegistered reports whether the user has registered for
// the airdrop. Used by stellar/airdrop/status_check +
// user/card.airdrop_registered.
func (s *StellarStore) AirdropRegistered(username string) bool {
	if username == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.airdropRegistered[username]
}

// AcquireAutoClaimLock atomically claims the per-user auto-claim
// serialization lock and returns the freshly minted lock token, or
// "" if another caller is already holding it. The returned token
// must be passed to ReleaseAutoClaimLock to release the lock —
// mirrors upstream's stellar/acquireautoclaimlock → token →
// stellar/releaseautoclaimlock contract (stellar/autoclaim.go:106).
func (s *StellarStore) AcquireAutoClaimLock(username string) string {
	if username == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoClaimLocks == nil {
		s.autoClaimLocks = map[string]string{}
	}
	if cur, held := s.autoClaimLocks[username]; held && cur != "" {
		return ""
	}
	tok := randomHex(8) // 16-hex bytes is plenty for our isolation needs
	s.autoClaimLocks[username] = tok
	return tok
}

// ReleaseAutoClaimLock releases the per-user lock if the supplied
// token matches what we issued. Returns true on success, false when
// the caller passed a stale/incorrect token (in which case the lock
// stays held — defends against a buggy daemon double-release racing
// with another acquire on the same user).
func (s *StellarStore) ReleaseAutoClaimLock(username, token string) bool {
	if username == "" || token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoClaimLocks == nil {
		return false
	}
	cur, held := s.autoClaimLocks[username]
	if !held || cur != token {
		return false
	}
	delete(s.autoClaimLocks, username)
	return true
}

// AutoClaimLockHeld reports the current lock token for the user (or
// "" if the lock is free). Read-only — for diagnostics + tests that
// want to assert state without mutating.
func (s *StellarStore) AutoClaimLockHeld(username string) string {
	if username == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.autoClaimLocks[username]
}

// PutBundle stores a posted wallet bundle for the given username,
// overwriting any prior bundle. Empty username is a no-op.
func (s *StellarStore) PutBundle(username string, b *StellarBundle) {
	if username == "" || b == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundles[username] = b
}

// Bundle returns the latest posted bundle for the given username, or
// nil if none has been posted.
func (s *StellarStore) Bundle(username string) *StellarBundle {
	if username == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundles[username]
}

// OwnsAccount reports whether accountID is in username's own wallet bundle.
func (s *StellarStore) OwnsAccount(username, accountID string) bool {
	if username == "" || accountID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.bundles[username]
	if b == nil {
		return false
	}
	_, ok := b.AccountBundles[accountID]
	return ok
}

// SetAcceptedDisclaimer flips the bit for the given username. Idempotent.
func (s *StellarStore) SetAcceptedDisclaimer(username string) {
	if username == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acceptedDisclaimer[username] = true
}

// AcceptedDisclaimer reports whether the user has accepted the disclaimer.
func (s *StellarStore) AcceptedDisclaimer(username string) bool {
	if username == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.acceptedDisclaimer[username]
}

// SetAccountCurrency records the display-currency preference for the given
// (username, accountID) pair. Empty values are no-ops.
func (s *StellarStore) SetAccountCurrency(username, accountID, currency string) {
	if username == "" || accountID == "" || currency == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accountCurrency[username] == nil {
		s.accountCurrency[username] = map[string]string{}
	}
	s.accountCurrency[username][accountID] = currency
}

// AccountCurrency returns the stored display-currency for the given
// (username, accountID) pair. The second return is false when no value
// has been recorded — callers should fall back to "USD".
func (s *StellarStore) AccountCurrency(username, accountID string) (string, bool) {
	if username == "" || accountID == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.accountCurrency[username]
	if !ok {
		return "", false
	}
	v, ok := per[accountID]
	return v, ok
}

// RecordPayment appends a submitted payment to the user's history.
// Returns the appended record so the handler can echo back txID +
// kbTxID in the PaymentResult envelope.
func (s *StellarStore) RecordPayment(username string, p *StoredPayment) {
	if username == "" || p == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.payments[username] = append(s.payments[username], p)
}

// PaymentsForAccount returns payments where SenderAccountID matches the
// given account_id, newest-first. The returned slice is a copy so the
// caller can safely iterate while the store mutates. Empty accountID is
// treated as "no filter" — returns the full history newest-first.
func (s *StellarStore) PaymentsForAccount(username, accountID string) []*StoredPayment {
	if username == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.payments[username]
	if len(src) == 0 {
		return nil
	}
	out := make([]*StoredPayment, 0, len(src))
	for i := len(src) - 1; i >= 0; i-- {
		if accountID == "" || src[i].SenderAccountID == accountID {
			out = append(out, src[i])
		}
	}
	return out
}

// PaymentByTxID looks up a recorded payment by its synthesized TxID
// across all users — the recipient of a relay payment must be able to
// fetch paymentdetail by the sender's txID, so this is a global scan
// rather than a per-user one. Returns nil if no match.
func (s *StellarStore) PaymentByTxID(txID string) *StoredPayment {
	if txID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ps := range s.payments {
		for _, p := range ps {
			if p.TxID == txID {
				return p
			}
		}
	}
	return nil
}

// PaymentByKbTxID looks up a recorded payment by its synthesized
// KeybaseTransactionID across all users. submitrelayclaim posts a
// keybaseID (= KbTxID) rather than a stellarID, so the claim handler
// needs this distinct lookup.
func (s *StellarStore) PaymentByKbTxID(kbTxID string) *StoredPayment {
	if kbTxID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ps := range s.payments {
		for _, p := range ps {
			if p.KbTxID == kbTxID {
				return p
			}
		}
	}
	return nil
}

// RecordClaim flips the Claimed bit on the relay payment whose KbTxID
// matches and stamps the claimer + claim stellarID + dir + ctime.
// Returns the payment that was flipped (nil if no match or already
// claimed).
func (s *StellarStore) RecordClaim(kbTxID, claimerUID string, claimerEldest int, claimStellarID string, dir int) *StoredPayment {
	if kbTxID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ps := range s.payments {
		for _, p := range ps {
			if p.KbTxID != kbTxID {
				continue
			}
			if p.Claimed {
				return nil
			}
			p.Claimed = true
			p.ClaimerUID = claimerUID
			p.ClaimerEldest = claimerEldest
			p.ClaimStellarID = claimStellarID
			p.ClaimDir = dir
			p.ClaimCtimeMs = time.Now().UnixMilli()
			return p
		}
	}
	return nil
}

// PendingRelayClaimForUser returns the oldest unclaimed relay payment
// targeting the given user (by UID match against ToUID), or nil if
// none. nextautoclaim returns its KbTxID. ToUID is set when the
// sender's RelayPost included a To: UserVersion — assertion-only
// relays (ToAssertion set, ToUID empty) require the recipient to
// resolve the assertion before the claim flow surfaces; we don't model
// that, so they stay invisible to nextautoclaim.
func (s *StellarStore) PendingRelayClaimForUser(uid string) *StoredPayment {
	if uid == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ps := range s.payments {
		for _, p := range ps {
			if p.Type != "relay" || p.Claimed || p.ToUID != uid {
				continue
			}
			return p
		}
	}
	return nil
}

// RecordRequest stores a posted payment request keyed by ID. Empty ID
// is a no-op (the handler must synthesize one before recording).
func (s *StellarStore) RecordRequest(req *StoredRequest) {
	if req == nil || req.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[req.ID] = req
}

// RequestByID returns the stored request for the given ID, or nil if
// none. Cross-user lookup is intentional — the daemon's
// requestdetails fetch is whoever-asks, and the wallet UI shows the
// request to both sender and recipient.
func (s *StellarStore) RequestByID(id string) *StoredRequest {
	if id == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requests[id]
}

// CancelRequest marks the request cancelled. Idempotent. Returns true
// if the request existed; the daemon's wallet UI surfaces a
// "cancelled" badge once the bit flips.
func (s *StellarStore) CancelRequest(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[id]
	if !ok {
		return false
	}
	req.Cancelled = true
	return true
}

// PrimaryAccountID returns the first sorted account_id from the user's
// bundle, or "" if no bundle is posted. Used by the submitpayment
// handler to attribute outgoing payments to a sender account_id —
// the PaymentDirectPost JSON only encodes that inside SignedTransaction
// (Stellar XDR base64) which the emulator does not parse.
func (s *StellarStore) PrimaryAccountID(username string) string {
	if username == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.bundles[username]
	if b == nil || len(b.AccountBundles) == 0 {
		return ""
	}
	ids := make([]string, 0, len(b.AccountBundles))
	for id := range b.AccountBundles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids[0]
}

// SetReadTxID records the most-recent-id the wallet UI has displayed
// for the given (username, account_id). Subsequent stellar/details
// queries embed this as readTransactionID and count payments newer
// than it for unreadPayments.
func (s *StellarStore) SetReadTxID(username, accountID, txID string) {
	if username == "" || accountID == "" || txID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readPayments[username] == nil {
		s.readPayments[username] = map[string]string{}
	}
	s.readPayments[username][accountID] = txID
}

// ReadTxID returns the most-recent-id the caller previously posted
// via stellar/markasread for the given account_id, or "" if none.
func (s *StellarStore) ReadTxID(username, accountID string) string {
	if username == "" || accountID == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	per, ok := s.readPayments[username]
	if !ok {
		return ""
	}
	return per[accountID]
}

// IsPaymentUnread reports whether the (username, accountID,
// txID) tuple is newer than the most-recent-id marker the user
// previously posted via stellar/markasread for that account.
// Mirrors UnreadCount's semantics:
//
//   - No marker stored / marker references unknown tx → return
//     true (all payments unread).
//   - Marker known: payments at or before the marker (older in
//     the oldest-first slice) are read; payments after the
//     marker are unread.
//   - Empty input fields return false (safe default).
func (s *StellarStore) IsPaymentUnread(username, accountID, txID string) bool {
	if username == "" || accountID == "" || txID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	marker := ""
	if per, ok := s.readPayments[username]; ok {
		marker = per[accountID]
	}
	if marker == "" {
		return true
	}
	// Scan oldest → newest, find the marker first; the txID we're
	// asking about is unread iff it appears strictly AFTER the
	// marker. Marker unknown → treat all as unread (matches the
	// UnreadCount fallback).
	matching := []*StoredPayment{}
	for _, p := range s.payments[username] {
		if p.SenderAccountID == accountID {
			matching = append(matching, p)
		}
	}
	markerIdx := -1
	for i, p := range matching {
		if p.TxID == marker {
			markerIdx = i
			break
		}
	}
	if markerIdx < 0 {
		return true
	}
	for i := markerIdx + 1; i < len(matching); i++ {
		if matching[i].TxID == txID {
			return true
		}
	}
	return false
}

// UnreadCount returns how many payments under (username, accountID)
// are newer than the most-recent-id marker. With no marker stored,
// returns the full count (so a never-marked account shows every
// payment as unread). If the marker references a TxID we don't know,
// returns the full count too (matches "I had no idea, treat all as
// unread" semantics).
func (s *StellarStore) UnreadCount(username, accountID string) int {
	if username == "" || accountID == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	matching := []*StoredPayment{}
	for _, p := range s.payments[username] {
		if p.SenderAccountID == accountID {
			matching = append(matching, p)
		}
	}
	if len(matching) == 0 {
		return 0
	}
	marker := ""
	if per, ok := s.readPayments[username]; ok {
		marker = per[accountID]
	}
	if marker == "" {
		return len(matching)
	}
	// payments slice is oldest-first; the marker references the
	// newest-up-to-which the user has read. Walk from newest backwards
	// and stop when we hit the marker — count above it is unread.
	unread := 0
	for i := len(matching) - 1; i >= 0; i-- {
		if matching[i].TxID == marker {
			return unread
		}
		unread++
	}
	// Marker not found in store — treat all as unread.
	return len(matching)
}

// FindOwner reports which user owns the given Stellar account_id (by
// scanning every stored bundle's AccountBundles map). Used by
// stellar/lookup to translate account_id → keybase username for the
// wallet's "send to user" UI. Empty username when no bundle contains
// the account_id. Linear scan; cheap because the integration test
// has at most a few wallet users.
func (s *StellarStore) FindOwner(accountID string) (string, bool) {
	if accountID == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for username, b := range s.bundles {
		if b == nil {
			continue
		}
		if _, ok := b.AccountBundles[accountID]; ok {
			return username, true
		}
	}
	return "", false
}

// stellarSnapshot is the on-disk shape for stellar.json.
type stellarSnapshot struct {
	AcceptedDisclaimer map[string]bool                   `json:"accepted_disclaimer"`
	Bundles            map[string]*StellarBundle         `json:"bundles,omitempty"`
	AccountCurrency    map[string]map[string]string      `json:"account_currency,omitempty"`
	Payments           map[string][]*StoredPayment       `json:"payments,omitempty"`
	Requests           map[string]*StoredRequest         `json:"requests,omitempty"`
	ReadPayments       map[string]map[string]string      `json:"read_payments,omitempty"`
	AirdropRegistered  map[string]bool                   `json:"airdrop_registered,omitempty"`
	InflationDest      map[string]map[string]string      `json:"inflation_dest,omitempty"`
	Trustlines         map[string]map[string][]Trustline `json:"trustlines,omitempty"`
	Balances           map[string]int64                  `json:"balances,omitempty"`
	AssetBalances      map[string]map[string]int64       `json:"asset_balances,omitempty"`
}

func (s *StellarStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(stellarSnapshot{
		AcceptedDisclaimer: s.acceptedDisclaimer,
		Bundles:            s.bundles,
		AccountCurrency:    s.accountCurrency,
		Payments:           s.payments,
		Requests:           s.requests,
		ReadPayments:       s.readPayments,
		AirdropRegistered:  s.airdropRegistered,
		InflationDest:      s.inflationDest,
		Trustlines:         s.trustlines,
		Balances:           s.balances,
		AssetBalances:      s.assetBalances,
	})
}

func (s *StellarStore) Restore(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	var snap stellarSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.AcceptedDisclaimer != nil {
		s.acceptedDisclaimer = snap.AcceptedDisclaimer
	}
	if snap.Bundles != nil {
		s.bundles = snap.Bundles
	}
	if snap.AccountCurrency != nil {
		s.accountCurrency = snap.AccountCurrency
	}
	if snap.Payments != nil {
		s.payments = snap.Payments
	}
	if snap.Requests != nil {
		s.requests = snap.Requests
	}
	if snap.ReadPayments != nil {
		s.readPayments = snap.ReadPayments
	}
	if snap.AirdropRegistered != nil {
		s.airdropRegistered = snap.AirdropRegistered
	}
	if snap.InflationDest != nil {
		s.inflationDest = snap.InflationDest
	}
	if snap.Trustlines != nil {
		s.trustlines = snap.Trustlines
	}
	if snap.Balances != nil {
		s.balances = snap.Balances
	}
	if snap.AssetBalances != nil {
		s.assetBalances = snap.AssetBalances
	}
	return nil
}
