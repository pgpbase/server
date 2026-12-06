// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/stellar/go/amount"
	"github.com/stellar/go/keypair"
	"github.com/stellar/go/network"
	"github.com/stellar/go/xdr"
)

// stellarTxSignedBy reports whether the transaction envelope carries a valid
// signature by the account key `address` (a G... account ID is its Ed25519
// public key) over the transaction hash for the public or the test network
// (the daemon signs with stellarnet's configured network, public by
// default).
func stellarTxSignedBy(signedTxB64, address string) bool {
	kp, err := keypair.ParseAddress(address)
	if err != nil {
		return false
	}
	var env xdr.TransactionEnvelope
	if err := xdr.SafeUnmarshalBase64(signedTxB64, &env); err != nil {
		return false
	}
	for _, passphrase := range []string{network.PublicNetworkPassphrase, network.TestNetworkPassphrase} {
		hash, err := network.HashTransactionInEnvelope(env, passphrase)
		if err != nil {
			continue
		}
		for _, ds := range env.Signatures() {
			if ds.Hint == kp.Hint() && kp.Verify(hash[:], ds.Signature) == nil {
				return true
			}
		}
	}
	return false
}

// stellarAmountString formats a stroops balance (1 XLM = 1e7 stroops) as the
// 7-decimal XLM string the daemon's stellar1.Balance.amount expects.
func stellarAmountString(stroops int64) string {
	return amount.StringFromInt64(stroops)
}

// stellarMovement is one credit a transaction makes to a destination account,
// in stroops. assetCode == "" means native XLM; otherwise it's a non-native
// (code+issuer) asset.
type stellarMovement struct {
	dest        string
	stroops     int64
	assetCode   string
	assetIssuer string
}

// parseStellarPayment decodes a base64 signed Stellar transaction envelope and
// extracts the source account, the native-XLM destinations+amounts (Payment and
// CreateAccount ops), and the fee — the bits a balance ledger needs. Unlike the
// rest of the stellar state (where the amount is opaque), the XLM amount IS
// recoverable here: it's in the signed XDR the daemon posts. Returns ok=false
// for an unparseable/empty envelope (callers then just record the payment
// without moving balances, the prior behavior).
func parseStellarPayment(signedTxB64 string) (source string, moves []stellarMovement, fee int64, ok bool) {
	if signedTxB64 == "" {
		return "", nil, 0, false
	}
	var env xdr.TransactionEnvelope
	if err := xdr.SafeUnmarshalBase64(signedTxB64, &env); err != nil {
		return "", nil, 0, false
	}
	source = env.SourceAccount().ToAccountId().Address()
	for _, op := range env.Operations() {
		if p, has := op.Body.GetPaymentOp(); has {
			m := stellarMovement{dest: p.Destination.ToAccountId().Address(), stroops: int64(p.Amount)}
			if p.Asset.Type != xdr.AssetTypeAssetTypeNative {
				var code, issuer string
				if err := p.Asset.Extract(new(string), &code, &issuer); err != nil {
					continue // unparseable asset — skip rather than mis-ledger
				}
				m.assetCode, m.assetIssuer = code, issuer
			}
			moves = append(moves, m)
		} else if ca, has := op.Body.GetCreateAccountOp(); has {
			moves = append(moves, stellarMovement{dest: ca.Destination.Address(), stroops: int64(ca.StartingBalance)})
		}
	}
	return source, moves, int64(env.Fee()), true
}

// Stellar wallet stub handlers. The emulator does not model the Stellar
// integration; we return the documented quiescent shapes so the daemon's
// wallet probes complete without errors and without surfacing wallet UI.
//
// The pattern: stellar/shouldcreate returns false, stellar/disclaimer
// returns not-accepted, and per-detail queries return empty arrays/maps.
// Together this tells the daemon "this user has no wallet and has not
// accepted the disclaimer" — the wallet UI stays gated off.
//
// All endpoints require a valid session except where noted; per the upstream
// stellar/remote/remote.go each call uses APISessionTypeREQUIRED.

// handleStellarShouldCreate serves GET stellar/shouldcreate. Returns the
// three flags the daemon's stellar/remote/remote.go shouldCreateRes decodes:
//
//   - accepteddisclaimer reflects the stored bit (flipped by POST
//     stellar/disclaimer; see [[project-stellar-store]] if extracted later)
//   - haswallet reflects whether a bundle has been posted to
//     stellar/acctbundle (Phase C #16 second slice, commit fd4f94f)
//   - shouldcreate is true ONLY when disclaimer accepted AND no bundle
//     yet — the daemon's CreateWalletGated branches on this to decide
//     whether to mint and post. Once haswallet=true, shouldcreate=false
//     so the daemon doesn't re-post on top of an existing bundle.
//
// Field names are one-word lowercase per stellar/remote/remote.go's
// shouldCreateRes — v0 emitted "should_create" (snake_case) which the
// daemon silently treated as the zero value (false) for both
// shouldcreate AND the other two fields, masking the difference.
func handleStellarShouldCreate(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	var accepted, hasWallet bool
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		accepted = store.AcceptedDisclaimer(username)
		hasWallet = store.Bundle(username) != nil
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"shouldcreate":       accepted && !hasWallet,
		"haswallet":          hasWallet,
		"accepteddisclaimer": accepted,
	})
}

// handleStellarDisclaimer serves GET stellar/disclaimer (status) and POST
// stellar/disclaimer (accept). Backed by stellarStore so the POST is
// observable on subsequent GETs and across shouldcreate. The daemon gates
// wallet UI on accepted_disclaimer=true.
//
// Field name is accepted_disclaimer (snake_case) per
// stellar/remote/remote.go's disclaimerResult struct. v0 emitted
// `ack_disclaimer` which the daemon ignored.
func handleStellarDisclaimer(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	store := stellarStoreFromCtx(r.Context())
	switch r.Method {
	case http.MethodPost:
		if store != nil {
			store.SetAcceptedDisclaimer(username)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
	default:
		accepted := false
		if store != nil {
			accepted = store.AcceptedDisclaimer(username)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
			"accepted_disclaimer": accepted,
		})
	}
}

// handleStellarConfig serves GET stellar/config — server-side stellar
// server definitions (currency code → display name + symbol).
//
// Daemon's stellar/remote/serverconfig.go::FetchServerConfig decodes
// {revision, currencies} into stellar1.StellarServerDefinitions where
// currencies is a map[OutsideCurrencyCode]OutsideCurrencyDefinition
// keyed by ISO code. v0 emitted base_fee_stroops + network_passphrase
// (Horizon-style network config, not the keybase config), which the
// daemon silently treated as zero — every wallet's display currency
// rendered with the empty-string symbol.
//
// Emit a small minimum set of currencies sufficient for the UI to look
// up alice's default (USD) when the daemon's localized-amount code asks
// for it. AuthRequired is libkb.APISessionTypeNONE upstream.
func handleStellarConfig(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	// CurrencySymbol.Symbol's JSON tag is "str" (NOT "symbol") per
	// stellar1/common.go:417 — the daemon's UnmarshalJSON reads from
	// "str" and would leave the symbol blank if we emit "symbol".
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"revision": 1,
		"currencies": map[string]interface{}{
			"USD": map[string]interface{}{
				"name": "US Dollar",
				"symbol": map[string]interface{}{
					"str":       "$",
					"ambigious": false,
					"postfix":   false,
				},
			},
			"EUR": map[string]interface{}{
				"name": "Euro",
				"symbol": map[string]interface{}{
					"str":       "€",
					"ambigious": false,
					"postfix":   false,
				},
			},
			"GBP": map[string]interface{}{
				"name": "British Pound",
				"symbol": map[string]interface{}{
					"str":       "£",
					"ambigious": false,
					"postfix":   false,
				},
			},
			"JPY": map[string]interface{}{
				"name": "Japanese Yen",
				"symbol": map[string]interface{}{
					"str":       "¥",
					"ambigious": false,
					"postfix":   false,
				},
			},
		},
	})
}

// handleStellarDetails serves GET stellar/details — wallet account details.
// Empty for users without wallets (the integration test's seeded users).
//
// Daemon's stellar/remote/remote.go::detailsResult wraps the account
// details under a "details" key, decoded as stellar1.AccountDetails
// (protocol/stellar1/remote.go). Fields are camelCase per the json tags:
//
//	accountID, seqno, balances, subentryCount, available, reserves,
//	readTransactionID, unreadPayments, displayCurrency, inflationDestination
//
// v0 emitted snake_case (account_id, available_to_send, sub_entry_count,
// display_currency, read_transactions, unread_payments, inflation_destination)
// plus an is_funded field that isn't in AccountDetails at all — Go's
// json decoder matches case-insensitively against the tag, so snake_case
// keys silently fail to match camelCase tag names (account_id ≠
// accountid). Every field decoded as zero — harmless for our wallet-
// less test users but a load-bearing shape contract once bundles exist.
func handleStellarDetails(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	// Upstream Details() requires an account_id arg. If the caller has a
	// bundle stored AND that account_id matches one of the bundle's
	// account_bundles keys, echo the account_id back in the AccountDetails;
	// otherwise fall through to the empty-account envelope (the daemon's
	// pre-bundle and unrelated-account paths both tolerate this).
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil && accountID != "" {
		if b := store.Bundle(username); b != nil {
			if _, ok := b.AccountBundles[accountID]; ok {
				// Populate balances with the real native-XLM balance (matches
				// handleStellarBalances) so the daemon sees coherent data across
				// /details + /balances. available mirrors the balance (the
				// emulator doesn't model base reserves).
				natStroops := store.BalanceStroops(accountID)
				details := map[string]interface{}{
					"accountID":            accountID,
					"seqno":                "0",
					"balances":             append(ownedNativeBalances(natStroops), trustlineBalances(store, username, accountID)...),
					"subentryCount":        0,
					"available":            stellarAmountString(natStroops),
					"reserves":             []interface{}{},
					"unreadPayments":       store.UnreadCount(username, accountID),
					"displayCurrency":      "USD",
					"inflationDestination": nil,
				}
				if dest, ok := store.InflationDestination(username, accountID); ok {
					details["inflationDestination"] = dest
				}
				if readID := store.ReadTxID(username, accountID); readID != "" {
					details["readTransactionID"] = readID
				}
				writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
					"details": details,
				})
				return
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"details": map[string]interface{}{
			"accountID":            "",
			"seqno":                "0",
			"balances":             []interface{}{},
			"subentryCount":        0,
			"available":            "0",
			"reserves":             []interface{}{},
			"unreadPayments":       0,
			"displayCurrency":      "USD",
			"inflationDestination": nil,
		},
	})
}

// handleStellarBalances serves GET stellar/balances. When the caller's
// stellarStore bundle owns the requested account_id, returns a single
// 0-XLM native-lumens balance entry (the canonical "unfunded account"
// shape per stellar1.Balance). Without a matching account_id or with no
// bundle, returns an empty balances list — the emulator doesn't model
// Stellar network state.
func handleStellarBalances(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	balances := []interface{}{}
	accountID := r.URL.Query().Get("account_id")
	if accountID != "" {
		if stellar := stellarStoreFromCtx(r.Context()); stellar != nil {
			if b := stellar.Bundle(username); b != nil {
				if _, ok := b.AccountBundles[accountID]; ok {
					// Native XLM balance entry — daemon's stellar1.Balance
					// expects {asset: {type: "native"}, amount, limit, isAuthorized}.
					balances = append(balances, map[string]interface{}{
						"asset": map[string]interface{}{
							"type":   "native",
							"code":   "",
							"issuer": "",
						},
						"amount":       stellarAmountString(stellar.BalanceStroops(accountID)),
						"limit":        "",
						"isAuthorized": false,
					})
					// Followed by any non-native trustline balances the user
					// established via stellar/change_trustline.
					balances = append(balances, trustlineBalances(stellar, username, accountID)...)
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"balances": balances,
	})
}

// handleStellarAllDetailsPlusPayments serves GET
// stellar/all_details_plus_payments. Daemon's allDetailsPlusPaymentsRes
// decodes {res: [DetailsPlusPayments...]} — one entry per account_id in
// the caller's stellarStore bundle (sorted for deterministic test output).
// No bundle → empty array (the daemon's wallet UI treats this as
// "no wallet yet" and gates accordingly).
func handleStellarAllDetailsPlusPayments(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	res := []interface{}{}
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		if b := store.Bundle(username); b != nil {
			ids := make([]string, 0, len(b.AccountBundles))
			for id := range b.AccountBundles {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				res = append(res, ownedDetailsPlusPayments(id, username, store))
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"res": res,
	})
}

// handleStellarRecentPayments serves GET stellar/recentpayments. Daemon's
// recentPaymentsResult decodes {res: PaymentsPage} where PaymentsPage
// has a {payments, cursor, oldestUnread} shape. Returns the caller's
// recorded payments newest-first; account_id query param filters by
// sender. Without a stellarStore or matching payments, returns the
// empty page (which is also what the wallet UI's "no transactions yet"
// state expects).
func handleStellarRecentPayments(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	payments := []interface{}{}
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		for _, p := range store.PaymentsForAccount(username, accountID) {
			payments = append(payments, renderPaymentSummary(p, store.IsPaymentUnread(username, accountID, p.TxID)))
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"res": map[string]interface{}{
			"payments": payments,
		},
	})
}

// handleStellarPendingPayments serves GET stellar/pendingpayments. Daemon's
// pendingPaymentsResult decodes {res: []PaymentSummary}. Returns only the
// payments still in "pending" state (TxStatus_PENDING) — for the emulator
// that's every payment whose post used quickReturn=true, since we set
// PaymentResult.Pending accordingly. Filtered by account_id same as
// recentpayments.
func handleStellarPendingPayments(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	res := []interface{}{}
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		for _, p := range store.PaymentsForAccount(username, accountID) {
			res = append(res, renderPaymentSummary(p, store.IsPaymentUnread(username, accountID, p.TxID)))
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"res": res,
	})
}

// handleStellarLookup serves GET stellar/lookup — account_id →
// [{uid, eldest_seqno}] mapping. The daemon's stellar/remote/remote.go::
// LookupUnverified GET-decodes lookupUnverifiedResult = {users: [...]}
// where an empty users array means "no Keybase account is tied to this
// Stellar account_id". v0 returned SCNotFound (901) as an envelope
// error, which the daemon's GetDecode propagated as a generic API
// failure instead of the "no link" branch — wallet UI flows that fetch
// the sender/recipient mapping for an arbitrary address treated it as
// "server broken" rather than "address not federated through keybase".
//
// SessionType=OPTIONAL upstream; we still require identifiable caller
// for symmetry with the rest of the stellar/* family. When the queried
// account_id appears in some stored bundle's AccountBundles map, we
// resolve it back to that user's {uid, eldest_seqno} pair — wallet UI
// will then label the address with the keybase username instead of
// the raw account_id. Account_ids no bundle owns return empty users[].
func handleStellarLookup(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	resolved := []interface{}{}
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil && accountID != "" {
		if ownerName, ok := store.FindOwner(accountID); ok {
			if owner, ok := users.ByUsername(ownerName); ok {
				resolved = append(resolved, map[string]interface{}{
					"uid":          owner.UID,
					"eldest_seqno": owner.EldestSeqno,
				})
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"users": resolved,
	})
}

// handleStellarTicker serves GET stellar/ticker — exchange rate for a
// single currency. Daemon's tickerResult expects flat fields
// {price, xlm_btc, cached_at, url, currency} at top level — v0
// emitted a {rates: {}} wrapper which the daemon silently dropped.
// We don't model exchange rates; surface "0" prices and the
// requested currency from the query arg (or "USD" default).
func handleStellarTicker(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar: caller not identifiable"), nil)
		return
	}
	currency := r.URL.Query().Get("currency")
	if currency == "" {
		currency = "USD"
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"price":     "0",
		"xlm_btc":   "0",
		"cached_at": 0,
		"url":       "",
		"currency":  currency,
	})
}

// handleStellarNetworkOptions serves GET stellar/network_options
// (stellar/remote/remote.go:960). Returns the Stellar network's
// transaction parameters. Daemon decodes into stellar1.NetworkOptions
// — currently just {baseFee: <uint64>}. We return 100 stroops as a
// realistic base fee (matches stellar/config's existing
// base_fee_stroops=100).
//
// Auth: REQUIRED.
func handleStellarNetworkOptions(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/network_options: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"options": map[string]interface{}{
			"baseFee": 100,
		},
	})
}

// handleStellarTimebounds serves GET stellar/timebounds — Stellar
// transaction min/max time bounds recommendation. Daemon's
// stellar/remote/remote.go::ServerTimeboundsRecommendation
// GET-decodes the response into serverTimeboundsRes, which embeds
// stellar1.TimeboundsRecommendation = {time_now: UnixTime,
// timeout: int64 seconds} flat at the envelope. Used to bound
// outbound payment transactions so they expire if not submitted
// within the timeout window.
//
// Without a real handler the unknown-endpoint fallback would return
// NOT_FOUND and the daemon would fail any submit-payment flow that
// asks for fresh timebounds.
//
// Returns time_now=current Unix time + a generous timeout (3600s)
// so any test that drives a submit path gets viable bounds.
//
// Auth: REQUIRED.
func handleStellarTimebounds(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/timebounds: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"time_now": time.Now().Unix(),
		"timeout":  3600,
	})
}

// handleStellarPaymentDetail serves GET stellar/paymentdetail
// (stellar/remote/remote.go:574 + :592). Args: account_id (optional),
// txID. Response shape: {res: <PaymentDetails struct>}. When the
// caller has a recorded payment matching the txID query param,
// returns it wrapped under the PaymentDetails {summary, memo, ...}
// envelope. Unknown txID falls through to the empty res envelope —
// the desktop wallet treats that as "payment not found in cache"
// and re-fetches.
//
// Auth: REQUIRED.
func handleStellarPaymentDetail(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/paymentdetail: unauthenticated"), nil)
		return
	}
	txID := r.URL.Query().Get("txID")
	if store := stellarStoreFromCtx(r.Context()); store != nil && txID != "" {
		if p := store.PaymentByTxID(txID); p != nil {
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"res": map[string]interface{}{
					"summary":          renderPaymentSummary(p, store.IsPaymentUnread(username, p.SenderAccountID, p.TxID)),
					"memo":             "",
					"memoType":         "",
					"externalTxURL":    "",
					"feeCharged":       "0",
					"pathIntermediate": []interface{}{},
				},
			})
			return
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"res": map[string]interface{}{},
	})
}

// handleStellarRequestDetails serves GET stellar/requestdetails
// (stellar/remote/remote.go:750). Args: id (KeybaseRequestID).
// Response shape: {request: <RequestDetails struct>}. Looks up the
// stored request by id; unknown id falls through to an empty request
// envelope (the daemon's wallet UI shows "request not found").
// RequestStatus enum: 0=NONE, 1=OK (active), 2=CANCELED, 3=DONE.
//
// Auth: REQUIRED.
func handleStellarRequestDetails(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/requestdetails: unauthenticated"), nil)
		return
	}
	id := r.URL.Query().Get("id")
	if store := stellarStoreFromCtx(r.Context()); store != nil && id != "" {
		if req := store.RequestByID(id); req != nil {
			status := 1 // RequestStatus_OK
			if req.Cancelled {
				status = 2 // RequestStatus_CANCELED
			}
			details := map[string]interface{}{
				"id": req.ID,
				"fromUser": map[string]interface{}{
					"uid":         req.FromUID,
					"eldestSeqno": req.FromEldest,
				},
				"toAssertion":         req.ToAssertion,
				"amount":              req.Amount,
				"fromDisplayAmount":   req.Amount,
				"fromDisplayCurrency": req.Currency,
				"toDisplayAmount":     "",
				"toDisplayCurrency":   "",
				"fundingKbTxID":       "",
				"status":              status,
			}
			if req.ToUID != "" {
				details["toUser"] = map[string]interface{}{
					"uid":         req.ToUID,
					"eldestSeqno": req.ToEldest,
				}
			}
			if req.Currency != "" {
				details["currency"] = req.Currency
			}
			writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
				"request": details,
			})
			return
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"request": map[string]interface{}{},
	})
}

// handleStellarCancelRequest serves POST stellar/cancelrequest
// (stellar/remote/remote.go:770). JSON payload: {id: <request id>}.
// Cancels a pending payment request the caller initiated. Flips the
// Cancelled bit on the stored request — subsequent requestdetails
// fetches see RequestStatus_CANCELED (2). Unknown id is a no-op
// success (matches upstream behavior of "cancel-what-doesn't-exist
// returns OK").
//
// Auth: REQUIRED.
func handleStellarCancelRequest(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/cancelrequest: unauthenticated"), nil)
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	if body.ID != "" {
		if store := stellarStoreFromCtx(r.Context()); store != nil {
			store.CancelRequest(body.ID)
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarMarkAsRead serves POST stellar/markasread
// (stellar/remote/remote.go:784). JSON payload: {account_id,
// most_recent_id}. Marks transaction notifications as read up to
// the given TX ID. Records the marker in stellarStore so subsequent
// stellar/details queries echo it as readTransactionID and count
// only payments newer than the marker for unreadPayments.
//
// Auth: REQUIRED.
func handleStellarMarkAsRead(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/markasread: unauthenticated"), nil)
		return
	}
	var body struct {
		AccountID    string `json:"account_id"`
		MostRecentID string `json:"most_recent_id"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	if body.AccountID != "" && body.MostRecentID != "" {
		if store := stellarStoreFromCtx(r.Context()); store != nil {
			store.SetReadTxID(username, body.AccountID, body.MostRecentID)
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarAccountCurrency serves GET and POST
// stellar/accountcurrency (stellar/remote/remote.go:652 + :678).
// GET (read): returns {currency_display_preference: <code>} where the
// code is the per-account value last POSTed (default "USD" for accounts
// the user has never set explicitly). Both forms take account_id; the
// emulator stores the preference per (username, account_id) in
// stellarStore so two accounts under the same user can have distinct
// display currencies (matches the daemon's "per-account picker" UI).
// POST (set): {account_id, currency}; stores the value and returns OK.
//
// Auth: REQUIRED.
func handleStellarAccountCurrency(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/accountcurrency: unauthenticated"), nil)
		return
	}
	if r.Method == http.MethodPost {
		accountID := r.FormValue("account_id")
		currency := r.FormValue("currency")
		if store := stellarStoreFromCtx(r.Context()); store != nil {
			store.SetAccountCurrency(username, accountID, currency)
		}
		writeEnvelope(w, http.StatusOK, statusOK(), nil)
		return
	}
	pref := "USD"
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil && accountID != "" {
		if v, ok := store.AccountCurrency(username, accountID); ok {
			pref = v
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"currency_display_preference": pref,
	})
}

// handleStellarInflationDestinations serves GET
// stellar/inflation_destinations (stellar/remote/remote.go:941).
// Returns the list of named inflation destinations users can vote for
// (the daemon's getInflationDestinationsRes decodes {destinations:
// [PredefinedInflationDestination...]}). Backed by the seeded
// InflationDestinationRegistry; empty until the harness seeds entries
// via /__emulator/seed_inflation_destination. The chosen vote is
// recorded separately by stellar/setinflation (Step 523).
//
// Auth: REQUIRED.
func handleStellarInflationDestinations(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/inflation_destinations: unauthenticated"), nil)
		return
	}
	dests := inflationDestinations.All()
	wire := make([]interface{}, 0, len(dests))
	for _, d := range dests {
		wire = append(wire, map[string]interface{}{
			"tag":         d.Tag,
			"name":        d.Name,
			"recommended": d.Recommended,
			"accountID":   d.AccountID,
			"url":         d.Url,
		})
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"destinations": wire,
	})
}

// handleStellarDetailsPlusPayments serves GET
// stellar/details_plus_payments (stellar/remote/remote.go:978).
// Combined account-details + recent-payments fetch for the wallet
// landing screen. Args: account_id, include_advanced.
// Response shape: {res: <DetailsPlusPayments>}. When the caller's
// stellarStore bundle owns the requested account_id, returns a
// populated DetailsPlusPayments (details with accountID echo +
// single native-XLM zero balance, empty recentPayments page, empty
// pendingPayments). Without a bundle / unrelated account_id, returns
// an empty res envelope (decoded as zero-valued struct daemon-side).
//
// Auth: REQUIRED.
func handleStellarDetailsPlusPayments(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/details_plus_payments: unauthenticated"), nil)
		return
	}
	accountID := r.URL.Query().Get("account_id")
	if store := stellarStoreFromCtx(r.Context()); store != nil && accountID != "" {
		if b := store.Bundle(username); b != nil {
			if _, ok := b.AccountBundles[accountID]; ok {
				writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
					"res": ownedDetailsPlusPayments(accountID, username, store),
				})
				return
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"res": map[string]interface{}{},
	})
}

// ownedDetailsPlusPayments builds the camelCase DetailsPlusPayments
// envelope (stellar1.DetailsPlusPayments = {details, recentPayments,
// pendingPayments}) for an account_id whose bundle is owned by the
// caller. Used by both stellar/details_plus_payments and
// stellar/all_details_plus_payments. Mirrors the per-endpoint owned-
// account shapes already returned by handleStellarDetails (camelCase
// AccountDetails) + handleStellarBalances (single native-XLM 0 entry).
//
// When a non-nil stellarStore is passed, recentPayments + pendingPayments
// surface the user's recorded sends for the given account_id (newest-
// first). nil store → empty arrays (the legacy wallet-less-test shape).
func ownedDetailsPlusPayments(accountID, username string, store *StellarStore) map[string]interface{} {
	recent := []interface{}{}
	pending := []interface{}{}
	var natStroops int64
	if store != nil {
		natStroops = store.BalanceStroops(accountID)
		for _, p := range store.PaymentsForAccount(username, accountID) {
			summary := renderPaymentSummary(p, store.IsPaymentUnread(username, accountID, p.TxID))
			recent = append(recent, summary)
			pending = append(pending, summary)
		}
	}
	return map[string]interface{}{
		"details": map[string]interface{}{
			"accountID":            accountID,
			"seqno":                "0",
			"balances":             ownedNativeBalances(natStroops),
			"subentryCount":        0,
			"available":            stellarAmountString(natStroops),
			"reserves":             []interface{}{},
			"unreadPayments":       0,
			"displayCurrency":      "USD",
			"inflationDestination": nil,
		},
		"recentPayments": map[string]interface{}{
			"payments": recent,
		},
		"pendingPayments": pending,
	}
}

// renderPaymentSummary dispatches between PaymentSummaryDirect and
// PaymentSummaryRelay based on StoredPayment.Type. "relay" → typ:3
// RELAY; everything else (direct, path, multi, empty) → typ:2 DIRECT.
// Used by the four read endpoints that surface recorded payments.
// `unread` is the per-payment bit upstream's PaymentSummaryDirect /
// PaymentSummaryRelay carry (true iff the payment is newer than
// the caller's stellar/markasread marker for the sender account_id).
func renderPaymentSummary(p *StoredPayment, unread bool) map[string]interface{} {
	if p == nil {
		return map[string]interface{}{}
	}
	if p.Type == "relay" {
		return paymentSummaryRelay(p, unread)
	}
	return paymentSummaryDirect(p, unread)
}

// paymentSummaryDirect renders a StoredPayment as the camelCase
// stellar1.PaymentSummary{typ:DIRECT, direct:<PaymentSummaryDirect>}
// envelope the daemon's decoder expects. Fields not modeled by the
// emulator (rtime, fee, source/asset/...) are zero-valued. The
// SummaryType_DIRECT discriminator is 2 per stellar1/remote.go's
// PaymentSummaryType enum.
func paymentSummaryDirect(p *StoredPayment, unread bool) map[string]interface{} {
	if p == nil {
		return map[string]interface{}{}
	}
	from := map[string]interface{}{
		"uid":         p.FromUID,
		"eldestSeqno": p.FromEldestSeqno,
	}
	var to interface{}
	if p.ToUID != "" {
		to = map[string]interface{}{
			"uid":         p.ToUID,
			"eldestSeqno": p.ToEldestSeqno,
		}
	}
	asset := map[string]interface{}{
		"type":   "native",
		"code":   "",
		"issuer": "",
	}
	return map[string]interface{}{
		"typ": 2, // PaymentSummaryType_DIRECT
		"direct": map[string]interface{}{
			"kbTxID":              p.KbTxID,
			"txID":                p.TxID,
			"txStatus":            2, // TransactionStatus_PENDING; matches PaymentResult.Pending
			"txErrMsg":            "",
			"fromStellar":         p.SenderAccountID,
			"from":                from,
			"fromDeviceID":        p.FromDeviceID,
			"toStellar":           p.ToAccountID,
			"to":                  to,
			"amount":              p.Amount,
			"asset":               asset,
			"displayAmount":       p.DisplayAmount,
			"displayCurrency":     p.DisplayCurrency,
			"noteB64":             p.NoteB64,
			"fromDisplayAmount":   p.DisplayAmount,
			"fromDisplayCurrency": p.DisplayCurrency,
			"toDisplayAmount":     "",
			"toDisplayCurrency":   "",
			"ctime":               p.CtimeMs,
			"rtime":               p.CtimeMs,
			"cursorToken":         "",
			"unread":              unread,
			"fromPrimary":         true,
			"batchID":             p.BatchID,
			"fromAirdrop":         false,
			"sourceAmountMax":     "",
			"sourceAmountActual":  "",
			"sourceAsset":         asset,
		},
	}
}

// paymentSummaryRelay renders a relay-typed StoredPayment as the
// camelCase stellar1.PaymentSummary{typ:RELAY, relay:<PaymentSummary
// Relay>} envelope. Used by recentpayments + pendingpayments +
// paymentdetail + details_plus_payments when StoredPayment.Type ==
// "relay". Mirrors stellar1.PaymentSummaryRelay's fields per
// protocol/stellar1/remote.go.
func paymentSummaryRelay(p *StoredPayment, unread bool) map[string]interface{} {
	if p == nil {
		return map[string]interface{}{}
	}
	from := map[string]interface{}{
		"uid":         p.FromUID,
		"eldestSeqno": p.FromEldestSeqno,
	}
	var to interface{}
	if p.ToUID != "" {
		to = map[string]interface{}{
			"uid":         p.ToUID,
			"eldestSeqno": p.ToEldestSeqno,
		}
	}
	var claim interface{}
	if p.Claimed {
		claim = map[string]interface{}{
			"txID":      p.ClaimStellarID,
			"txStatus":  3, // TransactionStatus_SUCCESS — the claim landed
			"txErrMsg":  "",
			"dir":       p.ClaimDir,
			"toStellar": p.RelayAccount, // claim swept INTO the relay funder
			"to": map[string]interface{}{
				"uid":         p.ClaimerUID,
				"eldestSeqno": p.ClaimerEldest,
			},
		}
	}
	return map[string]interface{}{
		"typ": 3, // PaymentSummaryType_RELAY
		"relay": map[string]interface{}{
			"kbTxID":          p.KbTxID,
			"txID":            p.TxID,
			"txStatus":        2, // TransactionStatus_PENDING
			"txErrMsg":        "",
			"fromStellar":     p.SenderAccountID,
			"from":            from,
			"fromDeviceID":    p.FromDeviceID,
			"to":              to,
			"toAssertion":     p.ToAssertion,
			"relayAccount":    p.RelayAccount,
			"amount":          p.Amount,
			"displayAmount":   p.DisplayAmount,
			"displayCurrency": p.DisplayCurrency,
			"ctime":           p.CtimeMs,
			"rtime":           p.CtimeMs,
			"boxB64":          p.BoxB64,
			"teamID":          p.TeamID,
			"claim":           claim,
			"batchID":         p.BatchID,
			"fromAirdrop":     false,
			"unread":          unread,
		},
	}
}

// ownedNativeBalances returns the native-XLM Balance slice — one entry with
// asset.type=native and the given balance (stroops). Daemon's stellar1.Balance
// decoder expects {asset, amount, limit, isAuthorized}.
func ownedNativeBalances(stroops int64) []interface{} {
	return []interface{}{
		map[string]interface{}{
			"asset": map[string]interface{}{
				"type":   "native",
				"code":   "",
				"issuer": "",
			},
			"amount":       stellarAmountString(stroops),
			"limit":        "",
			"isAuthorized": false,
		},
	}
}

// handleStellarFuzzyAssetSearch serves GET stellar/fuzzy_asset_search
// (stellar/remote/remote.go:1151). Args: search_string. Response:
// {matches: [<Asset>...]} (the daemon's fuzzyAssetSearchResult.Assets
// has json tag "matches"). Returns the seeded assets whose
// code/issuer/issuerName/verifiedDomain contain the search string
// (case-insensitive); empty search_string matches everything.
//
// Auth: REQUIRED.
func handleStellarFuzzyAssetSearch(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/fuzzy_asset_search: unauthenticated"), nil)
		return
	}
	matches := stellarAssets.Search(r.URL.Query().Get("search_string"))
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"matches": stellarAssetsToWire(matches),
	})
}

// stellarAssetsToWire converts a slice of StellarAsset to the []interface{}
// of maps writeEnvelope serializes. Shared by list_popular_assets +
// fuzzy_asset_search so both surfaces emit identical asset shapes.
func stellarAssetsToWire(assets []StellarAsset) []interface{} {
	out := make([]interface{}, 0, len(assets))
	for _, a := range assets {
		out = append(out, map[string]interface{}{
			"type":           a.Type,
			"code":           a.Code,
			"issuer":         a.Issuer,
			"verifiedDomain": a.VerifiedDomain,
			"issuerName":     a.IssuerName,
			"desc":           a.Desc,
			"infoUrl":        a.InfoUrl,
		})
	}
	return out
}

// handleStellarListPopularAssets serves GET stellar/list_popular_assets
// (stellar/remote/remote.go:1172). Returns the curated list of popular
// Stellar assets shown in the "add trustline" picker. Response:
// {assets: [<Asset>...], totalCount: N} (the daemon's popularAssetsResult
// decodes both). Backed by the seeded StellarAssetRegistry; empty until
// the harness seeds assets via /__emulator/seed_stellar_asset.
//
// Auth: REQUIRED.
func handleStellarListPopularAssets(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/list_popular_assets: unauthenticated"), nil)
		return
	}
	all := stellarAssets.All()
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"assets":     stellarAssetsToWire(all),
		"totalCount": len(all),
	})
}

// handleStellarSetInflation serves POST stellar/setinflation
// (stellar/remote/remote.go:923). The real daemon posts only `sig`,
// the signed transaction envelope for the SetOptions(inflation_
// destination=…) op — the destination address lives inside the XDR,
// which the emulator does not decode. So the probe additionally
// supplies account_id + destination form fields and we record the
// vote into stellarStore keyed by (username, account_id). Same
// derive-rather-than-parse precedent as StoredPayment.SenderAccountID.
// The chosen destination is surfaced back through
// stellar/details.inflationDestination so the wallet UI's "you're
// voting for X" panel reads it back.
//
// Auth: REQUIRED.
func handleStellarSetInflation(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/setinflation: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	accountID := r.FormValue("account_id")
	dest := r.FormValue("destination")
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		store.SetInflationDestination(username, accountID, dest)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarChangeTrustline serves POST stellar/change_trustline
// (stellar/remote/remote.go:1086). The real daemon posts only `sig`,
// the signed ChangeTrust op envelope — the asset + issuer + limit live
// inside the XDR we don't decode. So the probe additionally supplies
// account_id + asset + issuer + limit form fields and we record the
// trustline into stellarStore. A limit of "0" deletes the trustline
// (the daemon's DeleteTrustlineLocal posts a ChangeTrust with limit 0).
// Same derive-rather-than-parse precedent as inflationDest. Surfaced
// back as a non-native Balance entry in stellar/balances + details, so
// the daemon's GetTrustlinesLocal (Balances minus native XLM) sees it.
//
// Auth: REQUIRED.
func handleStellarChangeTrustline(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/change_trustline: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	accountID := r.FormValue("account_id")
	asset := r.FormValue("asset")
	issuer := r.FormValue("issuer")
	limit := r.FormValue("limit")
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		store.SetTrustline(username, accountID, asset, issuer, limit)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// trustlineAssetType returns the stellar1.Asset type string for an asset
// code: "credit_alphanum4" for codes up to 4 chars, "credit_alphanum12"
// otherwise (matching protocol/stellar1/extras.go). Native XLM never
// flows through here.
func trustlineAssetType(code string) string {
	if len(code) <= 4 {
		return "credit_alphanum4"
	}
	return "credit_alphanum12"
}

// trustlineBalances builds the non-native Balance entries for the
// (username, accountID)'s stored trustlines, in insertion order. Each is
// a stellar1.Balance with a credit asset + "0" amount (unfunded) + the
// trust limit. Returns an empty slice when there are none. Shared by
// handleStellarBalances + handleStellarDetails so both surfaces agree.
func trustlineBalances(store *StellarStore, username, accountID string) []interface{} {
	if store == nil {
		return nil
	}
	tls := store.Trustlines(username, accountID)
	out := make([]interface{}, 0, len(tls))
	for _, t := range tls {
		out = append(out, map[string]interface{}{
			"asset": map[string]interface{}{
				"type":   trustlineAssetType(t.Asset),
				"code":   t.Asset,
				"issuer": t.Issuer,
			},
			"amount":       stellarAmountString(store.AssetBalanceStroops(accountID, t.Asset, t.Issuer)),
			"limit":        t.Limit,
			"isAuthorized": true,
		})
	}
	return out
}

// handleStellarPostAnyTransaction serves POST
// stellar/postanytransaction (stellar/remote/remote.go:1134).
// Generic submit-signed-tx endpoint — the daemon uses this for
// ops we haven't specialized routes for. Args: sig (signed tx
// envelope). Accept-and-discard.
//
// Auth: REQUIRED.
func handleStellarPostAnyTransaction(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/postanytransaction: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarFindPaymentPath serves POST stellar/findpaymentpath
// (stellar/remote/remote.go:1105). JSON payload: {query:
// PaymentPathQuery}. Returns {result: PaymentPath} with the
// cheapest path from source asset to destination asset. The
// emulator has no horizon connection; return an empty result
// envelope. Daemon's caller treats that as "no path found" and
// the UI shows the user can't send through that asset pair.
//
// Auth: REQUIRED.
func handleStellarFindPaymentPath(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/findpaymentpath: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": map[string]interface{}{},
	})
}

// handleStellarAcquireAutoClaimLock serves POST
// stellar/acquireautoclaimlock (stellar/remote/remote.go:465). The
// daemon's AutoClaimRunner.step posts here to serialize relay-claim
// attempts across that user's devices: the device that gets a
// non-empty token wins the round and drives the claim; siblings get
// an empty token ("lock is busy" — see stellar/autoclaim.go:110)
// and snooze.
//
// Response shape: {result: <lock token>}. Empty `result` ⇒ another
// device already holds the lock for this user. The daemon stores
// the returned token and passes it back to
// stellar/releaseautoclaimlock when it's done with the round.
//
// Before this change the handler returned a hardcoded {result: ""}
// every call — so every AutoClaimRunner.step posted, got empty
// token, decided "lock is busy", and never advanced. The relay-
// claim path landed via Step 457's direct probe but the daemon's
// background autoclaim loop was effectively dead.
//
// Auth: REQUIRED.
func handleStellarAcquireAutoClaimLock(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/acquireautoclaimlock: unauthenticated"), nil)
		return
	}
	token := ""
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		token = store.AcquireAutoClaimLock(username)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": token,
	})
}

// handleStellarReleaseAutoClaimLock serves POST
// stellar/releaseautoclaimlock (stellar/remote/remote.go:478). JSON
// payload: {token}. The daemon's AutoClaimRunner.step calls this
// from a deferred lambda after every step round to free the lock —
// passing the token it received from
// stellar/acquireautoclaimlock.
//
// We release only if the supplied token matches the one we issued.
// Stale-token releases stay no-ops (the lock keeps its current
// holder) so a buggy daemon double-release racing with a fresh
// acquire on the same user can't surprise-free the new holder's
// lock. The response is a bare OK envelope either way — the
// daemon's libkb.AppStatusEmbed-only decode doesn't care about
// release success vs. token mismatch.
//
// Auth: REQUIRED.
func handleStellarReleaseAutoClaimLock(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/releaseautoclaimlock: unauthenticated"), nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var payload struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &payload)
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		store.ReleaseAutoClaimLock(username, payload.Token)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarAirdropRegister serves POST stellar/airdrop/register
// (stellar/remote/remote.go:1031). The daemon's stellar UI POSTs
// here when the user clicks "join airdrop" (with remove=false) or
// "leave airdrop" (with remove=true). The per-user bit is read
// back by stellar/airdrop/status_check.AlreadyRegistered and by
// user/card.airdrop_registered → UserCard.RegisteredForAirdrop
// (libkb/user_card.go:73).
//
// Auth: REQUIRED.
func handleStellarAirdropRegister(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/airdrop/register: unauthenticated"), nil)
		return
	}
	_ = r.ParseForm()
	remove := r.FormValue("remove") == "true" || r.FormValue("remove") == "1"
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		store.SetAirdropRegistered(username, !remove)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), nil)
}

// handleStellarAirdropStatusCheck serves GET stellar/airdrop/
// status_check (stellar/remote/remote.go:1071). Returns the
// AirdropStatusAPI envelope:
//
//	{already_registered, qualifications: {qualifies_overall,
//	  has_enough_devices, service_checks: {}},
//	 airdrop_cfg: <AirConfig>}
//
// already_registered comes from the per-user store. Qualifications
// + airdrop_cfg are zero-valued — the emulator doesn't model the
// device-count / service-link qualifying logic, but the daemon's
// decoder reads zero for both as "doesn't qualify" which is fine
// for our test users.
//
// Auth: REQUIRED.
func handleStellarAirdropStatusCheck(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/airdrop/status_check: unauthenticated"), nil)
		return
	}
	registered := false
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		registered = store.AirdropRegistered(username)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"already_registered": registered,
		"qualifications": map[string]interface{}{
			"qualifies_overall":  false,
			"has_enough_devices": false,
			"service_checks":     map[string]interface{}{},
		},
		"airdrop_cfg": map[string]interface{}{
			"min_active_devices":        0,
			"min_active_devices_title":  "",
			"account_creation_title":    "",
			"account_creation_subtitle": "",
			"account_used":              "",
		},
	})
}

// handleStellarAirdropDetails serves GET stellar/airdrop/details
// (stellar/remote/remote.go:1017). Returns {is_promoted, details,
// disclaimer}. Currently the emulator never promotes the airdrop —
// is_promoted:false signals the wallet UI to keep the join-airdrop
// CTA hidden. details + disclaimer are RawMessage on the daemon
// side and we ship "{}" empty objects; the daemon stringifies them
// for display.
//
// Auth: REQUIRED.
func handleStellarAirdropDetails(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	if _, ok := identifyCaller(r, users, sessions); !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/airdrop/details: unauthenticated"), nil)
		return
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"is_promoted": false,
		"details":     map[string]interface{}{},
		"disclaimer":  map[string]interface{}{},
	})
}

// handleStellarSubmitPayment serves POST stellar/submitpayment
// (stellar/remote/remote.go:390). The daemon posts a signed
// PaymentDirectPost (the user-to-user direct send path). JSON
// payload: {payment: <PaymentDirectPost>}. Response shape:
// {payment_result: <PaymentResult>}.
//
// The emulator has no horizon connection so it can't validate the
// signed Stellar transaction. We do, however, record the post in the
// stellarStore so that follow-up GET stellar/recentpayments /
// stellar/pendingpayments / stellar/paymentdetail return a coherent
// history rather than an empty page — the wallet UI's "did my send
// land?" loop now sees the payment immediately.
//
// PaymentDirectPost has no senderAccountID field (it's encoded inside
// the opaque SignedTransaction XDR blob) so we attribute the payment
// to the user's bundle's first sorted account_id via
// StellarStore.PrimaryAccountID — good enough for integration tests
// where users carry a single account each. quickReturn=false flips
// PaymentResult.Pending=true; quickReturn=true leaves it false.
//
// Auth: REQUIRED.
func handleStellarSubmitPayment(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitpayment: unauthenticated"), nil)
		return
	}
	var body struct {
		Payment struct {
			FromDeviceID string `json:"fromDeviceID"`
			To           *struct {
				UID         string `json:"uid"`
				EldestSeqno int    `json:"eldestSeqno"`
			} `json:"to,omitempty"`
			DisplayAmount     string `json:"displayAmount"`
			DisplayCurrency   string `json:"displayCurrency"`
			NoteB64           string `json:"noteB64"`
			SignedTransaction string `json:"signedTransaction"`
			QuickReturn       bool   `json:"quickReturn"`
			BatchID           string `json:"batchID"`
		} `json:"payment"`
	}
	if r.Body != nil {
		// Best-effort decode; an empty/garbage body still produces a usable
		// PaymentResult so upstream callers that only care about the result
		// shape (the smoke-probe at Step 426) don't regress.
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	caller, _ := users.ByUsername(username)
	txID := randomHex(32)
	kbTxID := randomHex(16)
	stored := &StoredPayment{
		KbTxID:            kbTxID,
		TxID:              txID,
		FromDeviceID:      body.Payment.FromDeviceID,
		DisplayAmount:     body.Payment.DisplayAmount,
		DisplayCurrency:   body.Payment.DisplayCurrency,
		NoteB64:           body.Payment.NoteB64,
		SignedTransaction: body.Payment.SignedTransaction,
		BatchID:           body.Payment.BatchID,
		CtimeMs:           time.Now().UnixMilli(),
	}
	if caller != nil {
		stored.FromUID = caller.UID
		stored.FromEldestSeqno = caller.EldestSeqno
	}
	if body.Payment.To != nil {
		stored.ToUID = body.Payment.To.UID
		stored.ToEldestSeqno = body.Payment.To.EldestSeqno
	}
	senderAccountID := ""
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		senderAccountID = store.PrimaryAccountID(username)
		stored.SenderAccountID = senderAccountID
		// Real balance bookkeeping: the XLM amount + destinations are inside the
		// signed XDR. Parse them and move money — debit the tx source by the sum
		// of the sent amounts plus the network fee, credit each destination. If
		// the envelope isn't parseable we just record the payment (prior
		// behavior), so a malformed/absent tx never breaks the call.
		if src, moves, fee, parsed := parseStellarPayment(body.Payment.SignedTransaction); parsed {
			// Only move money out of an account the caller owns (it is in
			// the caller's own wallet bundle) and whose key signed the
			// transaction, and only by positive amounts: the envelope's
			// source is otherwise just a client-chosen string.
			if !store.OwnsAccount(username, src) || !stellarTxSignedBy(body.Payment.SignedTransaction, src) {
				writeEnvelope(w, http.StatusOK,
					statusErr(SCInputError, "INPUT_ERROR", "stellar/submitpayment: source account not owned by caller or transaction not signed by it"), nil)
				return
			}
			for _, m := range moves {
				if m.stroops <= 0 {
					writeEnvelope(w, http.StatusOK,
						statusErr(SCInputError, "INPUT_ERROR", "stellar/submitpayment: amount must be positive"), nil)
					return
				}
			}
			debitAccount := src
			// The network fee is always native XLM.
			store.Debit(debitAccount, fee)
			for _, m := range moves {
				if m.assetCode == "" {
					store.Debit(debitAccount, m.stroops)
					store.Credit(m.dest, m.stroops)
				} else {
					store.DebitAsset(debitAccount, m.assetCode, m.assetIssuer, m.stroops)
					store.CreditAsset(m.dest, m.assetCode, m.assetIssuer, m.stroops)
				}
			}
			if len(moves) > 0 {
				stored.Amount = stellarAmountString(moves[0].stroops)
				stored.SenderAccountID = debitAccount
				senderAccountID = debitAccount
			}
		}
		store.RecordPayment(username, stored)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"payment_result": map[string]interface{}{
			"senderAccountID": senderAccountID,
			"keybaseID":       kbTxID,
			"stellarID":       txID,
			"pending":         !body.Payment.QuickReturn,
		},
	})
}

// handleStellarSubmitRelayPayment serves POST
// stellar/submitrelaypayment (stellar/remote/remote.go:406). Used
// when the recipient is a username (not a stellar account) — the
// daemon mints a temporary relay account and the recipient claims
// the balance after their first wallet provision. JSON payload:
// {payment: <PaymentRelayPost>}. Response: {payment_result:
// PaymentResult}.
//
// Records the post into stellarStore as Type="relay" so recentpayments
// renders it as PaymentSummaryRelay (typ:3) with ToAssertion +
// RelayAccount + TeamID + BoxB64 captured.
//
// Auth: REQUIRED.
func handleStellarSubmitRelayPayment(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitrelaypayment: unauthenticated"), nil)
		return
	}
	var body struct {
		Payment struct {
			FromDeviceID string `json:"fromDeviceID"`
			To           *struct {
				UID         string `json:"uid"`
				EldestSeqno int    `json:"eldestSeqno"`
			} `json:"to,omitempty"`
			ToAssertion       string `json:"toAssertion"`
			RelayAccount      string `json:"relayAccount"`
			TeamID            string `json:"teamID"`
			DisplayAmount     string `json:"displayAmount"`
			DisplayCurrency   string `json:"displayCurrency"`
			BoxB64            string `json:"boxB64"`
			SignedTransaction string `json:"signedTransaction"`
			QuickReturn       bool   `json:"quickReturn"`
			BatchID           string `json:"batchID"`
		} `json:"payment"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	stored := buildStoredPayment(username, users, r.Context(), storedPaymentInput{
		Type:              "relay",
		FromDeviceID:      body.Payment.FromDeviceID,
		ToUID:             ifPtrUID(body.Payment.To),
		ToEldest:          ifPtrEldest(body.Payment.To),
		DisplayAmount:     body.Payment.DisplayAmount,
		DisplayCurrency:   body.Payment.DisplayCurrency,
		SignedTransaction: body.Payment.SignedTransaction,
		BatchID:           body.Payment.BatchID,
		ToAssertion:       body.Payment.ToAssertion,
		RelayAccount:      body.Payment.RelayAccount,
		TeamID:            body.Payment.TeamID,
		BoxB64:            body.Payment.BoxB64,
	})
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"payment_result": map[string]interface{}{
			"senderAccountID": stored.SenderAccountID,
			"keybaseID":       stored.KbTxID,
			"stellarID":       stored.TxID,
			"pending":         !body.Payment.QuickReturn,
		},
	})
}

// handleStellarSubmitPathPayment serves POST
// stellar/submitpathpayment (stellar/remote/remote.go:1121).
// Cross-asset send through a payment path. JSON payload: {payment:
// <PathPaymentPost>}. Response: {payment_result: <PaymentResult>}.
// Recorded as Type="path"; renders as PaymentSummaryDirect (the
// daemon's payment summary cache groups path payments under DIRECT).
//
// Auth: REQUIRED.
func handleStellarSubmitPathPayment(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitpathpayment: unauthenticated"), nil)
		return
	}
	var body struct {
		Payment struct {
			FromDeviceID string `json:"fromDeviceID"`
			To           *struct {
				UID         string `json:"uid"`
				EldestSeqno int    `json:"eldestSeqno"`
			} `json:"to,omitempty"`
			NoteB64           string `json:"noteB64"`
			SignedTransaction string `json:"signedTransaction"`
			QuickReturn       bool   `json:"quickReturn"`
		} `json:"payment"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	stored := buildStoredPayment(username, users, r.Context(), storedPaymentInput{
		Type:              "path",
		FromDeviceID:      body.Payment.FromDeviceID,
		ToUID:             ifPtrUID(body.Payment.To),
		ToEldest:          ifPtrEldest(body.Payment.To),
		NoteB64:           body.Payment.NoteB64,
		SignedTransaction: body.Payment.SignedTransaction,
	})
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"payment_result": map[string]interface{}{
			"senderAccountID": stored.SenderAccountID,
			"keybaseID":       stored.KbTxID,
			"stellarID":       stored.TxID,
			"pending":         !body.Payment.QuickReturn,
		},
	})
}

// handleStellarSubmitMultiPayment serves POST
// stellar/submitmultipayment (stellar/remote/remote.go:427).
// Multi-leg transaction (e.g. a transaction with multiple payment
// ops). JSON payload: {payment: <PaymentMultiPost>}. Response:
// {submit_multi_result: <SubmitMultiRes>} — the daemon's
// SubmitMultiRes is just {txID}. Recorded as Type="multi"; the
// summary lists the synthesized txID, FromDeviceID + BatchID.
//
// Auth: REQUIRED.
func handleStellarSubmitMultiPayment(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitmultipayment: unauthenticated"), nil)
		return
	}
	var body struct {
		Payment struct {
			FromDeviceID      string `json:"fromDeviceID"`
			SignedTransaction string `json:"signedTransaction"`
			BatchID           string `json:"batchID"`
		} `json:"payment"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	stored := buildStoredPayment(username, users, r.Context(), storedPaymentInput{
		Type:              "multi",
		FromDeviceID:      body.Payment.FromDeviceID,
		SignedTransaction: body.Payment.SignedTransaction,
		BatchID:           body.Payment.BatchID,
	})
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"submit_multi_result": map[string]interface{}{
			"txID": stored.TxID,
		},
	})
}

// storedPaymentInput is the shared input shape for the four submit-*
// handlers. buildStoredPayment normalizes synthesis + attribution +
// recording across them so the four send paths produce coherent
// recentpayments entries.
type storedPaymentInput struct {
	Type              string
	FromDeviceID      string
	ToUID             string
	ToEldest          int
	DisplayAmount     string
	DisplayCurrency   string
	NoteB64           string
	SignedTransaction string
	BatchID           string
	ToAssertion       string
	RelayAccount      string
	TeamID            string
	BoxB64            string
}

func buildStoredPayment(username string, users *UserStore, ctx context.Context, in storedPaymentInput) *StoredPayment {
	caller, _ := users.ByUsername(username)
	p := &StoredPayment{
		Type:              in.Type,
		KbTxID:            randomHex(16),
		TxID:              randomHex(32),
		FromDeviceID:      in.FromDeviceID,
		ToUID:             in.ToUID,
		ToEldestSeqno:     in.ToEldest,
		DisplayAmount:     in.DisplayAmount,
		DisplayCurrency:   in.DisplayCurrency,
		NoteB64:           in.NoteB64,
		SignedTransaction: in.SignedTransaction,
		BatchID:           in.BatchID,
		ToAssertion:       in.ToAssertion,
		RelayAccount:      in.RelayAccount,
		TeamID:            in.TeamID,
		BoxB64:            in.BoxB64,
		CtimeMs:           time.Now().UnixMilli(),
	}
	if caller != nil {
		p.FromUID = caller.UID
		p.FromEldestSeqno = caller.EldestSeqno
	}
	if store := stellarStoreFromCtx(ctx); store != nil {
		p.SenderAccountID = store.PrimaryAccountID(username)
		store.RecordPayment(username, p)
	}
	return p
}

func ifPtrUID(p *struct {
	UID         string `json:"uid"`
	EldestSeqno int    `json:"eldestSeqno"`
}) string {
	if p == nil {
		return ""
	}
	return p.UID
}

func ifPtrEldest(p *struct {
	UID         string `json:"uid"`
	EldestSeqno int    `json:"eldestSeqno"`
}) int {
	if p == nil {
		return 0
	}
	return p.EldestSeqno
}

// handleStellarSubmitRelayClaim serves POST stellar/submitrelayclaim
// (stellar/remote/remote.go:448). Claims a relay payment after the
// recipient provisions a wallet. JSON payload: {claim:
// <RelayClaimPost>}: {keybaseID, dir, signedTransaction,
// autoClaimToken?}. Response: {claim_result: {claimStellarID}}.
//
// Flips Claimed=true on the relay payment whose KbTxID matches the
// post's keybaseID, stamping the claimer (the calling user) +
// synthesized claim stellarID + direction. Subsequent paymentdetail /
// recentpayments queries surface the populated claim object inside
// the PaymentSummaryRelay envelope; nextautoclaim no longer returns
// it. Unknown keybaseID is a no-op success (returns a fresh
// claimStellarID so the daemon's caller still finds a valid envelope).
//
// Auth: REQUIRED.
func handleStellarSubmitRelayClaim(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitrelayclaim: unauthenticated"), nil)
		return
	}
	var body struct {
		Claim struct {
			KeybaseID         string `json:"keybaseID"`
			Dir               int    `json:"dir"`
			SignedTransaction string `json:"signedTransaction"`
		} `json:"claim"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	claimStellarID := randomHex(32)
	if store := stellarStoreFromCtx(r.Context()); store != nil && body.Claim.KeybaseID != "" {
		claimer, _ := users.ByUsername(username)
		var uid string
		var eldest int
		if claimer != nil {
			uid = claimer.UID
			eldest = claimer.EldestSeqno
		}
		store.RecordClaim(body.Claim.KeybaseID, uid, eldest, claimStellarID, body.Claim.Dir)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"claim_result": map[string]interface{}{
			"claimStellarID": claimStellarID,
		},
	})
}

// handleStellarNextAutoClaim serves POST stellar/nextautoclaim
// (stellar/remote/remote.go:498). The daemon polls this for the next
// pending relay-payment claim to process. Response: {result:
// *AutoClaim} where AutoClaim = {kbTxID}.
//
// Returns the oldest unclaimed relay payment whose ToUID matches the
// caller. Once the caller posts submitrelayclaim for the returned
// kbTxID, subsequent polls skip it (Claimed bit flips). result:null
// means no work pending (no targeted relay payments left).
//
// Auth: REQUIRED.
func handleStellarNextAutoClaim(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/nextautoclaim: unauthenticated"), nil)
		return
	}
	var result interface{}
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		caller, _ := users.ByUsername(username)
		if caller != nil {
			if p := store.PendingRelayClaimForUser(caller.UID); p != nil {
				result = map[string]interface{}{
					"kbTxID": p.KbTxID,
				}
			}
		}
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"result": result,
	})
}

// handleStellarSubmitRequest serves POST stellar/submitrequest
// (stellar/remote/remote.go:730). Posts a new payment request
// (one user asks another to pay them). JSON payload: {request:
// RequestPost}. Returns {request_id: KeybaseRequestID}.
//
// Records the post into stellarStore.requests keyed by the
// synthesized 16-hex KeybaseRequestID. requestdetails reads it back;
// cancelrequest flips its Cancelled bit. The wallet UI's "you asked
// for / they asked you for" feeds both surfaces now resolve to the
// same record.
//
// Auth: REQUIRED.
func handleStellarSubmitRequest(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions) {
	username, ok := identifyCaller(r, users, sessions)
	if !ok {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCBadSession, "BAD_SESSION", "stellar/submitrequest: unauthenticated"), nil)
		return
	}
	var body struct {
		Request struct {
			ToUser *struct {
				UID         string `json:"uid"`
				EldestSeqno int    `json:"eldestSeqno"`
			} `json:"toUser,omitempty"`
			ToAssertion string `json:"toAssertion"`
			Amount      string `json:"amount"`
			Asset       *struct {
				Type   string `json:"type"`
				Code   string `json:"code"`
				Issuer string `json:"issuer"`
			} `json:"asset,omitempty"`
			Currency *string `json:"currency,omitempty"`
		} `json:"request"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	id := randomHex(8) // 16-hex chars; matches KeybaseRequestID width
	caller, _ := users.ByUsername(username)
	rec := &StoredRequest{
		ID:           id,
		FromUsername: username,
		ToAssertion:  body.Request.ToAssertion,
		Amount:       body.Request.Amount,
		CtimeMs:      time.Now().UnixMilli(),
	}
	if caller != nil {
		rec.FromUID = caller.UID
		rec.FromEldest = caller.EldestSeqno
	}
	if body.Request.ToUser != nil {
		rec.ToUID = body.Request.ToUser.UID
		rec.ToEldest = body.Request.ToUser.EldestSeqno
	}
	if body.Request.Asset != nil {
		rec.Asset = body.Request.Asset.Type
		if body.Request.Asset.Type != "native" && body.Request.Asset.Code != "" {
			rec.Asset = body.Request.Asset.Code
		}
	}
	if body.Request.Currency != nil {
		rec.Currency = *body.Request.Currency
	}
	if store := stellarStoreFromCtx(r.Context()); store != nil {
		store.RecordRequest(rec)
	}
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"request_id": id,
	})
}
