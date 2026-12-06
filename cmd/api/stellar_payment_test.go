// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stellar/go/keypair"
	"github.com/stellar/go/network"
	"github.com/stellar/go/txnbuild"
	"github.com/stellar/go/xdr"
)

const xlm = int64(10_000_000) // stroops per XLM

// buildPaymentTx builds a signed native-XLM payment transaction (src -> dest,
// amount XLM) and returns its base64 XDR — exactly the shape the daemon posts as
// payment.signedTransaction.
func buildPaymentTx(t *testing.T, src *keypair.Full, dest, amountXLM string) string {
	t.Helper()
	srcAccount := txnbuild.NewSimpleAccount(src.Address(), 1)
	tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
		SourceAccount:        &srcAccount,
		IncrementSequenceNum: true,
		Operations: []txnbuild.Operation{&txnbuild.Payment{
			Destination: dest,
			Amount:      amountXLM,
			Asset:       txnbuild.NativeAsset{},
		}},
		BaseFee:       txnbuild.MinBaseFee,
		Preconditions: txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
	})
	if err != nil {
		t.Fatalf("NewTransaction: %v", err)
	}
	if tx, err = tx.Sign(network.PublicNetworkPassphrase, src); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	b64, err := tx.Base64()
	if err != nil {
		t.Fatalf("tx.Base64: %v", err)
	}
	return b64
}

// buildAssetPaymentTx builds a non-native (code+issuer) payment transaction.
func buildAssetPaymentTx(t *testing.T, src *keypair.Full, dest, code, issuer, amountUnits string) string {
	t.Helper()
	srcAccount := txnbuild.NewSimpleAccount(src.Address(), 1)
	tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
		SourceAccount:        &srcAccount,
		IncrementSequenceNum: true,
		Operations: []txnbuild.Operation{&txnbuild.Payment{
			Destination: dest,
			Amount:      amountUnits,
			Asset:       txnbuild.CreditAsset{Code: code, Issuer: issuer},
		}},
		BaseFee:       txnbuild.MinBaseFee,
		Preconditions: txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
	})
	if err != nil {
		t.Fatalf("NewTransaction(asset): %v", err)
	}
	if tx, err = tx.Sign(network.PublicNetworkPassphrase, src); err != nil {
		t.Fatalf("Sign(asset): %v", err)
	}
	b64, err := tx.Base64()
	if err != nil {
		t.Fatalf("tx.Base64: %v", err)
	}
	return b64
}

// TestSubmitAssetPaymentMovesBalances confirms a non-native asset payment debits
// the source's and credits the destination's asset balance (keyed by
// code+issuer), leaving native XLM balances untouched apart from the fee.
func TestSubmitAssetPaymentMovesBalances(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	stellar := NewStellarStore()
	alice, _ := store.ByUsername("alice")
	sess := sessions.Mint(alice)

	src := keypair.MustRandom()
	dest := keypair.MustRandom()
	issuer := keypair.MustRandom()
	stellar.CreditAsset(src.Address(), "USD", issuer.Address(), 100*xlm) // 100 USD
	stellar.PutBundle("alice", &StellarBundle{AccountBundles: map[string]string{src.Address(): "b"}})

	b64 := buildAssetPaymentTx(t, src, dest.Address(), "USD", issuer.Address(), "50")
	payload, _ := json.Marshal(map[string]any{"payment": map[string]any{"signedTransaction": b64}})
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/stellar/submitpayment.json", strings.NewReader(string(payload)))
	req.Header.Set("X-Keybase-Session", sess.Token)
	req = req.WithContext(context.WithValue(req.Context(), stellarStoreCtxKey{}, stellar))
	w := httptest.NewRecorder()
	handleStellarSubmitPayment(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("submitpayment(asset): code %d, want %d; body=%s", code, SCOk, w.Body.String())
	}

	if got := stellar.AssetBalanceStroops(src.Address(), "USD", issuer.Address()); got != 50*xlm {
		t.Fatalf("source USD balance = %d, want %d", got, 50*xlm)
	}
	if got := stellar.AssetBalanceStroops(dest.Address(), "USD", issuer.Address()); got != 50*xlm {
		t.Fatalf("dest USD balance = %d, want %d", got, 50*xlm)
	}
	// Native XLM untouched at the destination; only the asset moved.
	if got := stellar.BalanceStroops(dest.Address()); got != 0 {
		t.Fatalf("dest native balance = %d, want 0 (asset payment only)", got)
	}
	// The extractor recovered the asset code+issuer.
	_, moves, _, ok := parseStellarPayment(b64)
	if !ok || len(moves) != 1 || moves[0].assetCode != "USD" || moves[0].assetIssuer != issuer.Address() {
		t.Fatalf("parseStellarPayment(asset) = %+v ok=%v, want one USD/%s move", moves, ok, issuer.Address())
	}
}

// TestParseStellarPayment confirms the XDR extractor recovers the source,
// native destination, and amount (in stroops) from a real signed envelope.
func TestParseStellarPayment(t *testing.T) {
	src := keypair.MustRandom()
	dest := keypair.MustRandom()
	b64 := buildPaymentTx(t, src, dest.Address(), "100")

	gotSrc, moves, fee, ok := parseStellarPayment(b64)
	if !ok {
		t.Fatal("parseStellarPayment: ok=false on a valid envelope")
	}
	if gotSrc != src.Address() {
		t.Fatalf("source = %s, want %s", gotSrc, src.Address())
	}
	if len(moves) != 1 || moves[0].dest != dest.Address() {
		t.Fatalf("moves = %+v, want one to %s", moves, dest.Address())
	}
	if moves[0].stroops != 100*xlm {
		t.Fatalf("amount = %d stroops, want %d", moves[0].stroops, 100*xlm)
	}
	if fee != txnbuild.MinBaseFee {
		t.Fatalf("fee = %d, want %d", fee, txnbuild.MinBaseFee)
	}

	// A garbage envelope is reported unparseable (caller falls back to no-move).
	if _, _, _, ok := parseStellarPayment("not-base64-xdr"); ok {
		t.Fatal("parseStellarPayment: ok=true on garbage")
	}
}

// TestSubmitPaymentMovesBalances drives handleStellarSubmitPayment end to end:
// a funded source account is debited by amount+fee and the destination credited
// by amount, with the XLM figures recovered from the signed XDR.
func TestSubmitPaymentMovesBalances(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	stellar := NewStellarStore()

	alice, ok := store.ByUsername("alice")
	if !ok {
		t.Fatal("seed did not create alice")
	}
	sess := sessions.Mint(alice)

	src := keypair.MustRandom()
	dest := keypair.MustRandom()
	stellar.Fund(src.Address(), 1000*xlm) // 1000 XLM starting balance
	stellar.PutBundle("alice", &StellarBundle{AccountBundles: map[string]string{src.Address(): "b"}})

	b64 := buildPaymentTx(t, src, dest.Address(), "100")
	payload, _ := json.Marshal(map[string]any{
		"payment": map[string]any{
			"fromDeviceID":      "dev1",
			"displayAmount":     "100",
			"displayCurrency":   "XLM",
			"signedTransaction": b64,
		},
	})

	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/stellar/submitpayment.json", strings.NewReader(string(payload)))
	req.Header.Set("X-Keybase-Session", sess.Token)
	req = req.WithContext(context.WithValue(req.Context(), stellarStoreCtxKey{}, stellar))
	w := httptest.NewRecorder()
	handleStellarSubmitPayment(w, req, store, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("submitpayment: code %d, want %d; body=%s", code, SCOk, w.Body.String())
	}

	// Source debited by amount + fee; destination credited by amount.
	wantSrc := 1000*xlm - 100*xlm - txnbuild.MinBaseFee
	if got := stellar.BalanceStroops(src.Address()); got != wantSrc {
		t.Fatalf("source balance = %d, want %d", got, wantSrc)
	}
	if got := stellar.BalanceStroops(dest.Address()); got != 100*xlm {
		t.Fatalf("dest balance = %d, want %d", got, 100*xlm)
	}

	// The recorded payment carries the XLM amount recovered from the XDR.
	pays := stellar.PaymentsForAccount("alice", src.Address())
	if len(pays) != 1 {
		t.Fatalf("recorded payments = %d, want 1", len(pays))
	}
	if pays[0].Amount != "100.0000000" {
		t.Fatalf("recorded amount = %q, want 100.0000000", pays[0].Amount)
	}
}

// TestSubmitPaymentOnlyDebitsCallersSignedAccount: submitpayment used to debit
// whatever source account the (unverified) XDR named. It now moves money only
// out of an account in the caller's own bundle whose key signed the
// transaction, and only by positive amounts.
func TestSubmitPaymentOnlyDebitsCallersSignedAccount(t *testing.T) {
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	stellar := NewStellarStore()
	bob, _ := store.ByUsername("bob")
	mallorySess := sessions.Mint(bob) // bob plays the attacker

	victim := keypair.MustRandom() // alice's account
	attacker := keypair.MustRandom()
	stellar.Fund(victim.Address(), 1000*xlm)
	stellar.PutBundle("alice", &StellarBundle{AccountBundles: map[string]string{victim.Address(): "b"}})
	stellar.PutBundle("bob", &StellarBundle{AccountBundles: map[string]string{attacker.Address(): "b"}})

	submit := func(b64 string) int {
		payload, _ := json.Marshal(map[string]any{"payment": map[string]any{"signedTransaction": b64, "quickReturn": true}})
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/stellar/submitpayment.json", strings.NewReader(string(payload)))
		req.Header.Set("X-Keybase-Session", mallorySess.Token)
		req = req.WithContext(context.WithValue(req.Context(), stellarStoreCtxKey{}, stellar))
		w := httptest.NewRecorder()
		handleStellarSubmitPayment(w, req, store, sessions)
		return envelopeCode(t, w)
	}
	unsigned := func(src *keypair.Full, dest, amt string) string {
		acct := txnbuild.NewSimpleAccount(src.Address(), 1)
		tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
			SourceAccount: &acct, IncrementSequenceNum: true,
			Operations: []txnbuild.Operation{&txnbuild.Payment{Destination: dest, Amount: amt, Asset: txnbuild.NativeAsset{}}},
			BaseFee:    txnbuild.MinBaseFee, Preconditions: txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
		})
		if err != nil {
			t.Fatal(err)
		}
		b64, _ := tx.Base64()
		return b64
	}

	// Victim's account as source, unsigned: refused, balances untouched.
	if code := submit(unsigned(victim, attacker.Address(), "500")); code == SCOk {
		t.Fatalf("unsigned debit of a foreign account accepted")
	}
	// Even a validly signed transaction of the victim's account (e.g. a
	// captured one) cannot be submitted by another user.
	if code := submit(buildPaymentTx(t, victim, attacker.Address(), "500")); code == SCOk {
		t.Fatalf("foreign signed debit accepted")
	}
	if stellar.BalanceStroops(victim.Address()) != 1000*xlm || stellar.BalanceStroops(attacker.Address()) != 0 {
		t.Fatalf("balances moved: victim %d attacker %d", stellar.BalanceStroops(victim.Address()), stellar.BalanceStroops(attacker.Address()))
	}
	// A negative amount on the caller's own, signed account is refused.
	var env xdr.TransactionEnvelope
	if err := xdr.SafeUnmarshalBase64(unsigned(attacker, victim.Address(), "1"), &env); err != nil {
		t.Fatal(err)
	}
	env.V1.Tx.Operations[0].Body.PaymentOp.Amount = -100 * xdr.Int64(xlm)
	hash, err := network.HashTransactionInEnvelope(env, network.PublicNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := attacker.SignDecorated(hash[:])
	if err != nil {
		t.Fatal(err)
	}
	env.V1.Signatures = append(env.V1.Signatures, ds)
	neg, err := xdr.MarshalBase64(env)
	if err != nil {
		t.Fatal(err)
	}
	if code := submit(neg); code == SCOk {
		t.Fatalf("negative amount accepted")
	}
	if stellar.BalanceStroops(victim.Address()) != 1000*xlm {
		t.Fatalf("negative payment pulled from the victim: %d", stellar.BalanceStroops(victim.Address()))
	}
}
