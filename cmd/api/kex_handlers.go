// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/base64"
	"log"
	"net/http"
	"strconv"
	"time"
)

// handleKex2Send serves `kex2/send` (POST). Args:
//
//	I=<sessID hex>  sender=<deviceID hex>  seqno=<int>  msg=<base64>
//
// Stores the message in the session's mailbox so the other device can pull it.
func handleKex2Send(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, _ *TeamStore, kex *KexStore, _ *MerkleSigner, _ *SigchainStore) {
	_ = r.ParseForm()
	sessID := r.FormValue("I")
	sender := r.FormValue("sender")
	seqno, _ := strconv.Atoi(r.FormValue("seqno"))
	b64msg := r.FormValue("msg")
	msg, err := base64.StdEncoding.DecodeString(b64msg)
	if err != nil {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "msg is not base64: "+err.Error()), nil)
		return
	}
	if sessID == "" || sender == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kex2/send requires I, sender, seqno, msg"), nil)
		return
	}
	kex.Post(sessID, sender, seqno, msg)
	log.Printf("kex2/send: sess=%s sender=%s seqno=%d (%d bytes; mailboxes=%d)",
		sessID, sender, seqno, len(msg), kex.SessionCount())
	// Corpus capture confirms the production response carries a csrf_token
	// even though kex2/send is SessionTypeNONE. Daemon stashes it for later
	// CSRF-required calls in the kex flow. Mint a fresh one (un-bound; we
	// don't validate CSRF in the emulator).
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{
		"csrf_token": randomHex(16),
	})
}

// handleKex2Receive serves `kex2/receive` (GET). Args:
//
//	I=<sessID hex>  receiver=<deviceID hex>  low=<int>  poll=<int ms>
//
// Returns any messages with seqno > low NOT sent by the receiver. Long-polls
// up to `poll` milliseconds for new messages. Response shape (libkb expects):
//
//	{status, msgs: [{msg: "<base64>"}, ...]}
func handleKex2Receive(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, _ *TeamStore, kex *KexStore, _ *MerkleSigner, _ *SigchainStore) {
	q := r.URL.Query()
	sessID := q.Get("I")
	receiver := q.Get("receiver")
	low, _ := strconv.Atoi(q.Get("low"))
	pollMs, _ := strconv.Atoi(q.Get("poll"))
	if sessID == "" || receiver == "" {
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "kex2/receive requires I, receiver"), nil)
		return
	}
	msgs := kex.Receive(sessID, receiver, low, time.Duration(pollMs)*time.Millisecond)

	out := make([]map[string]interface{}, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, map[string]interface{}{"msg": base64.StdEncoding.EncodeToString(m.Msg)})
	}
	log.Printf("kex2/receive: sess=%s receiver=%s low=%d poll=%dms → %d msgs",
		sessID, receiver, low, pollMs, len(out))
	writeEnvelope(w, http.StatusOK, statusOK(), map[string]interface{}{"msgs": out})
}
