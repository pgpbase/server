// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMessageStoreAppendGet(t *testing.T) {
	s := newMessageStore()
	if len(s.Get("u1")) != 0 {
		t.Fatal("empty inbox not empty")
	}
	s.Append("", "alice", "ignored", 1) // empty uid is a no-op
	s.Append("u1", "alice", "hi", 10)
	s.Append("u1", "bob", "yo", 20)
	in := s.Get("u1")
	if len(in) != 2 || in[0].from != "alice" || in[0].body != "hi" || in[1].from != "bob" {
		t.Fatalf("inbox = %+v", in)
	}
	// Get returns a copy — mutating it doesn't corrupt the store.
	in[0].body = "tampered"
	if s.Get("u1")[0].body != "hi" {
		t.Fatal("Get did not return a copy")
	}
}

// TestMsgPostHandler drives msg/compose's POST: auth gating, validation, and
// all-or-nothing delivery to real recipients.
func TestMsgPostHandler(t *testing.T) {
	messages = newMessageStore()
	store := NewUserStore()
	store.Seed()
	sessions := NewSessions()
	alice, _ := store.ByUsername("alice")
	bob, _ := store.ByUsername("bob")
	sess := sessions.Mint(alice)

	post := func(form url.Values, auth bool) (int, *httptest.ResponseRecorder) {
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/msg/post.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth {
			req.Header.Set("X-Keybase-Session", sess.Token)
		}
		w := httptest.NewRecorder()
		handleMsgPost(w, req, store, sessions)
		return envelopeCode(t, w), w
	}

	// Unauthenticated.
	if code, _ := post(url.Values{"to": {"bob"}, "msg": {"hi"}}, false); code != SCBadSession {
		t.Fatalf("unauth: code %d, want BAD_SESSION", code)
	}
	// Empty message + no recipients → INPUT_ERROR.
	if code, _ := post(url.Values{"to": {"bob"}, "msg": {"   "}}, true); code != SCInputError {
		t.Fatalf("empty msg: code %d, want INPUT_ERROR", code)
	}
	if code, _ := post(url.Values{"to": {""}, "msg": {"hi"}}, true); code != SCInputError {
		t.Fatalf("no recipients: code %d, want INPUT_ERROR", code)
	}
	// Unknown recipient fails the whole send (nothing delivered).
	if code, _ := post(url.Values{"to": {"bob, nobody"}, "msg": {"hi"}}, true); code != SCInputError {
		t.Fatalf("unknown recipient: code %d, want INPUT_ERROR", code)
	}
	if len(messages.Get(bob.UID)) != 0 {
		t.Fatal("partial delivery happened on a failed multi-recipient send")
	}
	// Happy path: delivered to bob's inbox, from alice.
	if code, _ := post(url.Values{"to": {"bob"}, "msg": {"  encrypted hello  "}}, true); code != SCOk {
		t.Fatalf("happy: code %d, want OK", code)
	}
	in := messages.Get(bob.UID)
	if len(in) != 1 || in[0].from != "alice" || in[0].body != "encrypted hello" {
		t.Fatalf("bob inbox = %+v (want 1 trimmed msg from alice)", in)
	}
}
