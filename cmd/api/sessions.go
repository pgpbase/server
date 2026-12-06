// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
)

// Session represents one logged-in client session. Real Keybase ties this to
// a sigchain seqno and device ID; the emulator just tracks (username, csrf).
type Session struct {
	Token    string
	CSRF     string
	Username string
	UID      string
}

// Sessions is the emulator's in-memory session table. Keyed by session token.
type Sessions struct {
	mu   sync.RWMutex
	byID map[string]*Session
	// loginSessions holds the base64 login_session challenges issued by getsalt
	// but not yet consumed by a PDPKA login. They give the passphrase-login
	// (PDPKA) path replay protection: /login only accepts a pdpka5 signature
	// whose payload session is one this server actually issued.
	loginSessions map[string]bool
}

func NewSessions() *Sessions {
	return &Sessions{
		byID:          make(map[string]*Session),
		loginSessions: make(map[string]bool),
	}
}

// IssueLoginSession mints a base64 login_session challenge (the value getsalt
// returns) and records it so a later PDPKA login can confirm the signature is
// over a session this server actually issued. The set is capped so a flood of
// getsalt calls can't grow it without bound — login_sessions are short-lived
// (consumed by the immediately-following login), so evicting an arbitrary entry
// on overflow is safe.
func (s *Sessions) IssueLoginSession() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := base64.StdEncoding.EncodeToString(b)
	s.mu.Lock()
	if len(s.loginSessions) >= 4096 {
		for k := range s.loginSessions {
			delete(s.loginSessions, k)
			break
		}
	}
	s.loginSessions[tok] = true
	s.mu.Unlock()
	return tok, nil
}

// ConsumeLoginSession reports whether b64 was an outstanding login_session this
// server issued, removing it (one-time use) so a signature can't be replayed.
func (s *Sessions) ConsumeLoginSession(b64 string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loginSessions[b64] {
		delete(s.loginSessions, b64)
		return true
	}
	return false
}

// Mint creates a fresh session for the given user and returns it.
func (s *Sessions) Mint(user *User) *Session {
	tok := randomHex(16)
	csrf := randomHex(16)
	sess := &Session{Token: tok, CSRF: csrf, Username: user.Username, UID: user.UID}
	s.mu.Lock()
	s.byID[tok] = sess
	s.mu.Unlock()
	return sess
}

// ByToken looks up an existing session.
func (s *Sessions) ByToken(tok string) (*Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.byID[tok]
	return sess, ok
}

// RevokeByUID drops every session belonging to the given UID. Returns the
// number revoked. Used by /account/reset_password.json to log out all
// active sessions when a passphrase is reset.
func (s *Sessions) RevokeByUID(uid string) int {
	return s.RevokeByUIDExcept(uid, "")
}

// RevokeByUIDExcept drops every session of uid other than keepToken (the
// caller's own session, so a passphrase change does not log out the device
// that made it). Returns the number revoked.
func (s *Sessions) RevokeByUIDExcept(uid, keepToken string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for tok, sess := range s.byID {
		if sess.UID == uid && (keepToken == "" || tok != keepToken) {
			delete(s.byID, tok)
			n++
		}
	}
	return n
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
