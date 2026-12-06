// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"strings"

	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	"github.com/pgpbase/server/internal/nist"
)

// gregorAuth implements gregor1.AuthInterface (one method). On a gregor
// connection it records the authenticated uid in the connection's identity
// (shared with chat.1.remote.syncAll), which also tells the broker whom
// that connection's pushes are for.
type gregorAuth struct {
	// ident, if set, is the connection's identity record.
	ident *connIdentity
}

func (g gregorAuth) AuthenticateSessionToken(_ context.Context, token gregor1.SessionToken) (gregor1.AuthResult, error) {
	var uid string
	if verifySession != nil {
		var err error
		if uid, err = verifySession(string(token)); err != nil {
			return gregor1.AuthResult{}, fmt.Errorf("gregor: bad session: %w", err)
		}
	} else {
		// No -api-url: the uid the (oneshot/daemon) NIST names is trusted
		// unverified, the dev/unit-test mode. Anything that isn't a NIST
		// is refused rather than mapped to some default user.
		var ok bool
		if uid, ok = identifyFromSessionToken(string(token)); !ok {
			return gregor1.AuthResult{}, fmt.Errorf("gregor: bad session: not a NIST")
		}
	}
	uid = strings.ToLower(uid)
	username := seededUsers[uid]
	g.ident.set(uid)
	log.Printf("gregor: authenticateSessionToken → uid=%s username=%s", uid, username)
	return gregor1.AuthResult{
		Uid:      gregor1.UID(mustHex(uid)),
		Sid:      gregor1.SessionID("emulator-session"),
		Username: username,
	}, nil
}

// mustHex decodes a hex uid; non-hex input (never produced by nist) yields
// its raw bytes so the result is still deterministic.
func mustHex(s string) []byte {
	if b, err := hex.DecodeString(s); err == nil {
		return b
	}
	return []byte(s)
}

// seededUsers mirrors cmd/api/userstore.go::Seed verbatim. The
// chat server doesn't share the api server's UserStore (separate
// process, separate state), so we duplicate the three integration-test
// UIDs here. Stable as long as the seeded list stays small; if it grows
// or starts mutating, plumb a shared user lookup through HTTP.
var seededUsers = map[string]string{
	"2bd806c97f0e00af1a1fc3328fa76319": "alice",
	"81b637d8fcd2c6da6359e6963113a119": "bob",
	"4c26d9074c27d89ede59270c0ac14b19": "carol",
}

// identifyFromSessionToken reads the uid a NIST names (unverified). ok is
// false for anything that isn't a NIST: there is no fallback identity.
func identifyFromSessionToken(token string) (uid string, ok bool) {
	u, err := nist.ParseUID(token)
	if err != nil || u == "" {
		return "", false
	}
	return u, true
}

// gregorIncoming implements gregor1.IncomingInterface (10 methods). The in-band
// state methods (Sync / ConsumeMessage / State / StateByCategoryPrefix) are
// backed by a real per-UID GregorStore: ConsumeMessage applies item creations +
// dismissals, Sync/State serve the live items. `keybase dismiss <category>`
// flows through ConsumeMessage as a Dismissal; `keybase dump-push-notifications`
// reads the state the daemon rebuilds from Sync.
type gregorIncoming struct {
	store *GregorStore
}

func (g gregorIncoming) Sync(_ context.Context, arg gregor1.SyncArg) (gregor1.SyncResult, error) {
	msgs := g.store.SyncSince(uidKey(arg.Uid), arg.Ctime)
	log.Printf("gregor: Sync uid=%s since=%d → %d msg(s)", arg.Uid, arg.Ctime, len(msgs))
	return gregor1.SyncResult{Msgs: msgs}, nil
}

// consume applies one in-band message (creation or dismissal). Out-of-band
// messages and state-sync markers carry no persistent state, so they're no-ops
// — and ConsumeMessage must stay error-free for those (the daemon sends them).
func (g gregorIncoming) consume(m gregor1.Message) {
	ibm := m.Ibm_
	if ibm == nil || ibm.StateUpdate_ == nil {
		return
	}
	su := ibm.StateUpdate_
	uid := uidKey(su.Md_.Uid_)
	switch {
	case su.Creation_ != nil:
		g.store.Add(su.Md_, *su.Creation_)
		log.Printf("gregor: ConsumeMessage create uid=%s category=%s", uid, su.Creation_.Category_)
	case su.Dismissal_ != nil:
		g.store.ApplyDismissal(uid, su.Dismissal_)
		log.Printf("gregor: ConsumeMessage dismiss uid=%s (msgIDs=%d ranges=%d)",
			uid, len(su.Dismissal_.MsgIDs_), len(su.Dismissal_.Ranges_))
	}
}

func (g gregorIncoming) ConsumeMessage(_ context.Context, m gregor1.Message) error {
	g.consume(m)
	return nil
}

func (g gregorIncoming) ConsumePublishMessage(_ context.Context, _ gregor1.Message) error {
	return nil
}

func (g gregorIncoming) ConsumeMessageMulti(_ context.Context, arg gregor1.ConsumeMessageMultiArg) error {
	g.consume(arg.Msg)
	return nil
}

func (gregorIncoming) Ping(_ context.Context) (string, error) {
	return "pong", nil
}

func (gregorIncoming) Version(_ context.Context, _ gregor1.UID) (string, error) {
	return "emulator-v1", nil
}

func (g gregorIncoming) State(_ context.Context, arg gregor1.StateArg) (gregor1.State, error) {
	return g.store.State(uidKey(arg.Uid)), nil
}

func (g gregorIncoming) StateByCategoryPrefix(_ context.Context, arg gregor1.StateByCategoryPrefixArg) (gregor1.State, error) {
	full := g.store.State(uidKey(arg.Uid))
	prefix := string(arg.CategoryPrefix)
	filtered := make([]gregor1.ItemAndMetadata, 0, len(full.Items_))
	for _, it := range full.Items_ {
		if it.Item_ != nil && strings.HasPrefix(string(it.Item_.Category_), prefix) {
			filtered = append(filtered, it)
		}
	}
	return gregor1.State{Items_: filtered}, nil
}

func (gregorIncoming) DescribeConnectedUsers(_ context.Context, _ []gregor1.UID) ([]gregor1.ConnectedUser, error) {
	return nil, nil
}

func (gregorIncoming) DescribeConnectedUsersInternal(_ context.Context, _ []gregor1.UID) ([]gregor1.ConnectedUser, error) {
	return nil, nil
}
