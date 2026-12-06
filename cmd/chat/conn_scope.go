// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"

	"github.com/pgpbase/server/internal/nist"
	"github.com/pgpbase/server/internal/userkeys"
)

type connUIDKey struct{}

// verifySession checks a session token (the daemon's long-form NIST) and
// returns the uid it was signed for. nil (no -api-url) trusts the uid the
// client names, as unit tests do.
var verifySession func(token string) (uid string, err error)

// sessionVerifier verifies NISTs against the user's keys from the api.
func sessionVerifier(apiURL string) func(string) (string, error) {
	return func(token string) (string, error) {
		var lookupErr error
		uid, err := nist.Verify(token, func(uid string) []string {
			kids, err := userkeys.KIDs(apiURL, uid)
			lookupErr = err
			return kids
		}, time.Now())
		if err != nil && lookupErr != nil {
			return "", fmt.Errorf("%w (%v)", err, lookupErr)
		}
		return uid, err
	}
}

// connIdentity is who is on the other end of one gregor connection. Both
// identity paths, gregor.1.auth.authenticateSessionToken and
// chat.1.remote.syncAll, record into the same one, and chat.1.remote and
// gregor.1.incoming both read it, so the two can't disagree.
type connIdentity struct {
	mu     sync.Mutex
	uid    string // "" until the connection authenticates
	onAuth func(uid string)
}

func newConnIdentity(onAuth func(uid string)) *connIdentity {
	return &connIdentity{onAuth: onAuth}
}

// UID is the connection's authenticated uid (lowercase hex), or "".
func (c *connIdentity) UID() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uid
}

// set records uid as the connection's identity. Callers verify first.
func (c *connIdentity) set(uid string) {
	if c == nil {
		return
	}
	uid = strings.ToLower(uid)
	c.mu.Lock()
	changed := c.uid != uid
	c.uid = uid
	c.mu.Unlock()
	if changed && c.onAuth != nil {
		c.onAuth(uid)
	}
}

// connUIDFrom is the authenticated uid of the gregor connection serving this
// call, or "" when there is none. Handlers treat "" as "no access": every
// network path wraps them with scopeChatProtocol, which refuses calls before
// authentication.
func connUIDFrom(ctx context.Context) string {
	uid, _ := ctx.Value(connUIDKey{}).(string)
	return uid
}

// scopeChatProtocol adapts the shared chat.1.remote handler to one gregor
// connection.
//
// Current daemons (6.x) never call gregor.1.auth.authenticateSessionToken on
// this connection: they authenticate through chat.1.remote.syncAll, the
// first call of OnConnect, whose argument carries the uid and a session
// NIST, and whose result's Auth block the daemon adopts (service/gregor.go
// OnConnect + auth). So syncAll is where we learn who is on the other end:
//
//   - the NIST must verify for that uid (verifySession; without -api-url
//     the named uid is trusted, the dev/unit-test mode);
//   - ident records the uid and ties the connection's broker subscriber to
//     it, so pushes are addressed to it. Addressed to uid "", the daemon
//     filed new messages under the empty uid ("chat cache miss: uid
//     mismatch").
//   - every other method is refused until then, and afterwards carries the
//     uid in its context (connUIDFrom), so handlers answer with and check
//     membership against that user.
func scopeChatProtocol(base rpc.Protocol, ident *connIdentity) rpc.Protocol {
	methods := make(map[string]rpc.ServeHandlerDescription, len(base.Methods))
	for name, d := range base.Methods {
		inner := d.Handler
		d.Handler = func(ctx context.Context, args any) (any, error) {
			if a, ok := args.(*[1]chat1.SyncAllArg); ok {
				uid := a[0].Uid.String()
				if uid == "" {
					return nil, fmt.Errorf("syncAll: no uid")
				}
				if verifySession != nil {
					got, err := verifySession(string(a[0].Session))
					if err != nil || !strings.EqualFold(got, uid) {
						return nil, fmt.Errorf("syncAll: session does not verify for uid %s: %v", uid, err)
					}
				}
				ident.set(uid)
			}
			uid := ident.UID()
			if uid == "" {
				return nil, errNotAuthenticated
			}
			return inner(context.WithValue(ctx, connUIDKey{}, uid), args)
		}
		methods[name] = d
	}
	return rpc.Protocol{Name: base.Name, Methods: methods, WrapError: base.WrapError}
}

// scopeIncomingProtocol adapts the shared gregor.1.incoming handler to one
// gregor connection. Ping, version and the no-op methods stay open (`keybase
// ping` calls ping on an unauthenticated connection, cmd_ping.go). The
// in-band state methods need an authenticated connection and act only on its
// own uid: the uid in the request (sync, state, stateByCategoryPrefix) or in
// the message's metadata (consumeMessage, consumeMessageMulti) must be the
// connection's. The daemon always names its own uid there (service/gregor.go
// currentUID / TemplateMessage).
func scopeIncomingProtocol(base rpc.Protocol, ident *connIdentity) rpc.Protocol {
	methods := make(map[string]rpc.ServeHandlerDescription, len(base.Methods))
	for name, d := range base.Methods {
		inner := d.Handler
		d.Handler = func(ctx context.Context, args any) (any, error) {
			var named []gregor1.UID
			switch a := args.(type) {
			case *[1]gregor1.SyncArg:
				named = []gregor1.UID{a[0].Uid}
			case *[1]gregor1.StateArg:
				named = []gregor1.UID{a[0].Uid}
			case *[1]gregor1.StateByCategoryPrefixArg:
				named = []gregor1.UID{a[0].Uid}
			case *[1]gregor1.ConsumeMessageArg:
				named = messageUIDs(a[0].M)
			case *[1]gregor1.ConsumeMessageMultiArg:
				named = messageUIDs(a[0].Msg)
			default:
				return inner(ctx, args)
			}
			uid := ident.UID()
			if uid == "" {
				return nil, errNotAuthenticated
			}
			for _, n := range named {
				if uidKey(n) != uid {
					return nil, errWrongUID
				}
			}
			return inner(ctx, args)
		}
		methods[name] = d
	}
	return rpc.Protocol{Name: base.Name, Methods: methods, WrapError: base.WrapError}
}

// messageUIDs is the uid an in-band state update acts on (none for
// out-of-band messages, which carry no stored state).
func messageUIDs(m gregor1.Message) []gregor1.UID {
	if m.Ibm_ == nil || m.Ibm_.StateUpdate_ == nil {
		return nil
	}
	return []gregor1.UID{m.Ibm_.StateUpdate_.Md_.Uid_}
}

// visibleConvs keeps the conversations uid can see: those it is a member
// of, and every channel of an explicit team it belongs to (joined or not, as
// on the real server: `chat join-channel` finds the channel in the inbox
// before joining it). A conversation with no recorded members is visible to
// no one: creation always records the creator.
func (s *Store) visibleConvs(convs []chat1.Conversation, uid string) []chat1.Conversation {
	out := convs[:0:0]
	if uid == "" {
		return out
	}
	for _, c := range convs {
		if slices.Contains(s.ConvAccessMembers(c.Metadata.ConversationID), uid) {
			out = append(out, c)
		}
	}
	return out
}
