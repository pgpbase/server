// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/keybase/client/go/auth"
	"github.com/keybase/client/go/kbfs/kbfsblock"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"

	"github.com/pgpbase/server/internal/userkeys"
)

// authSession is the per-connection half of the KBFS server auth handshake
// (block: getSessionChallenge/authenticateSession, md: getChallenge/
// authenticate). The client (kbfscrypto.AuthToken.Sign) refuses any
// challenge that is not 32 random bytes in hex (auth.IsValidChallenge), then
// returns a NaCl-signed auth token over {challenge, server, uid, kid,
// username, expiry}. We verify that token with the client's own
// auth.VerifyToken: signature, token type, server name, our challenge and
// the expiry window.
//
// That proves the peer holds the key named in the token, not that the key
// belongs to the uid it claims. When an api URL is configured (-api-url),
// the KID is also checked against the user's public keys from user/lookup,
// which closes that gap.
type authSession struct {
	server   string // kbfsblock.ServerTokenServer / kbfsmd.ServerTokenServer
	expireIn int
	apiURL   string // optional; empty skips the uid<->kid binding check

	mu        sync.Mutex
	challenge string
	uid       keybase1.UID
	kid       keybase1.KID // the device key that signed the accepted token
}

func newAuthSession(server string, expireIn int, apiURL string) *authSession {
	return &authSession{server: server, expireIn: expireIn, apiURL: apiURL}
}

func (a *authSession) newChallenge() (keybase1.ChallengeInfo, error) {
	c, err := auth.GenerateChallenge()
	if err != nil {
		return keybase1.ChallengeInfo{}, err
	}
	a.mu.Lock()
	a.challenge = c
	a.mu.Unlock()
	return keybase1.ChallengeInfo{Now: time.Now().Unix(), Challenge: c}, nil
}

func (a *authSession) verify(signature string) error {
	a.mu.Lock()
	challenge := a.challenge
	a.mu.Unlock()
	if challenge == "" {
		return fmt.Errorf("%s: authenticate before getting a challenge", a.server)
	}
	tok, err := auth.VerifyToken(signature, a.server, challenge, a.expireIn)
	if err != nil {
		return fmt.Errorf("%s: bad auth token: %w", a.server, err)
	}
	if a.apiURL != "" {
		if err := checkKIDBelongsToUser(a.apiURL, tok.UID(), tok.KID()); err != nil {
			return fmt.Errorf("%s: %w", a.server, err)
		}
	}
	a.mu.Lock()
	a.uid = tok.UID()
	a.kid = tok.KID()
	a.challenge = "" // single use
	a.mu.Unlock()
	log.Printf("%s: authenticated uid=%s kid=%s", a.server, tok.UID(), tok.KID())
	return nil
}

// authenticatedUID is the uid verify accepted on this connection, or "".
func (a *authSession) authenticatedUID() keybase1.UID {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.uid
}

// authenticatedKID is the device key of the accepted token, or "".
func (a *authSession) authenticatedKID() keybase1.KID {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.kid
}

// checkKIDBelongsToUser requires kid among uid's keys as the api lists them.
func checkKIDBelongsToUser(apiURL string, uid keybase1.UID, kid keybase1.KID) error {
	kids, err := userkeys.KIDs(apiURL, uid.String())
	if err != nil {
		return err
	}
	for _, k := range kids {
		if keybase1.KIDFromString(k).Equal(kid) {
			return nil
		}
	}
	return fmt.Errorf("kid %s is not a key of uid %s", kid, uid)
}

// openMethods are callable before the session handshake completes.
var openMethods = map[string]bool{
	"getSessionChallenge": true, "authenticateSession": true, "blockPing": true,
	"getChallenge": true, "authenticate": true, "ping": true, "ping2": true,
}

// anonReadMethods may run before authentication when per-folder access
// checks are on (-api-url): a logged-out daemon keeps its connections
// unauthenticated and still reads public folders (libkbfs mdserver_remote.go
// treats NoCurrentSessionError as "logged-out user"). Each handler checks
// the folder itself, and an unauthenticated caller passes only for public
// folders. findNextMD checks the folder too; the other merkle methods
// serve roots and nodes whose private-folder leaves are encrypted.
var anonReadMethods = map[string]bool{
	// keybase.1.metadata
	"getMetadata": true, "getMetadataByTimestamp": true, "registerForUpdates": true,
	"getKeyBundles": true, "getFolderHandle": true, "getLatestFolderHandle": true,
	"getMerkleRoot": true, "getMerkleRootLatest": true, "getMerkleRootSince": true,
	"getMerkleNode": true, "findNextMD": true,
	// keybase.1.block
	"getBlock": true, "getBlockSizes": true,
}

// requireAuth refuses every method of p except the handshake and pings (and
// the methods in anon) until a.verify has accepted a token on this
// connection. A nil session (unit-test handlers) leaves p unchanged. Errors
// that carry a keybase1.Status (the kbfsmd / kbfsblock server errors) are
// sent as that status, which is what the daemon's error unwrappers decode.
// (rpc.Server.Register overrides the WrapError set here with the server's;
// the listeners build their servers with newRPCServer for that reason.)
func requireAuth(p rpc.Protocol, a *authSession, anon map[string]bool) rpc.Protocol {
	if a == nil {
		return p
	}
	methods := make(map[string]rpc.ServeHandlerDescription, len(p.Methods))
	for name, d := range p.Methods {
		if !openMethods[name] && !anon[name] {
			inner := d.Handler
			d.Handler = func(ctx context.Context, args any) (any, error) {
				a.mu.Lock()
				ok := a.uid != ""
				a.mu.Unlock()
				if !ok {
					return nil, fmt.Errorf("%s: %s: not authenticated", a.server, name)
				}
				return inner(ctx, args)
			}
		}
		methods[name] = d
	}
	wrap := p.WrapError
	if wrap == nil {
		wrap = wrapStatusError
	}
	return rpc.Protocol{Name: p.Name, Methods: methods, WrapError: wrap}
}

// wrapStatusError sends an error with a ToStatus method as its
// keybase1.Status and any other error as its string (the rpc default).
// The listeners use wrapMDError/wrapBlockError instead, which never send a
// string.
func wrapStatusError(err error) any {
	if err == nil {
		return nil
	}
	if s, ok := err.(interface{ ToStatus() keybase1.Status }); ok {
		st := s.ToStatus()
		return &st
	}
	return err.Error()
}

// wrapMDError is wrapStatusError for the md server: a plain error goes out
// as kbfsmd's generic server error (2800), which kbfsmd.ServerErrorUnwrapper
// decodes, instead of a string the daemon can't decode.
func wrapMDError(err error) any {
	if st, ok := wrapStatusError(err).(string); ok {
		s := kbfsmd.ServerError{Err: errors.New(st)}.ToStatus()
		return &s
	}
	return wrapStatusError(err)
}

// wrapBlockError is the same for the block server (kbfsblock, 2700).
func wrapBlockError(err error) any {
	if st, ok := wrapStatusError(err).(string); ok {
		s := kbfsblock.ServerError{Msg: st}.ToStatus()
		return &s
	}
	return wrapStatusError(err)
}
