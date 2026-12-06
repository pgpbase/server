// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/keybase/client/go/kbcrypto"
)

// chainSigner signs V1 chain links for a fresh website-signup user (no keys)
// so HTTP-level probes can post to the endpoints the server verifies
// (follow, sig/post, key/add). It gives the user a NaCl eldest key via
// key/add and then signs each link at the chain's next seqno.
type chainSigner struct {
	ctx          context.Context
	apiURL, sess string
	uid, kid     string
	username     string
	priv         kbcrypto.NaclSigningKeyPrivate
	pub          kbcrypto.NaclSigningKeyPublic
	seqno        int
	prev         []byte
}

// newChainSigner generates a key and posts it as the eldest key of uid, whose
// username is username.
func newChainSigner(ctx context.Context, apiURL, sess, uid, username string) (*chainSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	c := &chainSigner{ctx: ctx, apiURL: apiURL, sess: sess, uid: uid, username: username}
	copy(c.priv[:], priv)
	copy(c.pub[:], pub)
	c.kid = c.pub.GetKID().String()
	sig, err := c.sign("eldest", nil)
	if err != nil {
		return nil, err
	}
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/key/add.json", sess, url.Values{
		"sig": {sig}, "signing_kid": {c.kid}, "type": {"eldest"}, "public_key": {c.kid},
	}); err != nil {
		return nil, fmt.Errorf("key/add eldest: %w", err)
	}
	return c, nil
}

// sign signs the next V1 link of type typ with extra body sections. The
// server replays the chain with libkb, so the link carries what libkb/kbsig.go
// signs: the username, expire_in, and the eldest KID after the eldest link.
func (c *chainSigner) sign(typ string, extra map[string]any) (string, error) {
	key := map[string]any{"uid": c.uid, "username": c.username, "kid": c.kid}
	if typ != "eldest" {
		key["eldest_kid"] = c.kid
	}
	body := map[string]any{"type": typ, "version": 1, "key": key}
	for k, v := range extra {
		body[k] = v
	}
	link := map[string]any{"body": body, "ctime": time.Now().Unix(), "expire_in": 504576000, "tag": "signature",
		"seqno": c.seqno + 1, "prev": nil}
	if c.prev != nil {
		link["prev"] = hex.EncodeToString(c.prev)
	}
	raw, err := json.Marshal(link)
	if err != nil {
		return "", err
	}
	sig, _, err := c.priv.SignToStringV0(raw, c.pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	c.seqno++
	c.prev = sum[:]
	return sig, nil
}

// follow posts a signed track or untrack link for target to follow.json.
func (c *chainSigner) follow(typ, target string) error {
	sig, err := c.sign(typ, map[string]any{typ: map[string]any{"id": target}})
	if err != nil {
		return err
	}
	return postFormWithSession(c.ctx, c.apiURL+"/_/api/1.0/follow.json", c.sess, url.Values{
		"sig": {sig}, "signing_kid": {c.kid}, "type": {typ}, "uid": {target},
	})
}
