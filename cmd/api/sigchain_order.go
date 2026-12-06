// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/keybase/client/go/kbcrypto"
	codec "github.com/keybase/go-codec/codec"
)

// Sigchain ordering.
//
// A posted link must extend its chain: its seqno is the chain's last seqno
// plus one (1 for the first link of a chain) and its prev is the link ID of
// the chain's last link (null for the first link). The check and the append
// happen under one SigchainStore lock (AppendOrdered), so two posts racing to
// extend the same tail cannot both win.
//
// Link IDs (upstream libkb/chain_link.go::ComputeLinkID, sha256):
//   - V1: sha256 of the signed JSON payload (payload_json, which is the
//     link's sig_inner); seqno and prev are top-level fields of that JSON.
//   - V2: sha256 of the signed msgpack outer link (libkb/chain_link_v2.go::
//     OuterLinkV2 [version, seqno, prev, curr, type, seqtype, ...]); seqno
//     and prev are read from the outer link, and the inner JSON's seqno and
//     prev must agree with it (the daemon's AssertFields check, and what
//     ReplayV2Link rebuilds the served outer link from).
//
// Either way the link ID is sha256 of the NaclSigInfo payload, so a stored
// link's ID is recomputed from its sig. A link whose sig is not a NaclSigInfo
// (PGP-signed links from key/add and sig/post) has no readable position: it is
// appended without an ordering check, and a link posted on top of it has its
// seqno checked but not its prev.
//
// Chain positions follow what sig/get, team/get and the merkle leaf serve: a
// team chain and a self-chain user's chain start at seqno 1 with the first
// stored link; a seeded user's chain has the 4 server-synthesized bootstrap
// links (self_chain.go) first, so its stored links start at seqno 5 and the
// first one chains to the bootstrap subkey link (userChainTailHex).
//
// An account reset needs nothing special: upstream continues the same chain
// with the new eldest link at last seqno + 1 (libkb/kbsig.go::ToJSON2 takes
// GetLastKnownSeqno/GetLastKnownID of the whole chain).

// seededBootstrapLinks is the number of synthesized links a seeded user's
// chain starts with (eldest, sibkey, per_user_key, subkey).
const seededBootstrapLinks = 4

// linkPosition is where a link claims to sit in its chain.
type linkPosition struct {
	Seqno int64
	Prev  []byte // nil for the first link of a chain
	ID    []byte // this link's ID
}

// linkPositionFromPayload reads the seqno and prev of a link from its
// NaclSigInfo payload (V1 JSON body or V2 msgpack outer link) and computes its
// link ID. For V2, sigInner's seqno and prev must match the outer link's.
func linkPositionFromPayload(payload []byte, sigInner string) (*linkPosition, error) {
	sum := sha256.Sum256(payload)
	pos := &linkPosition{ID: sum[:]}
	if len(payload) > 0 && payload[0] == '{' {
		seqno, prev, err := jsonSeqnoPrev(payload)
		if err != nil {
			return nil, err
		}
		pos.Seqno, pos.Prev = seqno, prev
		return pos, nil
	}
	var arr []interface{}
	if err := codec.NewDecoderBytes(payload, kbcrypto.CodecHandle()).Decode(&arr); err != nil || len(arr) < 4 {
		return nil, fmt.Errorf("payload is neither a V1 body nor a V2 outer link")
	}
	switch v := arr[1].(type) {
	case int64:
		pos.Seqno = v
	case uint64:
		pos.Seqno = int64(v)
	default:
		return nil, fmt.Errorf("outer link seqno has type %T", arr[1])
	}
	switch v := arr[2].(type) {
	case nil:
	case []byte:
		pos.Prev = v
	case string:
		pos.Prev = []byte(v)
	default:
		return nil, fmt.Errorf("outer link prev has type %T", arr[2])
	}
	if len(pos.Prev) == 0 {
		pos.Prev = nil
	}
	if sigInner != "" {
		seqno, prev, err := jsonSeqnoPrev([]byte(sigInner))
		if err != nil {
			return nil, err
		}
		if seqno != pos.Seqno || !bytes.Equal(prev, pos.Prev) {
			return nil, fmt.Errorf("sig_inner seqno/prev do not match the outer link")
		}
	}
	return pos, nil
}

// jsonSeqnoPrev reads the top-level seqno and prev (hex or null) of a link body.
func jsonSeqnoPrev(body []byte) (int64, []byte, error) {
	var in struct {
		Seqno int64   `json:"seqno"`
		Prev  *string `json:"prev"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return 0, nil, fmt.Errorf("bad link body: %w", err)
	}
	if in.Prev == nil || *in.Prev == "" {
		return in.Seqno, nil, nil
	}
	prev, err := hex.DecodeString(*in.Prev)
	if err != nil {
		return 0, nil, fmt.Errorf("bad prev: %w", err)
	}
	return in.Seqno, prev, nil
}

// unverifiedLinkPosition is linkPositionFromPayload for the endpoints that
// store links without verifying their signature (sig/post, key/add, follow).
// A sig that is not a NaclSigInfo packet (PGP) has no readable position:
// (nil, nil).
func unverifiedLinkPosition(sig, sigInner string) (*linkPosition, error) {
	pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(sig)
	if err != nil || len(pkt.Payload) == 0 {
		return nil, nil
	}
	return linkPositionFromPayload(pkt.Payload, sigInner)
}

// storedLinkID returns the link ID of a stored link (sha256 of its
// NaclSigInfo payload), or nil if its sig is not a NaclSigInfo packet.
func storedLinkID(l *SigchainLink) []byte {
	if l == nil || l.Sig == "" {
		return nil
	}
	pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(l.Sig)
	if err != nil || len(pkt.Payload) == 0 {
		return nil
	}
	sum := sha256.Sum256(pkt.Payload)
	return sum[:]
}

// chainBase describes the links a user chain has before its stored links.
type chainBase struct {
	Seqno  int    // number of synthesized links (0 for self-chain users)
	TailID []byte // link ID of the last synthesized link; nil if unknown
}

// userChainBase returns the synthesized prefix of u's chain: the bootstrap
// links for a seeded user, nothing for a self-chain user. The bootstrap tail
// ID is only needed (and only computed) while u has no stored links.
func userChainBase(u *User, sc *SigchainStore) chainBase {
	if u == nil || u.SelfChain {
		return chainBase{}
	}
	b := chainBase{Seqno: seededBootstrapLinks}
	if len(sc.UserLinks(u.UID)) == 0 {
		if id, err := hex.DecodeString(userChainTailHex(u.Username, u.UID)); err == nil && len(id) > 0 {
			b.TailID = id
		}
	}
	return b
}

// orderedLink is a link to append with AppendOrdered. Pos is nil for a link
// whose position cannot be read; it is appended without an ordering check.
type orderedLink struct {
	Link *SigchainLink
	Pos  *linkPosition
}

// AppendOrdered checks that every link of batch extends its chain (team
// chain when TeamID is set, else the user chain of UID, whose synthesized
// prefix is userBase) and appends them all, or appends none and returns the
// first violation. Links of the batch chain to the ones before them in the
// same chain. A link whose sig is already in its chain is a retried post: it
// is skipped, and appended[i] is false for it.
//
// Status codes: a seqno at or below the chain's tail, or the right seqno with
// a prev that is not the tail's link ID, is SCSigOldSeqno (the poster's view
// of the chain is stale; teams.RetryIfPossible reloads and retries). A seqno
// past the tail+1 (a gap) or a first link with a prev is SCSigBadTotalOrder.
func (s *SigchainStore) AppendOrdered(batch []orderedLink, userBase chainBase) (appended []bool, aerr *linkAuthError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type tail struct {
		seqno int64
		id    []byte // nil: unknown (or empty chain when seqno == 0)
	}
	tails := map[string]*tail{}
	batchSigs := map[string]bool{}
	appended = make([]bool, len(batch))
	for i, b := range batch {
		l := b.Link
		var key string
		var chain []*SigchainLink
		base := chainBase{}
		switch {
		case l.TeamID != "":
			key, chain = "t:"+l.TeamID, s.team[l.TeamID]
		case l.UID != "":
			key, chain, base = "u:"+l.UID, s.user[l.UID], userBase
		}
		if l.Sig != "" && (batchSigs[key+"|"+l.Sig] || slices.ContainsFunc(chain, func(c *SigchainLink) bool { return c.Sig == l.Sig })) {
			continue
		}
		appended[i] = true
		if l.Sig != "" {
			batchSigs[key+"|"+l.Sig] = true
		}
		if key == "" {
			continue
		}
		t := tails[key]
		if t == nil {
			t = &tail{seqno: int64(base.Seqno + len(chain))}
			if n := len(chain); n > 0 {
				t.id = storedLinkID(chain[n-1])
			} else {
				t.id = base.TailID
			}
			tails[key] = t
		}
		if b.Pos != nil {
			want := t.seqno + 1
			switch {
			case b.Pos.Seqno < want:
				return nil, linkErr(SCSigOldSeqno, "SIG_OLD_SEQNO", "%s link has seqno %d but the chain is already at %d", l.Type, b.Pos.Seqno, t.seqno)
			case b.Pos.Seqno > want:
				return nil, linkErr(SCSigBadTotalOrder, "SIG_BAD_TOTAL_ORDER", "%s link has seqno %d, want %d", l.Type, b.Pos.Seqno, want)
			case want == 1 && b.Pos.Prev != nil:
				return nil, linkErr(SCSigBadTotalOrder, "SIG_BAD_TOTAL_ORDER", "first link of a chain has a prev")
			case want > 1 && t.id != nil && !bytes.Equal(b.Pos.Prev, t.id):
				return nil, linkErr(SCSigOldSeqno, "SIG_OLD_SEQNO", "%s link at seqno %d does not chain to the current tail", l.Type, b.Pos.Seqno)
			}
			t.id = b.Pos.ID
		} else {
			t.id = storedLinkID(l)
		}
		t.seqno++
	}
	for i, b := range batch {
		if appended[i] {
			s.appendLocked(b.Link)
		}
	}
	return appended, nil
}

// appendLinkBatch appends the authorized links of a sig/multi or key/multi
// post (authorizeLinkBatch filled each link's pos) with AppendOrdered: team
// links to their team chain, user links to the caller's chain. A link found
// already stored under the lock is marked dup so the handler skips its side
// effects.
func appendLinkBatch(sc *SigchainStore, caller *User, links []postedLink) *linkAuthError {
	var batch []orderedLink
	var idx []int
	for i, s := range links {
		if s.dup {
			continue
		}
		uid := ""
		if s.TeamID == "" {
			uid = caller.UID
		}
		batch = append(batch, orderedLink{Link: &SigchainLink{
			Type:       s.Type,
			SeqType:    s.SeqType,
			Sig:        s.Sig,
			SigningKID: s.SigningKID,
			SigInner:   s.SigInner,
			TeamID:     s.TeamID,
			UID:        uid,
			Version:    s.Version,
		}, Pos: s.pos})
		idx = append(idx, i)
	}
	if len(batch) == 0 {
		return nil
	}
	appended, aerr := sc.AppendOrdered(batch, userChainBase(caller, sc))
	if aerr != nil {
		return aerr
	}
	for j, ok := range appended {
		if !ok {
			links[idx[j]].dup = true
		}
	}
	return nil
}

// appendUnverifiedLink appends one link from an endpoint that does not verify
// signatures (sig/post, key/add, follow) to u's chain, checking its seqno and
// prev when its sig is a NaclSigInfo packet. A PGP-signed link is appended
// unchecked.
func appendUnverifiedLink(sc *SigchainStore, u *User, link *SigchainLink) *linkAuthError {
	pos, err := unverifiedLinkPosition(link.Sig, link.SigInner)
	if err != nil {
		return linkErr(SCInputError, "INPUT_ERROR", "%v", err)
	}
	var base chainBase
	if link.UID != "" {
		base = userChainBase(u, sc)
	}
	_, aerr := sc.AppendOrdered([]orderedLink{{Link: link, Pos: pos}}, base)
	return aerr
}
