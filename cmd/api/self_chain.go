// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"fmt"
	"sync/atomic"
)

// Self-chain users
//
// Loopback-seeded users (the integration-test fixtures) get a
// server-synthesized 4-link "bootstrap" chain (eldest@1, sibkey@2,
// per_user_key@3, subkey@4) signed with keys the server derives from the
// username (sigchain_signer.go). Those keys are public, so only seeded
// fixtures may have them. Anything the daemon posts is appended at seqno 5+.
//
// Every account created through the public signup endpoint (a real daemon's
// `keybase signup`, the desktop or mobile app, or the website proxy) is
// different: the daemon generates its own eldest key and posts its
// own eldest link, which must sit at seqno 1, and the merkle leaf's eldest
// KID must be that key, not the server's derived one. Otherwise the
// daemon's key-family check fails ("InsertServerEldestKey found a non-PGP
// key"), and the server would also be holding a valid signing key for a
// real user's chain. Those users carry User.SelfChain=true, and every place
// that would serve the bootstrap prefix serves only the stored links
// instead.

// activeUsers is the process-wide user store, for the same reason.
var activeUsers atomic.Pointer[UserStore]

// activeSigchain is the process-wide sigchain store, for helpers that are
// not handed one (publicKeysFor). Set once in main.
var activeSigchain atomic.Pointer[SigchainStore]

// selfChainLinks returns the daemon-posted links of a self-chain user.
func selfChainLinks(uid string) []*SigchainLink {
	if s := activeSigchain.Load(); s != nil {
		return s.UserLinks(uid)
	}
	return nil
}

// selfChainEldest returns the KID and 1-based seqno of the most recent
// eldest link in a self-chain user's links ("" and 0 if there is none yet,
// i.e. between /signup and the daemon's first key/multi).
func selfChainEldest(links []*SigchainLink) (kid string, seqno int) {
	for i := len(links) - 1; i >= 0; i-- {
		if links[i].Type != "eldest" {
			continue
		}
		var inner struct {
			Body struct {
				Key struct {
					KID string `json:"kid"`
				} `json:"key"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(links[i].SigInner), &inner) == nil && inner.Body.Key.KID != "" {
			return inner.Body.Key.KID, i + 1
		}
		return links[i].SigningKID, i + 1
	}
	return "", 0
}

// selfChainKIDs returns every key the self-chain user delegated (eldest,
// sibkeys, subkeys) in chain order, for public_keys.all_bundles.
func selfChainKIDs(links []*SigchainLink) []string {
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, l := range links {
		var inner struct {
			Body struct {
				Key struct {
					KID string `json:"kid"`
				} `json:"key"`
				Sibkey struct {
					KID string `json:"kid"`
				} `json:"sibkey"`
				Subkey struct {
					KID string `json:"kid"`
				} `json:"subkey"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(l.SigInner), &inner) != nil {
			continue
		}
		switch l.Type {
		case "eldest":
			add(inner.Body.Key.KID)
		case "sibkey":
			add(inner.Body.Sibkey.KID)
		case "subkey":
			add(inner.Body.Subkey.KID)
		}
	}
	return out
}

// eldestSeqno is the seqno of the user's current eldest link as the
// daemon sees it in basics.eldest_seqno. For self-chain users it follows
// the stored chain (0 until the daemon posts its eldest); other users keep
// the stored field.
func (u *User) eldestSeqno() int {
	if !u.SelfChain {
		return u.EldestSeqno
	}
	_, seqno := selfChainEldest(selfChainLinks(u.UID))
	return seqno
}

// idVersion is basics.id_version in user/lookup. The daemon only refetches
// user/lookup (and so its key family) when the merkle path reports a
// higher id_version than the one it cached. Production bumps it on every
// identity change; for self-chain users we derive it from the chain length,
// which only grows. Other users keep the historical constant 1.
func (u *User) idVersion() int {
	if !u.SelfChain {
		return 1
	}
	return 1 + len(selfChainLinks(u.UID))
}

// merkleIDVersion is the id_version merkle/path reports for uid: the same
// value as user/lookup for self-chain users, the historical 0 otherwise.
func merkleIDVersion(uid string) int {
	if us := activeUsers.Load(); us != nil && uid != "" {
		if u, ok := us.ByUID(uid); ok && u.SelfChain {
			return u.idVersion()
		}
	}
	return 0
}

// PUKBox is one per-user-key seed box the daemon uploaded, sealed to one
// device's encryption subkey (keybase1.PerUserKeyBox). The server can't
// open it; it only hands it back to that device.
type PUKBox struct {
	Generation  int    `json:"generation"`
	Box         string `json:"box"`
	ReceiverKID string `json:"receiver_kid"`
}

// perUserKeySection is the "per_user_key" part of a key/multi or sig/multi
// body (libkb/delegatekeyaggregator.go::AddPerUserKeyServerArg).
type perUserKeySection struct {
	Boxes      []PUKBox `json:"boxes"`
	Generation int      `json:"generation"`
	Prev       string   `json:"prev"`
}

// StorePUKBoxes records the boxes and prev ctext from a daemon post.
// Provisioning a new device re-posts a box for the current generation
// sealed to the new device; a PUK roll posts a new generation plus prev.
func (s *UserStore) StorePUKBoxes(uid string, sec perUserKeySection) {
	if len(sec.Boxes) == 0 && sec.Prev == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var u *User
	for _, cand := range s.byName {
		if cand.UID == uid {
			u = cand
			break
		}
	}
	if u == nil {
		return
	}
	if u.PUKBoxes == nil {
		u.PUKBoxes = map[string]*PUKBox{}
	}
	for i := range sec.Boxes {
		b := sec.Boxes[i]
		if b.Generation == 0 {
			b.Generation = sec.Generation
		}
		u.PUKBoxes[fmt.Sprintf("%d:%s", b.Generation, b.ReceiverKID)] = &b
	}
	if sec.Prev != "" && sec.Generation > 0 {
		if u.PUKPrevs == nil {
			u.PUKPrevs = map[int]string{}
		}
		u.PUKPrevs[sec.Generation] = sec.Prev
	}
}

// selfChainDeviceEncKID maps a device id to its encryption subkey KID via
// the device's subkey link (body.device.id + body.subkey.kid). That is the
// receiver_kid the PUK box for this device is sealed to.
func selfChainDeviceEncKID(links []*SigchainLink, deviceID string) string {
	kid := ""
	for _, l := range links {
		if l.Type != "subkey" {
			continue
		}
		var inner struct {
			Body struct {
				Device struct {
					ID string `json:"id"`
				} `json:"device"`
				Subkey struct {
					KID string `json:"kid"`
				} `json:"subkey"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(l.SigInner), &inner) == nil && inner.Body.Device.ID == deviceID {
			kid = inner.Body.Subkey.KID // latest wins
		}
	}
	return kid
}

// selfChainPUKResponse builds the key/fetch_per_user_key_secrets body
// (libkb/per_user_key.go::perUserKeySyncResp) for a self-chain user from
// the boxes the daemon itself uploaded. have is the generation the device
// already holds. Newer generations come back as the latest generation's box
// for this device plus the prev ctexts that walk down from it to have+1:
// each prev posted with a roll to generation g holds seed g-1 and is labeled
// g-1, which importPerUserKeyPrev checks. Up to date (or nothing sealed to
// this device) gives a null box and no prevs, as on production.
func (s *UserStore) selfChainPUKResponse(u *User, have int, deviceID string) map[string]interface{} {
	encKID := selfChainDeviceEncKID(selfChainLinks(u.UID), deviceID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	latest := 0
	for _, b := range u.PUKBoxes {
		latest = max(latest, b.Generation)
	}
	b, ok := u.PUKBoxes[fmt.Sprintf("%d:%s", latest, encKID)]
	if latest <= have || !ok || encKID == "" {
		return map[string]interface{}{"box": nil, "prevs": []interface{}{}}
	}
	prevs := []interface{}{}
	for g := latest; g >= have+2; g-- {
		if p, ok := u.PUKPrevs[g]; ok {
			prevs = append(prevs, map[string]interface{}{"ctext": p, "generation": g - 1})
		}
	}
	return map[string]interface{}{"box": b, "prevs": prevs}
}
