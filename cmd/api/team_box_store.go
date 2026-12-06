// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"

	codec "github.com/keybase/go-codec/codec"
)

// Team-key box plumbing for handleSigMulti / handleTeamGet. The team's
// per-team-key seed is daemon-generated random material we can't reproduce
// server-side. The daemon signs the seed's derived KIDs into the team_root
// sigchain link; if we ship a different seed in team/get's box field, the
// daemon decrypts it but the derived signing/encryption KIDs don't match
// the chain — "wrong team key found at generation N".
//
// Wire shape (libkb/teams/keys.go:67-75 PerTeamSharedSecretBoxes,
// libkb/teams/keys.go:77-83 PerTeamSharedSecretBox):
//
//	POST sig/multi → per_team_key = {
//	  generation, encrypting_kid, nonce: <20B base64 prefix>,
//	  boxes: { "<uid>": "<base64 msgpack PerTeamSharedSecretBox>" },
//	  prev: nil, public_summary: "<hash>"
//	}
//
//	Each PerTeamSharedSecretBox is a 4-element toarray msgpack:
//	[Version, PerUserKeySeqno, NonceCounter, Ctext].
//
// On team/get we expand into the per-user shape libkb/teams/box.go reads:
//
//	box = {
//	  nonce: base64(20B prefix || 4B big-endian counter),
//	  sender_kid: encrypting_kid,
//	  generation,
//	  ctext: base64(Ctext),
//	  per_user_key_seqno: PerUserKeySeqno,
//	}

// PerUserTeamBox is what handleTeamGet returns as the `box` field.
type PerUserTeamBox struct {
	NonceB64        string // base64 of the full 24-byte (prefix + counter) nonce
	SenderKID       string // KID hex of the device DH key that sealed the box
	Generation      int
	CtextB64        string // base64 of the NaCl box.Seal output
	PerUserKeySeqno int64  // seqno of the recipient's per_user_key sigchain link
}

// AsJSON renders the box for the team/get response, lowercased per
// libkb/teams/box.go's codec tags.
func (b *PerUserTeamBox) AsJSON() map[string]interface{} {
	return map[string]interface{}{
		"nonce":              b.NonceB64,
		"sender_kid":         b.SenderKID,
		"generation":         b.Generation,
		"ctext":              b.CtextB64,
		"per_user_key_seqno": b.PerUserKeySeqno,
	}
}

// perTeamSharedSecretBoxStruct mirrors teams.PerTeamSharedSecretBox
// (libkb/teams/keys.go:77-83). 4-element toarray msgpack.
type perTeamSharedSecretBoxStruct struct {
	_struct         bool `codec:",toarray"` //nolint
	Version         uint
	PerUserKeySeqno int64
	NonceCounter    uint32
	Ctext           []byte
}

// parsePerTeamKeyBoxes decodes the per_team_key block from a sig/multi
// POST body into a map[uid]PerUserTeamBox. Returns an error if required
// fields are missing or any box is malformed (we want surface, not silence,
// because failure here will manifest later as a hard team-load wall).
func parsePerTeamKeyBoxes(raw map[string]interface{}) (map[string]*PerUserTeamBox, error) {
	generation, _ := jsonToInt(raw["generation"])
	encryptingKID, _ := raw["encrypting_kid"].(string)
	noncePrefixB64, _ := raw["nonce"].(string)
	rawBoxes, _ := raw["boxes"].(map[string]interface{})
	if encryptingKID == "" || noncePrefixB64 == "" || len(rawBoxes) == 0 {
		return nil, fmt.Errorf("per_team_key missing required fields (encrypting_kid, nonce, boxes)")
	}
	noncePrefix, err := base64.StdEncoding.DecodeString(noncePrefixB64)
	if err != nil {
		return nil, fmt.Errorf("nonce prefix base64: %w", err)
	}
	if len(noncePrefix) != 20 {
		return nil, fmt.Errorf("nonce prefix length %d, want 20", len(noncePrefix))
	}

	out := make(map[string]*PerUserTeamBox, len(rawBoxes))
	for uid, v := range rawBoxes {
		ctextB64, ok := v.(string)
		if !ok {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(ctextB64)
		if err != nil {
			return nil, fmt.Errorf("box[%s] base64: %w", uid, err)
		}
		var inner perTeamSharedSecretBoxStruct
		if err := codec.NewDecoderBytes(decoded, codecHandle()).Decode(&inner); err != nil {
			return nil, fmt.Errorf("box[%s] msgpack: %w", uid, err)
		}
		var fullNonce [24]byte
		copy(fullNonce[:20], noncePrefix)
		binary.BigEndian.PutUint32(fullNonce[20:24], inner.NonceCounter)
		out[uid] = &PerUserTeamBox{
			NonceB64:        base64.StdEncoding.EncodeToString(fullNonce[:]),
			SenderKID:       encryptingKID,
			Generation:      generation,
			CtextB64:        base64.StdEncoding.EncodeToString(inner.Ctext),
			PerUserKeySeqno: inner.PerUserKeySeqno,
		}
	}
	return out, nil
}

// jsonToInt accepts either a float64 (from json.Unmarshal) or an int.
func jsonToInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

// perTeamKeyTeam names the team a sig/multi POST's per_team_key block
// belongs to: the team whose posted link signs in a per-team key of the
// block's generation. A batch may touch more than one team (a subteam
// create posts the parent's team.new_subteam next to the subteam's
// team.subteam_head), and only the team that rotated owns the boxes. When
// no link names the key, a batch touching a single team owns it. "" when
// there is no block or no owner can be told.
func perTeamKeyTeam(sigs []postedLink, ptk map[string]interface{}) string {
	if ptk == nil {
		return ""
	}
	gen, _ := jsonToInt(ptk["generation"])
	only := ""
	for _, s := range sigs {
		if s.TeamID == "" {
			continue
		}
		var inner struct {
			Body struct {
				Team struct {
					PerTeamKey *struct {
						Generation int `json:"generation"`
					} `json:"per_team_key"`
				} `json:"team"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(s.SigInner), &inner) == nil {
			if k := inner.Body.Team.PerTeamKey; k != nil && k.Generation == gen {
				return s.TeamID
			}
		}
		switch only {
		case "":
			only = s.TeamID
		case s.TeamID:
		default:
			only = "-"
		}
	}
	if only == "-" {
		return ""
	}
	return only
}
