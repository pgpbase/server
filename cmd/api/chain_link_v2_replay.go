// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/keybase/client/go/kbcrypto"
	codec "github.com/keybase/go-codec/codec"
)

// V2 sigchain link replay.
//
// When the daemon POSTs a V2 chain link via sig/multi (team.root, change
// membership, etc.), the POST body carries `sig`, `signing_kid`, `type`,
// `seq_type`, `sig_inner`, plus team_id/version — but NOT the `si2` field
// that V2 link import (libkb/chain_link_parse_2.go::importLinkFromServerV2
// Unstubbed) requires.
//
// On replay (team/get returning the chain), we have to reconstruct the
// sig2Imploded packet bit-by-bit:
//
//  1. Parse the stored sig_inner JSON to extract seqno, prev, body.type.
//  2. Map body.type ("team.root", "team.change_membership", ...) to its
//     numeric SigchainV2Type constant (libkb/chain_link_v2.go:33+).
//  3. Build OuterLinkV2Partial2 with version=2, seqno, prev, curr=sha256(
//     sig_inner bytes), link_type, seq_type, ignore_if_unsupported=false.
//  4. msgpack-encode (toarray) → outer payload bytes.
//  5. link_id = sha256(outer payload).
//  6. Build sig2Imploded with a placeholder 64-byte NaclSignature
//     (verification of the outer sig happens later via key.VerifyString
//     — link_id matching itself doesn't depend on the signature bytes).
//  7. msgpack-encode → base64 → si2 field on the wire.
//
// The daemon, on receiving our si2:
//   - decodes the sig2Imploded packet, gets OuterLink with our values.
//   - patches Curr = innerLinkID (sha256 of payload_json — same as our
//     curr), Prev (same), Seqno (same).
//   - EncodePartial(7) → outer payload (byte-identical to ours).
//   - link_id = sha256(outer) == our link_id.

// SigchainV2Type constants we care about (mirrors libkb/chain_link_v2.go).
const (
	v2TypeNone                = 0
	v2TypeEldest              = 1
	v2TypeWebServiceBinding   = 2
	v2TypeTrack               = 3
	v2TypeUntrack             = 4
	v2TypeRevoke              = 5
	v2TypeCryptocurrency      = 6
	v2TypeAnnouncement        = 7
	v2TypeDevice              = 8
	v2TypeWSBindingWithRevoke = 9
	v2TypeCryptoWithRevoke    = 10
	v2TypeSibkey              = 11
	v2TypeSubkey              = 12
	v2TypePGPUpdate           = 13
	v2TypePerUserKey          = 14
	v2TypeWalletStellar       = 15
	v2TypeWotVouch            = 16
	v2TypeWotVouchWithRevoke  = 17
	v2TypeWotReact            = 18
	v2TypeTeamRoot            = 33
	v2TypeTeamNewSubteam      = 34
	v2TypeTeamChangeMember    = 35
	v2TypeTeamRotateKey       = 36
	v2TypeTeamLeave           = 37
	v2TypeTeamSubteamHead     = 38
	v2TypeTeamRenameSubteam   = 39
	v2TypeTeamInvite          = 40
	v2TypeTeamRenameUpPointer = 41
	v2TypeTeamDeleteRoot      = 42
	v2TypeTeamDeleteSubteam   = 43
	v2TypeTeamDeleteUpPointer = 44
	v2TypeTeamSettings        = 46
	v2TypeTeamKBFSSettings    = 47
	v2TypeTeamBotSettings     = 48
)

// v2LinkType_IsTeamLink returns true for the team-side V2 link types (32-48
// range, per upstream libkb/chain_link_v2.go::SigchainV2Type constants).
// Used by ReplayV2Link to pick seq_type=3 (SEMIPRIVATE) for team chains vs
// seq_type=1 (PUBLIC) for user chains.
func v2LinkType_IsTeamLink(v2t int) bool {
	return v2t >= v2TypeTeamRoot && v2t <= v2TypeTeamBotSettings
}

// extractNaclSigFromPacket decodes the base64-encoded NaclSigInfo packet that
// the daemon sends on V2 sigchain POSTs (sig/multi, follow, etc.) and returns
// the [64]byte Ed25519 signature embedded in it. We need the real signature
// bytes — not a placeholder — in our si2 reconstruction because the daemon's
// V2 unstubbed import path (libkb/chain_link_parse_2.go) reassembles a fresh
// NaclSigInfo from (kid, outerPayload, si2.Sig) and later runs ed25519.Verify
// against it. A placeholder zero-signature passes the linkID hash check but
// fails ChainLink.VerifySigWithKeyFamily with libkb.BadSigError.
//
// Empty sig yields a zeroed result without error — link-id-only callers
// (unit tests, the merkle leaf's tail-hash computation) don't care about
// the signature bytes, only the outer-link bytes that feed sha256.
func extractNaclSigFromPacket(sig string) ([64]byte, error) {
	var out [64]byte
	if sig == "" {
		return out, nil
	}
	pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(sig)
	if err != nil {
		return out, fmt.Errorf("decode NaclSigInfo packet: %w", err)
	}
	out = [64]byte(pkt.Sig)
	return out, nil
}

// outerLinkV2Partial2 mirrors libkb.OuterLinkV2Partial2 — toarray encoding
// produces a 7-element msgpack array.
type outerLinkV2Partial2 struct {
	_struct             bool `codec:",toarray"` //nolint
	Version             int
	Seqno               int64
	Prev                []byte // nil for genesis (eldest, team_root)
	Curr                []byte // sha256 of payload_json
	LinkType            int
	SeqType             int
	IgnoreIfUnsupported bool // upstream type SigIgnoreIfUnsupported (bool) — msgpack false = 0xc2, not int 0 = 0x00
}

// sig2ImplodedPacket mirrors libkb.sig2Imploded.
type sig2ImplodedPacket struct {
	_struct   bool `codec:",toarray"` //nolint
	Sig       [64]byte
	OuterLink outerLinkV2Partial2
	NumFields int
}

// codecHandle returns the same msgpack handle upstream uses (kbcrypto.CodecHandle).
func codecHandle() *codec.MsgpackHandle {
	mh := &codec.MsgpackHandle{}
	mh.WriteExt = true
	return mh
}

func msgpackEncode(v interface{}) ([]byte, error) {
	var out []byte
	if err := codec.NewEncoderBytes(&out, codecHandle()).Encode(v); err != nil {
		return nil, err
	}
	return out, nil
}

// v2LinkTypeFromString returns the SigchainV2Type integer corresponding to a
// body.type string. Returns 0 (None) for unknown types; the daemon will
// reject those at sig verification time.
func v2LinkTypeFromString(t string) int {
	switch t {
	case "eldest":
		return v2TypeEldest
	case "web_service_binding":
		return v2TypeWebServiceBinding
	case "track":
		return v2TypeTrack
	case "untrack":
		return v2TypeUntrack
	case "revoke":
		return v2TypeRevoke
	case "cryptocurrency":
		return v2TypeCryptocurrency
	case "announcement":
		return v2TypeAnnouncement
	case "device":
		return v2TypeDevice
	case "sibkey":
		return v2TypeSibkey
	case "subkey":
		return v2TypeSubkey
	case "pgp_update":
		return v2TypePGPUpdate
	case "per_user_key":
		return v2TypePerUserKey
	case "wallet.stellar":
		return v2TypeWalletStellar
	case "wot.vouch":
		return v2TypeWotVouch
	case "wot.react":
		return v2TypeWotReact
	case "team.root":
		return v2TypeTeamRoot
	case "team.new_subteam":
		return v2TypeTeamNewSubteam
	case "team.change_membership":
		return v2TypeTeamChangeMember
	case "team.rotate_key":
		return v2TypeTeamRotateKey
	case "team.leave":
		return v2TypeTeamLeave
	case "team.subteam_head":
		return v2TypeTeamSubteamHead
	case "team.rename_subteam":
		return v2TypeTeamRenameSubteam
	case "team.rename_up_pointer":
		return v2TypeTeamRenameUpPointer
	case "team.delete_subteam":
		return v2TypeTeamDeleteSubteam
	case "team.delete_up_pointer":
		return v2TypeTeamDeleteUpPointer
	case "team.invite":
		return v2TypeTeamInvite
	case "team.delete_root":
		return v2TypeTeamDeleteRoot
	case "team.settings":
		return v2TypeTeamSettings
	case "team.kbfs":
		return v2TypeTeamKBFSSettings
	case "team.bot_settings":
		return v2TypeTeamBotSettings
	}
	return v2TypeNone
}

// ReplayV2Link reconstructs the si2 base64 + link_id hex for a stored
// SigchainLink. Returns ("", "", err) on failure; the caller should fall
// back to the raw stored fields and accept that the daemon will reject the
// link on link_id mismatch.
//
// This is the V2 analog of EldestLinkV1's si1 path — same end goal (the
// daemon decoding our packet and confirming the link is valid), different
// wire format (V2 wraps the inner sig in a msgpack-encoded outer link).
func ReplayV2Link(link *SigchainLink) (si2 string, linkID string, err error) {
	if link.SigInner == "" {
		return "", "", fmt.Errorf("sig_inner is empty")
	}

	// Parse the inner payload for seqno + prev + ignore_if_unsupported.
	// The latter is only present (set true) in the inner when the link's
	// kbsig.go::ProofMetadata.IgnoreIfUnsupported was true — see
	// libkb/kbsig.go:479-484. False values are omitted (Go's zero-value
	// json.Unmarshal default → false, which matches). MakeSig passes the
	// SAME bool to the OuterLinkV2 encoding, so reading it from inner is
	// a faithful proxy for what the daemon put in the outer-link bytes.
	var inner struct {
		Body struct {
			Type string `json:"type"`
		} `json:"body"`
		Prev                *string `json:"prev"`
		Seqno               int64   `json:"seqno"`
		IgnoreIfUnsupported bool    `json:"ignore_if_unsupported"`
	}
	if jerr := json.Unmarshal([]byte(link.SigInner), &inner); jerr != nil {
		return "", "", fmt.Errorf("sig_inner not valid JSON: %w", jerr)
	}

	var prevBytes []byte
	if inner.Prev != nil && *inner.Prev != "" {
		prevBytes, err = hex.DecodeString(*inner.Prev)
		if err != nil {
			return "", "", fmt.Errorf("prev hex decode: %w", err)
		}
	}

	// Inner link ID = sha256(sig_inner bytes). Drives the OuterLink.Curr
	// field; the daemon overwrites it on decode but we set the same value so
	// the encoded bytes match the daemon's recomputation. (Upstream's
	// sigChainPayloadJSON.Hash() is sha256, not sha512 — see
	// libkb/chain_link.go::ComputeLinkID.)
	innerLinkID := sha256.Sum256([]byte(link.SigInner))

	linkType := v2LinkTypeFromString(link.Type)
	seqType := link.SeqType
	if seqType == 0 {
		// Per protocol/avdl/keybase1/common.avdl::SeqType:
		//   1=PUBLIC (user chain), 2=PRIVATE, 3=SEMIPRIVATE (team chain).
		// Upstream consistency: every user-chain V2 link the daemon makes
		// passes keybase1.SeqType_PUBLIC into MakeSig (see e.g.
		// engine/track_token.go:249, engine/untrack.go:211, engine/
		// cryptocurrency.go:137, engine/prove.go:212, engine/wot_*.go).
		// fixupSeqType in libkb/chain_link_parse_2.go:74 also defaults
		// SeqType_NONE→PUBLIC on the decode side, confirming PUBLIC as
		// the user-chain default.
		// Team chains use SeqType_SEMIPRIVATE (3) — see teams/sig.go:294
		// and teams/teams.go:774.
		// MakeSig's seqType is encoded in the outer-link msgpack BEFORE
		// the hash, so getting it wrong shifts our reconstructed linkID
		// off the client's — MerkleCheckPostedUserSig then fails with
		// "sigchain link not found at seqno N" after a successful POST.
		if v2LinkType_IsTeamLink(linkType) {
			seqType = 3
		} else {
			seqType = 1
		}
	}

	outer := outerLinkV2Partial2{
		Version:             2,
		Seqno:               inner.Seqno,
		Prev:                prevBytes,
		Curr:                innerLinkID[:],
		LinkType:            linkType,
		SeqType:             seqType,
		IgnoreIfUnsupported: inner.IgnoreIfUnsupported,
	}

	outerBytes, err := msgpackEncode(outer)
	if err != nil {
		return "", "", fmt.Errorf("encode outer: %w", err)
	}
	lid := sha256.Sum256(outerBytes)
	linkID = hex.EncodeToString(lid[:])

	// Build sig2Imploded with the REAL 64-byte NaclSignature extracted from
	// the daemon-supplied `sig` field. The daemon's V2 unstubbed import path
	// (libkb/chain_link_parse_2.go::importLinkFromServerV2Unstubbed) rebuilds
	// a NaclSigInfo packet from si2's Sig + the outer-link bytes and uses
	// that for ChainLink.VerifySigWithKeyFamily — which calls
	// key.VerifyString(reassembledPacket, outerBytes) → ed25519.Verify(pub,
	// outerBytes, NaclSignature). If si2.Sig is the [64]byte placeholder
	// the verify fails with libkb.BadSigError "verify failed" even though
	// the outer-link bytes are correct.
	//
	// link.Sig is the daemon's base64-encoded NaclSigInfo packet (see
	// kbcrypto.SignToStringV0). Decode → extract .Sig → reuse.
	sigBytes, err := extractNaclSigFromPacket(link.Sig)
	if err != nil {
		return "", "", fmt.Errorf("extract NaclSig from packet: %w", err)
	}
	pkt := sig2ImplodedPacket{
		Sig:       sigBytes,
		OuterLink: outer,
		NumFields: 7,
	}
	si2Bytes, err := msgpackEncode(pkt)
	if err != nil {
		return "", "", fmt.Errorf("encode sig2: %w", err)
	}
	si2 = base64.StdEncoding.EncodeToString(si2Bytes)
	return si2, linkID, nil
}

// Reference unused symbols to keep the kbcrypto import live without
// introducing a build-time dependency the IDE flags as unused.
var _ = kbcrypto.SigKbEddsa
