// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/keybase/client/go/kbcrypto"
	"github.com/keybase/go-crypto/openpgp"
	"github.com/keybase/go-crypto/openpgp/armor"
	"github.com/keybase/go-crypto/openpgp/packet"
)

// Signature verification for single-link endpoints (sig/post, key/add,
// follow) and for PGP-signed chain links.
//
// A chain link's sig is either a NaclSigInfo packet (kbcrypto) or, when the
// signing key is a PGP key, an armored attached OpenPGP message whose literal
// data is the signed payload (libkb/sign.go::SimpleSign, used by
// PGPKeyBundle.SignToString for both V1 bodies and V2 outer links). A PGP sig
// carries no KID, so it is checked against the caller's PGP public keys the
// server holds: the public_key of each key/add link on the caller's chain
// (SigchainLink.PGPPublicKey), the key the website keygen recorded
// (privateKeys), and the public_key posted with the link itself (a
// self-signed PGP eldest). authorizeLinkBatch then requires the KID of the
// key that verified to be an active key of the caller, exactly as for a NaCl
// signer.

// maxPGPSigMessageSize caps a PGP sig's message size, as libkb/sig.go does.
const maxPGPSigMessageSize int64 = 256 * 1024

func pgpReadConfig() *packet.Config {
	n := maxPGPSigMessageSize
	return &packet.Config{MaxMessageSize: &n}
}

var cleanPGPInputRxx = regexp.MustCompile(`[ \t\r]*\n[ \t\r]*`)

// cleanPGPInput mirrors libkb/pgp_key.go::cleanPGPInput.
func cleanPGPInput(s string) string {
	return strings.Join(cleanPGPInputRxx.Split(strings.TrimSpace(s), -1), "\n")
}

// isPGPSig reports whether sig is an armored PGP message rather than a
// NaclSigInfo packet (libkb/generickey.go::isPGPBundle).
func isPGPSig(sig string) bool {
	return strings.HasPrefix(strings.TrimSpace(sig), "-----BEGIN PGP")
}

// pgpReadKey parses the first key of an armored PGP public key block
// (libkb/pgp_key.go::ReadOneKeyFromString).
func pgpReadKey(armored string) (*openpgp.Entity, error) {
	el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(cleanPGPInput(armored)))
	if err != nil {
		return nil, err
	}
	if len(el) == 0 {
		return nil, errors.New("no key in PGP bundle")
	}
	return el[0], nil
}

// pgpKID is the Keybase KID of a PGP key, computed as
// libkb/pgp_key.go::GetBinaryKID does: 0x01, the primary key's algorithm, the
// sha256 of the primary public key packet without its packet header and its
// version/creation-time/algorithm prefix, 0x0a.
func pgpKID(e *openpgp.Entity) string {
	var buf bytes.Buffer
	_ = e.PrimaryKey.Serialize(&buf)
	b := buf.Bytes()
	hdr := 8
	if len(b) >= 193 {
		hdr++
	}
	if len(b) < hdr {
		return ""
	}
	sum := sha256.Sum256(b[hdr:])
	out := append([]byte{byte(kbcrypto.KeybaseKIDV1), byte(e.PrimaryKey.PubKeyAlgo)}, sum[:]...)
	out = append(out, byte(kbcrypto.IDSuffixKID))
	return hex.EncodeToString(out)
}

// pgpSigBody de-armors a PGP message.
func pgpSigBody(sig string) ([]byte, error) {
	block, err := armor.Decode(strings.NewReader(cleanPGPInput(sig)))
	if err != nil {
		return nil, err
	}
	if block.Type != "PGP MESSAGE" {
		return nil, fmt.Errorf("unexpected PGP armor type %q", block.Type)
	}
	return io.ReadAll(block.Body)
}

// pgpSigPayload returns the literal data of a PGP message without checking
// its signature (libkb/sig.go::ParsedSig.ExtractPayload). Used to recompute
// the link ID of a stored, already verified, PGP-signed link.
func pgpSigPayload(sig string) ([]byte, error) {
	body, err := pgpSigBody(sig)
	if err != nil {
		return nil, err
	}
	md, err := openpgp.ReadMessage(bytes.NewReader(body), openpgp.EntityList{}, nil, pgpReadConfig())
	if err != nil {
		return nil, err
	}
	return io.ReadAll(md.UnverifiedBody)
}

// pgpVerifyAndExtract verifies an attached PGP signature against each
// candidate public key and returns the KID of the key that verified and the
// signed payload. Per key it applies libkb/sig.go::ParsedSig.Verify: the
// message must be signed, by that key (primary fingerprint match; a signing
// subkey counts), the literal data is read in full, and only then is the
// signature error checked.
func pgpVerifyAndExtract(sig string, bundles []string) (string, []byte, error) {
	body, err := pgpSigBody(sig)
	if err != nil {
		return "", nil, err
	}
	seen := map[string]bool{}
	for _, b := range bundles {
		if b == "" || seen[b] {
			continue
		}
		seen[b] = true
		e, err := pgpReadKey(b)
		if err != nil {
			continue
		}
		md, err := openpgp.ReadMessage(bytes.NewReader(body), openpgp.EntityList{e}, nil, pgpReadConfig())
		if err != nil || md.IsEncrypted || !md.IsSigned || md.SignedBy == nil || md.SignedBy.Entity == nil {
			continue
		}
		if !bytes.Equal(md.SignedBy.Entity.PrimaryKey.Fingerprint[:], e.PrimaryKey.Fingerprint[:]) {
			continue
		}
		data, err := io.ReadAll(md.UnverifiedBody)
		if err != nil || md.SignatureError != nil || (md.Signature == nil && md.SignatureV3 == nil) {
			continue
		}
		return pgpKID(e), data, nil
	}
	return "", nil, errors.New("PGP signature does not verify with any key of the user")
}

// verifyLinkSig verifies a chain link's sig and returns the signer's KID and
// the signed payload. pgpKeys supplies the candidate keys for a PGP sig.
func verifyLinkSig(sig string, pgpKeys func() []string) (string, []byte, error) {
	if isPGPSig(sig) {
		return pgpVerifyAndExtract(sig, pgpKeys())
	}
	nk, payload, _, err := kbcrypto.NaclVerifyAndExtract(sig)
	if err != nil {
		return "", nil, err
	}
	if nk == nil {
		return "", nil, errors.New("no signing key")
	}
	return nk.GetKID().String(), payload, nil
}

// callerPGPBundles returns the PGP public keys the server holds for u.
func callerPGPBundles(sc *SigchainStore, u *User) []string {
	var out []string
	if u == nil {
		return out
	}
	if sc != nil {
		for _, l := range sc.UserLinks(u.UID) {
			if l.PGPPublicKey != "" {
				out = append(out, l.PGPPublicKey)
			}
		}
	}
	if b, _, _, ok := privateKeys.Public(u.UID); ok {
		out = append(out, b)
	}
	return out
}

// verifyReverseSig checks the reverse signature of a sibkey delegation the
// way the daemon does when it replays the link (libkb/id_table.go::
// VerifyReverseSig): the new key's signature must verify, and its payload,
// canonicalized, must equal the delegating link's payload with
// body.sibkey.reverse_sig set to null. newKey is the new key's armored PGP
// public key, or "" for a NaCl key (whose KID is in its NaclSigInfo).
func verifyReverseSig(newKID, newKey, reverseSig string, linkPayload []byte) error {
	var signer string
	var p1 []byte
	var err error
	if isPGPSig(reverseSig) {
		if newKey == "" {
			return errors.New("PGP reverse_sig without the new key's public_key")
		}
		signer, p1, err = pgpVerifyAndExtract(reverseSig, []string{newKey})
	} else {
		signer, p1, err = verifyLinkSig(reverseSig, nil)
	}
	if err != nil {
		return fmt.Errorf("reverse_sig does not verify: %w", err)
	}
	if signer != newKID {
		return fmt.Errorf("reverse_sig signed by %s, not the new key %s", signer, newKID)
	}
	if p1, err = canonicalJSON(p1); err != nil {
		return err
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(linkPayload))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return err
	}
	b, _ := body["body"].(map[string]any)
	sk, _ := b["sibkey"].(map[string]any)
	if sk == nil {
		return errors.New("no body.sibkey section")
	}
	sk["reverse_sig"] = nil
	p2, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if !bytes.Equal(p1, p2) {
		return errors.New("reverse_sig payload does not match the link")
	}
	return nil
}

// canonicalJSON mirrors go-jsonw's Canonicalize (decode with UseNumber,
// re-marshal).
func canonicalJSON(in []byte) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// authorizeSingleLink authenticates the caller of sig/post, key/add or
// follow and checks the one link it posts with authorizeLinkBatch (user link
// only). The returned link carries the verified signer, its sig_inner (the
// signed payload for a V1 link) and its chain position, ready for
// appendLinkBatch.
func authorizeSingleLink(r *http.Request, users *UserStore, sessions *Sessions, sc *SigchainStore, link postedLink) (*User, *postedLink, *linkAuthError) {
	links := []postedLink{link}
	caller, aerr := authorizeLinkBatch(r, users, sessions, sc, links, false)
	if aerr != nil {
		return nil, nil, aerr
	}
	l := &links[0]
	if l.dup && l.SigInner == "" {
		// A retried V1 link: authorizeLinkBatch skipped it because the same
		// sig is already stored (verified when it was first posted); read
		// its body back from the sig for the endpoint's own checks.
		if isPGPSig(l.Sig) {
			p, _ := pgpSigPayload(l.Sig)
			l.SigInner = string(p)
		} else if pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(l.Sig); err == nil {
			l.SigInner = string(pkt.Payload)
		}
	}
	if l.Version == 0 {
		l.Version = parseSigInnerVersion(l.SigInner)
	}
	return caller, l, nil
}

// singleLinkBody is the part of a sig/post, key/add or follow link body the
// endpoint-specific checks read.
type singleLinkBody struct {
	Body struct {
		Type string `json:"type"`
		Key  struct {
			KID string `json:"kid"`
		} `json:"key"`
		Sibkey struct {
			KID        string  `json:"kid"`
			ReverseSig *string `json:"reverse_sig"`
		} `json:"sibkey"`
		Subkey struct {
			KID string `json:"kid"`
		} `json:"subkey"`
		PGPUpdate struct {
			KID string `json:"kid"`
		} `json:"pgp_update"`
		Track struct {
			ID string `json:"id"`
		} `json:"track"`
		Untrack struct {
			ID string `json:"id"`
		} `json:"untrack"`
	} `json:"body"`
}

// authorizeKeyAddLink adds the delegation checks of key/add to
// authorizeLinkBatch's: the posted type is the link's body.type; a PGP
// public_key is the key the link delegates (its KID is body.key.kid for an
// eldest link, body.sibkey.kid, body.subkey.kid or body.pgp_update.kid); and
// a sibkey link carries a reverse_sig by the new key over the link
// (libkb/delegatekey.go::Delegator.Run signs KeyProof with the new key
// before the delegating key signs the link; the daemon rejects a sibkey link
// without a valid one, libkb/id_table.go::SibkeyChainLink.VerifyReverseSig).
func authorizeKeyAddLink(l *postedLink, linkType, publicKey string) *linkAuthError {
	if l.dup {
		return nil
	}
	var b singleLinkBody
	if err := json.Unmarshal([]byte(l.SigInner), &b); err != nil {
		return linkErr(SCInputError, "INPUT_ERROR", "bad link body")
	}
	if linkType != "" && b.Body.Type != linkType {
		return linkErr(SCInputError, "INPUT_ERROR", "type %q does not match body.type %q", linkType, b.Body.Type)
	}
	var newKID string
	switch b.Body.Type {
	case "eldest":
		newKID = b.Body.Key.KID
	case "sibkey":
		newKID = b.Body.Sibkey.KID
	case "subkey":
		newKID = b.Body.Subkey.KID
	case "pgp_update":
		newKID = b.Body.PGPUpdate.KID
	}
	pgpKey := ""
	if isPGPPublicBlock(publicKey) {
		e, err := pgpReadKey(publicKey)
		if err != nil {
			return linkErr(SCInputError, "INPUT_ERROR", "bad PGP public_key: %v", err)
		}
		if got := pgpKID(e); got != newKID {
			return linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "public_key %s is not the delegated key %q", got, newKID)
		}
		pgpKey = publicKey
	}
	if b.Body.Type == "sibkey" {
		rs := b.Body.Sibkey.ReverseSig
		if rs == nil || *rs == "" {
			return linkErr(SCKeyBadSig, "KEY_BAD_SIG", "sibkey link without reverse_sig")
		}
		if err := verifyReverseSig(newKID, pgpKey, *rs, []byte(l.SigInner)); err != nil {
			return linkErr(SCKeyBadSig, "KEY_BAD_SIG", "%v", err)
		}
	}
	return nil
}
