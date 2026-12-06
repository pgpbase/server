// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/keybase/client/go/kbcrypto"
	codec "github.com/keybase/go-codec/codec"
	"golang.org/x/crypto/scrypt"
)

// Authentication and authorization for the chain-posting endpoints
// (sig/multi, key/multi), the active-key view that NIST, KBFS and chat
// authentication trust, and the server-side passphrase verifier used by
// simplified-shape (website) signups.
//
// Every caller of sig/multi and key/multi in the upstream daemon posts with
// APISessionTypeREQUIRED (teams/create.go, teams/teams.go::postMulti,
// teams/rename.go, libkb/delegatekeyaggregator.go, engine/revoke.go,
// engine/puk_roll.go, engine/kex2_provisionee.go), so the request carries
// either a NIST signed by an active device key or a legacy session token
// (signup's provisional session, or the session the kex2 provisioner minted
// via new_session for the provisionee). Every link the daemon posts is a
// NaclSigInfo whose payload is the V1 JSON body or the V2 outer link, signed
// by the key named in signing_kid.

// ---- passphrase verifier -------------------------------------------------

const passphraseVerifierPrefix = "scrypt1$"

// newPassphraseVerifier returns a salted scrypt verifier for passphrase.
func newPassphraseVerifier(passphrase string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := scrypt.Key([]byte(passphrase), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return passphraseVerifierPrefix + hex.EncodeToString(salt) + "$" + hex.EncodeToString(key), nil
}

// checkPassphraseVerifier reports whether passphrase matches verifier.
func checkPassphraseVerifier(verifier, passphrase string) bool {
	if passphrase == "" || !strings.HasPrefix(verifier, passphraseVerifierPrefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(verifier, passphraseVerifierPrefix), "$")
	if len(parts) != 2 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[0])
	want, err2 := hex.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := scrypt.Key([]byte(passphrase), salt, 1<<15, 8, 1, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// hasPassphraseCredential reports whether the user has any stored passphrase
// proof (pwh, PDPKA5 key or server-side verifier).
func hasPassphraseCredential(u *User) bool {
	return u.PWHash != "" || u.PDPKA5KID != "" || u.PassphraseVerifier != ""
}

// ---- active key view -----------------------------------------------------

// chainRevokedKIDs returns the KIDs revoked by revoke sections
// (body.revoke.kid / body.revoke.kids, libkb/kbsig.go::RevokeKeysProof) of
// the user's stored chain links.
func chainRevokedKIDs(uid string) map[string]bool {
	out := map[string]bool{}
	sc := activeSigchain.Load()
	if sc == nil {
		return out
	}
	for _, l := range sc.UserLinks(uid) {
		var in struct {
			Body struct {
				Revoke struct {
					KID  string   `json:"kid"`
					KIDs []string `json:"kids"`
				} `json:"revoke"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(l.SigInner), &in) != nil {
			continue
		}
		if in.Body.Revoke.KID != "" {
			out[in.Body.Revoke.KID] = true
		}
		for _, k := range in.Body.Revoke.KIDs {
			out[k] = true
		}
	}
	return out
}

// activeKIDs returns the user's currently valid keys: chain keys plus device
// keys, minus keys revoked on the chain and keys of revoked devices (Status
// != 0). A deleted user has none. With signingOnly, device encryption KIDs are
// left out. This is the set authentication trusts; public_keys.all_bundles
// keeps every key ever delegated because the daemon needs revoked keys to
// replay older chain links (libkb/keyfamily.go).
func activeKIDs(u *User, signingOnly bool) []string {
	if u == nil || u.Deleted {
		return []string{}
	}
	revoked := chainRevokedKIDs(u.UID)
	for _, d := range u.Devices {
		if d.Status != 0 {
			if d.SigningKID != "" {
				revoked[d.SigningKID] = true
			}
			if d.EncryptKID != "" {
				revoked[d.EncryptKID] = true
			}
		}
	}
	out := []string{}
	seen := map[string]bool{}
	add := func(k string) {
		if k != "" && !revoked[k] && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	_, chain := userChainKIDs(u)
	for _, k := range chain {
		add(k)
	}
	for _, d := range u.Devices {
		add(d.SigningKID)
		if !signingOnly {
			add(d.EncryptKID)
		}
	}
	return out
}

// ---- chain-link batch authorization --------------------------------------

// postedLink is one entry of a sig/multi or key/multi sigs[] array.
type postedLink struct {
	Sig        string                     `json:"sig"`
	SigningKID string                     `json:"signing_kid"`
	Type       string                     `json:"type"`
	SeqType    int                        `json:"seq_type"`
	SigInner   string                     `json:"sig_inner"`
	TeamID     string                     `json:"team_id,omitempty"`
	Version    int                        `json:"version"`
	Expansions map[string]json.RawMessage `json:"expansions,omitempty"`

	// pgpKey is an armored PGP public key posted with the link (key/add's
	// public_key). It is a candidate signer for a self-signed eldest link and
	// is stored with the link, so later PGP-signed links can be verified.
	pgpKey string

	// dup marks a retried post of a link already stored in its chain
	// (libkb retries key/multi and sig/multi when a response is lost). It
	// is acknowledged without being stored again or re-running side effects.
	dup bool
	// pos is the link's seqno, prev and link ID, read from the signed
	// payload; AppendOrdered checks it against the chain.
	pos *linkPosition
}

// linkInner is the part of a link body the authorization checks read.
type linkInner struct {
	Body struct {
		Type string `json:"type"`
		Key  struct {
			UID string `json:"uid"`
			KID string `json:"kid"`
		} `json:"key"`
		Sibkey struct {
			KID string `json:"kid"`
		} `json:"sibkey"`
		Team struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			IsImplicit bool   `json:"is_implicit"`
			IsPublic   bool   `json:"is_public"`
			Parent     struct {
				ID string `json:"id"`
			} `json:"parent"`
			Subteam struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"subteam"`
			Members struct {
				Owner []string `json:"owner"`
			} `json:"members"`
		} `json:"team"`
	} `json:"body"`
}

type linkAuthError struct {
	code       int
	name, desc string
}

func (e *linkAuthError) write(w http.ResponseWriter, endpoint string) {
	writeEnvelope(w, http.StatusOK, statusErr(e.code, e.name, endpoint+": "+e.desc), nil)
}

func linkErr(code int, name, format string, args ...any) *linkAuthError {
	return &linkAuthError{code: code, name: name, desc: fmt.Sprintf(format, args...)}
}

// outerLinkCurr returns the curr (inner payload hash) field of a msgpack V2
// outer link (libkb/chain_link_v2.go::OuterLinkV2: version, seqno, prev,
// curr, ...).
func outerLinkCurr(outer []byte) ([]byte, bool) {
	var arr []interface{}
	if err := codec.NewDecoderBytes(outer, kbcrypto.CodecHandle()).Decode(&arr); err != nil || len(arr) < 4 {
		return nil, false
	}
	switch v := arr[3].(type) {
	case []byte:
		return v, true
	case string:
		return []byte(v), true
	}
	return nil, false
}

// authorizeLinkBatch authenticates the caller and checks every posted link
// before any is stored, so a batch is accepted or refused as a whole:
//
//   - the signature verifies, by the key named in signing_kid (a NaclSigInfo,
//     or an OpenPGP message signed by one of the caller's PGP keys, see
//     link_verify_pgp.go); for a V1
//     link the signed payload becomes sig_inner, for a V2 link the outer
//     link's curr must be sha256(sig_inner);
//   - body.key.uid is the caller (user links are filed under the caller,
//     never a uid taken from the body);
//   - the signer is an active key of the caller or a sibkey/eldest
//     delegated earlier in the same batch; an eldest link is accepted only
//     self-signed, on a self-chain user that has no eldest yet (signup);
//   - team links pass authorizeTeamLink;
//   - the link's seqno and prev are readable (the handler then appends the
//     batch with SigchainStore.AppendOrdered, which checks them against the
//     chain atomically).
//
// allowTeam is false for key/multi, whose entries are user links only.
func authorizeLinkBatch(r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore, links []postedLink, allowTeam bool) (*User, *linkAuthError) {
	caller, ok := identifyCallerUser(r, users, sessions)
	if !ok {
		return nil, linkErr(SCBadSession, "BAD_SESSION", "caller not authenticated")
	}
	active := map[string]bool{}
	for _, k := range activeKIDs(caller, true) {
		active[k] = true
	}
	batchKeys := map[string]bool{}
	hasEldest := !caller.SelfChain
	if caller.SelfChain {
		eldest, _ := selfChainEldest(selfChainLinks(caller.UID))
		hasEldest = eldest != ""
	}
	for i := range links {
		s := &links[i]
		if !allowTeam {
			s.TeamID = ""
		}
		if sigchain.HasLink(caller.UID, s.TeamID, s.Sig) {
			s.dup = true
			continue
		}
		signer, payload, err := verifyLinkSig(s.Sig, func() []string {
			return append(callerPGPBundles(sigchain, caller), s.pgpKey)
		})
		if err != nil {
			return nil, linkErr(SCKeyBadSig, "KEY_BAD_SIG", "link %d: signature does not verify", i)
		}
		if s.SigningKID != "" && s.SigningKID != signer {
			return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "link %d: signed by %s, not signing_kid %s", i, signer, s.SigningKID)
		}
		s.SigningKID = signer
		if len(payload) > 0 && payload[0] == '{' {
			// V1: the signed payload is the link body.
			s.SigInner = string(payload)
		} else {
			curr, ok := outerLinkCurr(payload)
			sum := sha256.Sum256([]byte(s.SigInner))
			if !ok || s.SigInner == "" || !bytes.Equal(curr, sum[:]) {
				return nil, linkErr(SCKeyBadSig, "KEY_BAD_SIG", "link %d: sig_inner does not match the signed outer link", i)
			}
		}
		pos, err := linkPositionFromPayload(payload, s.SigInner)
		if err != nil {
			return nil, linkErr(SCKeyBadSig, "KEY_BAD_SIG", "link %d: %v", i, err)
		}
		s.pos = pos
		var in linkInner
		if err := json.Unmarshal([]byte(s.SigInner), &in); err != nil {
			return nil, linkErr(SCInputError, "INPUT_ERROR", "link %d: bad link body", i)
		}
		if !strings.EqualFold(in.Body.Key.UID, caller.UID) {
			return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "link %d: body.key.uid %q is not the caller", i, in.Body.Key.UID)
		}
		if in.Body.Key.KID != "" && in.Body.Key.KID != signer {
			return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "link %d: body.key.kid is not the signing key", i)
		}
		typ := s.Type
		if typ == "" {
			typ = in.Body.Type
		}
		if s.TeamID == "" && (typ == "eldest" || in.Body.Type == "eldest") {
			if hasEldest || in.Body.Key.KID != signer {
				return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "link %d: eldest link not allowed for this user", i)
			}
			hasEldest = true
			batchKeys[signer] = true
		} else if !active[signer] && !batchKeys[signer] {
			return nil, linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "link %d: %s is not an active key of %s", i, signer, caller.Username)
		}
		if s.TeamID == "" && typ == "sibkey" && in.Body.Sibkey.KID != "" {
			batchKeys[in.Body.Sibkey.KID] = true
		}
		if s.TeamID != "" {
			if err := authorizeTeamLink(sigchain, users, caller, s.TeamID, typ, s.SigInner, &in); err != nil {
				err.desc = fmt.Sprintf("link %d: %s", i, err.desc)
				return nil, err
			}
		}
	}
	return caller, nil
}

// teamRoleRank orders keybase1.TeamRole values (0 none, 1 reader, 2 writer,
// 3 admin, 4 owner, 5 bot, 6 restricted_bot) by privilege.
func teamRoleRank(role int) int {
	switch role {
	case 1:
		return 3
	case 2:
		return 4
	case 3:
		return 5
	case 4:
		return 6
	case 5:
		return 2
	case 6:
		return 1
	}
	return 0
}

const (
	rankReader = 3
	rankWriter = 4
	rankAdmin  = 5
	rankOwner  = 6
)

// teamParentID returns the parent team of a subteam, from its subteam_head.
func teamParentID(sigchain *SigchainStore, teamID string) string {
	for _, l := range sigchain.TeamLinks(teamID) {
		if l.Type != "team.subteam_head" {
			continue
		}
		var in linkInner
		if json.Unmarshal([]byte(l.SigInner), &in) == nil {
			return strings.ToLower(in.Body.Team.Parent.ID)
		}
	}
	return ""
}

func uvUID(uv string) string {
	if i := strings.IndexByte(uv, '%'); i >= 0 {
		uv = uv[:i]
	}
	return strings.ToLower(strings.TrimSpace(uv))
}

func rootTeamName(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[:i]
	}
	return name
}

// authorizeTeamLink checks a team link against the server's team state, with
// the role a signer needs per upstream teams/chain.go: a new team (team.root,
// team.subteam_head) must not exist yet and its name must be free; team.root
// must list the caller as owner; team.subteam_head needs admin in the parent;
// team.leave needs membership; team.rotate_key and team.kbfs need writer;
// team.delete_root needs owner; every other team link needs admin (implicit
// admins of a subteam included, via SigchainStore role fan-in).
func authorizeTeamLink(sigchain *SigchainStore, users *UserStore, caller *User, teamID, typ, sigInner string, in *linkInner) *linkAuthError {
	teamID = strings.ToLower(teamID)
	if in.Body.Team.ID != "" && !strings.EqualFold(in.Body.Team.ID, teamID) {
		return linkErr(SCInputError, "INPUT_ERROR", "body.team.id does not match team_id")
	}
	uid := strings.ToLower(caller.UID)
	role := func(id string) int {
		return teamRoleRank(teamMemberRoles(sigchain, id, map[string]bool{})[uid])
	}
	denied := func(what string) *linkAuthError {
		return linkErr(SCTeamWritePermDenied, "TEAM_WRITE_PERM_DENIED", "%s: %s lacks permission on team %s", typ, caller.Username, what)
	}
	nameFree := func(name string) bool {
		id := sigchain.LookupExplicitTeam(name)
		return id == "" || id == teamID
	}
	switch typ {
	case "team.root":
		if len(sigchain.TeamLinks(teamID)) > 0 {
			return linkErr(SCInputError, "INPUT_ERROR", "team %s already exists", teamID)
		}
		owner := false
		for _, uv := range in.Body.Team.Members.Owner {
			if uvUID(uv) == uid {
				owner = true
			}
		}
		if !owner {
			return denied(teamID)
		}
		if name, ok := explicitTeamNameFromTeamRoot(sigInner); ok && !nameFree(name) {
			return linkErr(SCInputError, "INPUT_ERROR", "team name %q is taken", name)
		}
		if in.Body.Team.IsImplicit {
			if name, public, ok := implicitDisplayNameFromTeamRoot(sigInner, users); ok {
				if id := sigchain.LookupImplicitTeam(name, public); id != "" && id != teamID {
					return linkErr(SCInputError, "INPUT_ERROR", "implicit team %q exists", name)
				}
			}
		}
		return nil
	case "team.subteam_head":
		if len(sigchain.TeamLinks(teamID)) > 0 {
			return linkErr(SCInputError, "INPUT_ERROR", "team %s already exists", teamID)
		}
		parent := strings.ToLower(in.Body.Team.Parent.ID)
		if parent == "" || role(parent) < rankAdmin {
			return denied(parent)
		}
		name := in.Body.Team.Name
		if pn := sigchain.ExplicitTeamName(parent); pn != "" && name != "" && !strings.HasPrefix(name, pn+".") {
			return linkErr(SCInputError, "INPUT_ERROR", "subteam name %q is not under %q", name, pn)
		}
		if name != "" && !nameFree(name) {
			return linkErr(SCInputError, "INPUT_ERROR", "team name %q is taken", name)
		}
		return nil
	}
	if len(sigchain.TeamLinks(teamID)) == 0 {
		return linkErr(SCTeamNotFound, "TEAM_NOT_FOUND", "no team %s", teamID)
	}
	need := rankAdmin
	switch typ {
	case "team.leave":
		need = 1
	case "team.rotate_key", "team.kbfs":
		need = rankWriter
	case "team.delete_root":
		need = rankOwner
	}
	if role(teamID) < need {
		return denied(teamID)
	}
	switch typ {
	case "team.rename_subteam", "team.delete_subteam":
		child := strings.ToLower(in.Body.Team.Subteam.ID)
		if child == "" || teamParentID(sigchain, child) != teamID {
			return linkErr(SCInputError, "INPUT_ERROR", "%s is not a subteam of %s", child, teamID)
		}
		if typ == "team.rename_subteam" {
			if newName := in.Body.Team.Subteam.Name; newName != "" && !renameAllowed(sigchain, child, newName) {
				return linkErr(SCInputError, "INPUT_ERROR", "cannot rename to %q", newName)
			}
		}
	case "team.rename_up_pointer":
		if newName := in.Body.Team.Name; newName != "" && !renameAllowed(sigchain, teamID, newName) {
			return linkErr(SCInputError, "INPUT_ERROR", "cannot rename to %q", newName)
		}
	}
	return nil
}

// renameAllowed reports whether subteam teamID may take newName: the name is
// free (or already its own) and keeps the subteam's root ancestor.
func renameAllowed(sigchain *SigchainStore, teamID, newName string) bool {
	if id := sigchain.LookupExplicitTeam(newName); id != "" && id != teamID {
		return false
	}
	cur := sigchain.ExplicitTeamName(teamID)
	return cur == "" || rootTeamName(cur) == rootTeamName(newName)
}
