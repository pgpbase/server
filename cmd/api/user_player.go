// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"github.com/keybase/client/go/kbcrypto"
	"github.com/keybase/client/go/libkb"
	"github.com/keybase/client/go/logger"
	"github.com/keybase/client/go/protocol/keybase1"
	jsonw "github.com/keybase/go-jsonw"
)

// User sigchain semantics.
//
// Every user link posted to sig/multi, key/multi, sig/post, key/add or follow
// is replayed, before it is stored, with the code the daemon runs when it
// loads the user (libkb/sig_chain.go): the user's chain is rendered exactly as
// sig/get serves it (sigGetEntry, after the seeded bootstrap links), with the
// new links on top; each entry is imported with libkb.ImportLinkFromServer
// (SigChain.LoadServerBody), and SigChain.VerifySigsAndComputeKeys replays it
// against the key family built by libkb.ParseKeyFamily from the bundles
// user/lookup serves (all_bundles), with the eldest KID the merkle leaf
// carries. That runs VerifyChain (prev hashes, seqnos, uid and username of
// every link, high skips) and verifySubchain on the current subchain and on
// every earlier one: the first link of a subchain must be its eldest key;
// links that delegate or revoke keys, and the tip, must be signed by a sibkey
// active at the link (FindActiveSibkeyAtTime: never delegated, revoked or not
// a sibkey are all refused); a delegated key must be in the key family;
// sibkeys carry a valid reverse signature by the new key, per-user keys
// theirs; revocations by kid and by sig id are applied; devices are updated.
// A chain whose new tip names another eldest key starts a new subchain (a
// reset), as cropToRightmostSubchain splits it.
//
// One rule is the server's own, because libkb records it without checking
// it: a subkey's parent_kid must be an active sibkey (the daemon always
// delegates a device's encryption subkey under that device's sibkey).
//
// libkb does not refuse revoking an unknown or already revoked key (RevokeKid
// and RevokeSig no-op), so neither does the server.
//
// The resulting key state (active sibkeys and subkeys at the tip) is cached
// per user in SigchainStore.userKeys, updated under SigchainStore.mu together
// with AppendOrdered's append, rebuilt lazily from the stored links after a
// restart or Restore (or links stored by Accept). activeKIDs uses it for the
// key set NIST, KBFS and chat authentication trust.
//
// Not checked here: the merkle seqno links claim (the server's merkle tree is
// built from the chain), PGP key revocation inside the key material (libkb
// merges PGP key versions permissively), and proofs' remote content.

// userReplayInfo is what the replay of a user's chain needs besides the
// stored links. It is gathered outside SigchainStore.mu (the user store and
// the bootstrap derivation take their own locks and time).
type userReplayInfo struct {
	uid, username string
	selfChain     bool
	// prefix is the seeded user's synthesized bootstrap links, as sig/get
	// serves them; empty for a self-chain user.
	prefix []json.RawMessage
	// prefixKIDs are the keys the bootstrap links delegate.
	prefixKIDs []string
	// eldest is a seeded user's merkle eldest KID (fixed); a self-chain
	// user's follows its chain (selfChainEldest).
	eldest string
	// bundles are the keys user/lookup serves besides the ones the stored
	// links delegate: device keys and the website-generated PGP key.
	bundles []string
}

// seededBootstrap caches a seeded user's bootstrap entries and keys (their
// derivation runs scrypt), keyed by uid and username.
var seededBootstrap sync.Map // string → *seededBootstrapEntry

type seededBootstrapEntry struct {
	entries []json.RawMessage
	eldest  string
	kids    []string
}

func seededBootstrapFor(username, uid string) *seededBootstrapEntry {
	key := uid + "|" + username
	if e, ok := seededBootstrap.Load(key); ok {
		return e.(*seededBootstrapEntry)
	}
	e := &seededBootstrapEntry{}
	for _, l := range bootstrapChainV1(username, uid) {
		if b, err := json.Marshal(l); err == nil {
			e.entries = append(e.entries, b)
		}
	}
	e.eldest, e.kids = seededBootstrapKIDs(username)
	seededBootstrap.Store(key, e)
	return e
}

// userReplayInfoFor gathers u's replay info. Caller must not hold the
// sigchain lock.
func userReplayInfoFor(u *User) *userReplayInfo {
	info := &userReplayInfo{uid: strings.ToLower(u.UID), username: u.Username, selfChain: u.SelfChain}
	if !u.SelfChain {
		b := seededBootstrapFor(u.Username, u.UID)
		info.prefix, info.prefixKIDs, info.eldest = b.entries, b.kids, b.eldest
	}
	for _, d := range u.Devices {
		for _, k := range []string{d.SigningKID, d.EncryptKID} {
			if k != "" {
				info.bundles = append(info.bundles, k)
			}
		}
	}
	if b, _, _, ok := privateKeys.Public(u.UID); ok {
		info.bundles = append(info.bundles, b)
	}
	return info
}

// userKeyState is the replayed key state of a user chain.
type userKeyState struct {
	links    int    // stored links the state reflects
	username string // the username the chain was replayed under
	prefix   int    // bootstrap links before the stored ones
	// verified: the chain has an eldest key, so its key family was
	// computed (a chain without one is only checked by VerifyChain, as
	// the daemon does when the merkle leaf has no eldest).
	verified bool
	known    map[string]bool // every key a link of the chain delegated
	active   map[string]bool // active sibkeys and subkeys at the tip
	sibkeys  map[string]bool // active sibkeys at the tip
	err      error           // the stored chain does not replay
}

var (
	userPlayerGOnce sync.Once
	userPlayerGCtx  *libkb.GlobalContext
)

// userPlayerG returns the GlobalContext the user chain player runs with.
// SigChain.LoadServerBody puts every imported link into g.LinkCache() and
// typed links read their payload through g.PayloadCache, so unlike the team
// player's context this one is Init'ed and has its in-memory caches
// (FlushCaches builds them without opening any database). No API client,
// local database or daemon state is configured, and its home points at a
// directory that is never created.
func userPlayerG() *libkb.GlobalContext {
	userPlayerGOnce.Do(func() {
		g := libkb.NewGlobalContext()
		g.Log = logger.NewNull()
		g.VDL = libkb.NewVDebugLog(g.Log)
		g.Init()
		g.Env.Test.Home = filepath.Join(os.TempDir(), "pgpbase-user-player-unused-home")
		g.FlushCaches()
		userPlayerGCtx = g
	})
	return userPlayerGCtx
}

// newComputedKeyFamily returns an empty ComputedKeyFamily over kf, for
// SigChain.VerifySigsAndComputeKeys to fill. libkb builds one only inside its
// user and sigchain loaders (whose key family field is unexported), so the
// field is set by reflection; TestNewComputedKeyFamily pins the field.
func newComputedKeyFamily(g *libkb.GlobalContext, kf *libkb.KeyFamily) (*libkb.ComputedKeyFamily, error) {
	ckf := &libkb.ComputedKeyFamily{Contextified: libkb.NewContextified(g)}
	f := reflect.ValueOf(ckf).Elem().FieldByName("kf")
	if !f.IsValid() || f.Type() != reflect.TypeOf(kf) {
		return nil, errors.New("libkb.ComputedKeyFamily has no kf *KeyFamily field")
	}
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(kf))
	return ckf, nil
}

// replayUserChain replays info's chain with links as its stored links (see
// the comment at the top of the file) and returns its key state.
func replayUserChain(info *userReplayInfo, links []*SigchainLink) (*userKeyState, error) {
	st := &userKeyState{links: len(links), username: info.username, prefix: len(info.prefix),
		known: map[string]bool{}, active: map[string]bool{}, sibkeys: map[string]bool{}}
	chainKIDs := append(append([]string{}, info.prefixKIDs...), selfChainKIDs(links)...)
	for _, k := range chainKIDs {
		st.known[k] = true
	}
	if len(info.prefix)+len(links) == 0 {
		return st, nil
	}
	g := userPlayerG()
	m := libkb.NewMetaContextBackground(g)
	uid, err := keybase1.UIDFromString(info.uid)
	if err != nil {
		return nil, err
	}

	sigs := append([]json.RawMessage{}, info.prefix...)
	for i, l := range links {
		b, err := json.Marshal(sigGetEntry(l, len(info.prefix)+i+1))
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, b)
	}
	body, err := json.Marshal(map[string]any{"status": map[string]any{"code": 0}, "sigs": sigs})
	if err != nil {
		return nil, err
	}
	sc := &libkb.SigChain{Contextified: libkb.NewContextified(g)}
	sc.SetUIDUsername(uid, info.username)
	if _, err := sc.LoadServerBody(m, body, 0, nil, ""); err != nil {
		return nil, err
	}

	// The key family: what user/lookup serves as all_bundles.
	bundles := append(append([]string{}, chainKIDs...), info.bundles...)
	for _, l := range links {
		if l.PGPPublicKey != "" {
			bundles = append(bundles, l.PGPPublicKey)
		}
	}
	raw, err := json.Marshal(map[string]any{"all_bundles": bundles})
	if err != nil {
		return nil, err
	}
	jw, err := jsonw.Unmarshal(raw)
	if err != nil {
		return nil, err
	}
	kf, err := libkb.ParseKeyFamily(g, jw)
	if err != nil {
		return nil, err
	}
	ckf, err := newComputedKeyFamily(g, kf)
	if err != nil {
		return nil, err
	}

	// The eldest KID the merkle leaf carries (merkle.go::LeafNodeForUsers).
	eldest := info.eldest
	if info.selfChain {
		eldest, _ = selfChainEldest(links)
	}
	if _, err := sc.VerifySigsAndComputeKeys(m, keybase1.KIDFromString(eldest), ckf, uid); err != nil {
		return nil, err
	}
	if eldest == "" {
		return st, nil
	}
	st.verified = true
	for _, k := range ckf.GetAllActiveSibkeys() {
		st.active[k.GetKID().String()] = true
		st.sibkeys[k.GetKID().String()] = true
	}
	for _, k := range ckf.GetAllActiveSubkeys() {
		st.active[k.GetKID().String()] = true
	}
	return st, nil
}

// userReplayErr maps a libkb refusal to a status the daemon understands.
func userReplayErr(err error) *linkAuthError {
	var (
		revoked  libkb.KeyRevokedError
		expired  libkb.KeyExpiredError
		noKey    libkb.NoKeyError
		badKey   kbcrypto.BadKeyError
		badSig   libkb.BadSigError
		rsig     libkb.ReverseSigError
		verifErr kbcrypto.VerificationError
	)
	switch {
	case errors.As(err, &revoked), errors.As(err, &expired), errors.As(err, &noKey), errors.As(err, &badKey):
		return linkErr(SCSigWrongKey, "SIG_WRONG_KEY", "user chain does not replay: %v", err)
	case errors.As(err, &badSig), errors.As(err, &rsig), errors.As(err, &verifErr):
		return linkErr(SCKeyBadSig, "KEY_BAD_SIG", "user chain does not replay: %v", err)
	}
	return linkErr(SCInputError, "INPUT_ERROR", "user chain does not replay: %v", err)
}

// userKeysLocked returns the cached key state of info's chain, rebuilding it
// when it does not reflect the stored links. Caller holds s.mu for writing.
func (s *SigchainStore) userKeysLocked(info *userReplayInfo) *userKeyState {
	links := s.user[info.uid]
	if st := s.userKeys[info.uid]; st.fresh(info, len(links)) {
		return st
	}
	st, err := replayUserChain(info, links)
	if err != nil {
		st = &userKeyState{links: len(links), username: info.username, prefix: len(info.prefix), err: err}
		log.Printf("user player: %s chain does not replay: %v", info.username, err)
	}
	if s.userKeys == nil {
		s.userKeys = map[string]*userKeyState{}
	}
	s.userKeys[info.uid] = st
	return st
}

func (st *userKeyState) fresh(info *userReplayInfo, links int) bool {
	return st != nil && st.links == links && st.username == info.username && st.prefix == len(info.prefix)
}

// UserKeyState returns the replayed key state of info's chain (see
// userKeysLocked). The result is shared and must not be modified.
func (s *SigchainStore) UserKeyState(info *userReplayInfo) *userKeyState {
	s.mu.RLock()
	st := s.userKeys[info.uid]
	ok := st.fresh(info, len(s.user[info.uid]))
	s.mu.RUnlock()
	if ok {
		return st
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userKeysLocked(info)
}

// userKeyStateFor is u's replayed key state, or nil when there is none to
// trust: no sigchain store, a chain that does not replay, or a chain without
// an eldest key (a self-chain user before its first eldest link, or test
// fixtures whose device keys live outside the chain).
func userKeyStateFor(u *User) *userKeyState {
	sc := activeSigchain.Load()
	if sc == nil || u == nil {
		return nil
	}
	st := sc.UserKeyState(userReplayInfoFor(u))
	if st.err != nil || !st.verified {
		return nil
	}
	return st
}

// replayUserLinksLocked replays the user links of an ordered batch (those
// with appended[i] set) on info's chain and returns a commit function that
// installs the new key state once the links are stored. Caller holds s.mu.
func (s *SigchainStore) replayUserLinksLocked(batch []orderedLink, appended []bool, info *userReplayInfo) (func(), *linkAuthError) {
	var added []*SigchainLink
	for i, b := range batch {
		if appended[i] && b.Link.TeamID == "" && info != nil && strings.EqualFold(b.Link.UID, info.uid) {
			added = append(added, b.Link)
		}
	}
	if len(added) == 0 {
		return func() {}, nil
	}
	if cur := s.userKeysLocked(info); cur.err != nil {
		return nil, linkErr(SCGeneric, "GENERIC", "%s: the chain of %s does not replay on this server: %v", added[0].Type, info.username, cur.err)
	}
	all := append(append([]*SigchainLink{}, s.user[info.uid]...), added...)
	st, err := replayUserChain(info, all)
	if err != nil {
		return nil, userReplayErr(err)
	}
	if st.verified {
		for _, l := range added {
			if l.Type != "subkey" {
				continue
			}
			var in struct {
				Body struct {
					Subkey struct {
						KID       string `json:"kid"`
						ParentKID string `json:"parent_kid"`
					} `json:"subkey"`
				} `json:"body"`
			}
			_ = json.Unmarshal([]byte(l.SigInner), &in)
			if p := in.Body.Subkey.ParentKID; !st.sibkeys[p] {
				return nil, linkErr(SCInputError, "INPUT_ERROR", "subkey %s: parent %q is not an active sibkey", in.Body.Subkey.KID, p)
			}
		}
	}
	return func() {
		if s.userKeys == nil {
			s.userKeys = map[string]*userKeyState{}
		}
		s.userKeys[info.uid] = st
	}, nil
}
