// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/keybase/client/go/kbcrypto"
)

// emulatorMerkleSeed is the seed of the ed25519 key merkle roots are signed
// with. The built-in value is derived from a public string, so anyone can sign
// roots clients accept: it exists so tests and local development can
// hardcode KEYBASE_MERKLE_KIDS. A real deployment sets -merkle-seed-file,
// which replaces it (see loadMerkleSeed) before the signer is built.
var emulatorMerkleSeed = sha256.Sum256([]byte("keybase-server emulator merkle key v1"))

// loadMerkleSeed reads a hex seed from path, creating the file with a random
// seed (mode 0600) if it does not exist, and makes it the signing seed.
func loadMerkleSeed(path string) (created bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return false, err
		}
		if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
			return false, err
		}
		emulatorMerkleSeed = seed
		return true, nil
	}
	if err != nil {
		return false, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 {
		return false, fmt.Errorf("%s: want 64 hex characters", path)
	}
	copy(emulatorMerkleSeed[:], raw)
	return false, nil
}

// MerkleSigner holds the emulator's merkle signing keypair and tracks the
// monotonic seqno of issued roots. One per process; thread-safe.
//
// It also exposes a per-user "eldest KID" derived deterministically from the
// username. The eldest is the root of trust for each user's sigchain; without
// real sigchain validation, our emulator just publishes the same eldest KID
// in two places that the daemon will cross-check:
//
//  1. The merkle leaf for the user (via UserLeafNode → IssueRoot folds the
//     leaf's hash into the signed root's body.root field, and merkle/path
//     ships the leaf node back). The daemon parses the leaf, extracts
//     `eldest` at JSON array index 3.
//  2. The user/lookup `public_keys.all_bundles` array (via
//     auth_handlers.go::publicKeysFor — extended to include the synthesized
//     eldest KID as the primary bundle). The daemon's HasActiveKey() ends up
//     matching the leaf's eldest_kid against a bundle to mark it active.
type MerkleSigner struct {
	mu       sync.Mutex
	pub      kbcrypto.NaclSigningKeyPublic
	priv     kbcrypto.NaclSigningKeyPrivate
	seqno    int64
	ctime    int64 // seconds; the latest minted root's ctime (advanced to now on every mint)
	users    *UserStore
	sigchain *SigchainStore // for team chain tails; may be nil if not wired

	// rootHistory caches every issued root's payload_json bytes by seqno so
	// future roots' body.skips can carry the correct sha256(prev_payload)
	// hashes — required for the daemon's skipSequence.verify cycle.
	rootHistory map[int64][]byte
	// rootEnvelopeHistory caches the entire wrapped envelope (the map
	// IssueRoot returns) keyed by seqno. handleMerklePath uses this to serve
	// historical lookups when the daemon's auditor queries a past seqno via
	// start_seqno.
	rootEnvelopeHistory map[int64]map[string]any
	// leafJSONHistory and leafHashHistory snapshot the merkle leaf at the
	// moment the seqno was minted. These are what handleMerklePath ships
	// inside path[0].node.val (and the daemon hashes them against body.root).
	// Keyed by seqno; immutable once written. Required for historical lookups
	// to verify against the daemon's checker at libkb/merkle_client.go:1902
	// (`*path.root.Seqno() == start_seqno`).
	leafJSONHistory map[int64]string
	leafHashHistory map[int64]string
	// kbfs is the latest KBFS merkle root of each tree the kbfs server
	// committed (RecordKBFSRoots); every root minted carries it.
	kbfs kbfsRoots
}

// NewMerkleSigner builds the signer from the fixed seed. KID() is the KID
// that callers should add to KEYBASE_MERKLE_KIDS for the daemon to trust the
// emulator's signatures. The UserStore is held by reference so eldest leaves
// can be re-folded as users are seeded / devices added.
func NewMerkleSigner(users *UserStore) *MerkleSigner {
	edPriv := ed25519.NewKeyFromSeed(emulatorMerkleSeed[:])
	var priv kbcrypto.NaclSigningKeyPrivate
	copy(priv[:], edPriv)
	var pub kbcrypto.NaclSigningKeyPublic
	copy(pub[:], edPriv.Public().(ed25519.PublicKey))
	return &MerkleSigner{
		pub: pub, priv: priv, seqno: 0, ctime: time.Now().Unix(), users: users,
		rootHistory:         map[int64][]byte{},
		rootEnvelopeHistory: map[int64]map[string]any{},
		leafJSONHistory:     map[int64]string{},
		leafHashHistory:     map[int64]string{},
	}
}

// SetSigchain wires in the SigchainStore so the merkle leaf can include team
// chain tails. Optional — without it, the leaf only carries user entries.
func (s *MerkleSigner) SetSigchain(sigchain *SigchainStore) {
	s.mu.Lock()
	s.sigchain = sigchain
	s.mu.Unlock()
}

// CurrentSeqno returns the latest seqno that IssueRoot has produced. Used by
// merkle/path to decide whether to return SCMerkleUpdateRoot (asking the
// daemon to refetch) when its cached root's seqno is behind ours.
func (s *MerkleSigner) CurrentSeqno() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seqno == 0 {
		return 1
	}
	return s.seqno
}

// RecordMutation snapshots leafJSON as the merkle tree's leaf at the next
// seqno, issues a signed root for that seqno, and caches everything for
// future lookups (current merkle/root, historical merkle/path with
// start_seqno=N).
//
// Caller MUST have materialized leafJSON without holding MerkleSigner.mu —
// LeafNodeForUsers acquires UserStore.mu and SigchainStore.mu via its
// helpers, and re-entering them while holding MerkleSigner.mu risks
// deadlock. This is the single entry point for advancing the merkle clock.
//
// Returns the envelope for the new seqno so the caller can ship it directly
// from merkle/root if it wants.
func (s *MerkleSigner) RecordMutation(leafJSON string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordMutationLocked(leafJSON)
}

// recordMutationLocked is the locked core. Callers must hold s.mu.
func (s *MerkleSigner) recordMutationLocked(leafJSON string) (map[string]any, error) {
	// First mutation lands at seqno=1 (the boot/checkpoint root); every
	// subsequent call advances by 1. Daemons interpret a link's
	// body.merkle_root.seqno as the merkle state BEFORE the link was posted,
	// so consumers should snapshot leafJSON AFTER the underlying mutation
	// has committed to its store.
	if s.seqno == 0 {
		s.seqno = 1
	} else {
		s.seqno++
	}
	// Each minted root carries the time it was minted. Earlier roots keep
	// their own ctime in rootHistory, so ctimes never go backwards
	// (libkb/merkle_client.go checks their order), and the latest root stays
	// recent, which KBFS's merkle-gap fallback (libkbfs md_ops.go
	// maxAllowedMerkleGap) needs.
	if now := time.Now().Unix(); now > s.ctime {
		s.ctime = now
	}

	leafBytes := []byte(leafJSON)
	leafHashSum := sha512.Sum512(leafBytes)
	leafHashHex := hex.EncodeToString(leafHashSum[:])
	s.leafJSONHistory[s.seqno] = leafJSON
	s.leafHashHistory[s.seqno] = leafHashHex

	var p merkleRootPayload
	p.Body.Seqno = s.seqno
	// Skip table per libkb/merkle_client.go::verifyRootSkips: for seqno N the
	// daemon expects ceil(log2(N)) entries at keys {N-1, N-2, N-4, ...}. We
	// populate them from rootHistory below, which is contiguous because
	// RecordMutation is the only seqno-advancer.
	p.Body.Skips = s.computeSkipsLocked()
	p.Body.Type = "merkle_root"
	p.Body.Version = 1
	p.Body.Root = leafHashHex
	p.Body.Kbfs = s.kbfs
	p.Ctime = s.ctime
	p.Tag = "signature"

	payloadBytes, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig, _, err := s.priv.SignToStringV0(payloadBytes, s.pub)
	if err != nil {
		return nil, err
	}

	sha512Sum := sha512.Sum512(payloadBytes)
	sha256Sum := sha256.Sum256(payloadBytes)
	sha1Sum := sha1.Sum(payloadBytes)

	txid := make([]byte, 16)
	_, _ = rand.Read(txid)

	envelope := map[string]any{
		"ctime":           s.ctime,
		"ctime_string":    time.Unix(s.ctime, 0).UTC().Format("2006-01-02T15:04:05.000Z"),
		"hash":            hex.EncodeToString(sha512Sum[:]),
		"hash160":         hex.EncodeToString(sha1Sum[:]),
		"hash_meta":       hex.EncodeToString(sha256Sum[:]),
		"payload_hash":    hex.EncodeToString(sha256Sum[:]),
		"key_fingerprint": "",
		"payload_json":    string(payloadBytes),
		"seqno":           s.seqno,
		"sigs": map[string]any{
			s.pub.GetKID().String(): map[string]any{
				"sig":      sig,
				"sig_type": 32, // SIG_KB_EDDSA
			},
		},
		"txid":       hex.EncodeToString(txid),
		"fetched_ns": time.Now().UnixNano(),
		"skips":      []string{},
	}
	s.rootHistory[s.seqno] = payloadBytes
	s.rootEnvelopeHistory[s.seqno] = envelope
	return envelope, nil
}

// HistoricalLeaf returns the leaf JSON and its sha512 hex hash for a past
// merkle seqno. Returns false if the seqno is unknown (outside [1,
// CurrentSeqno()] or never recorded). handleMerklePath uses this to build
// the path step for historical lookups.
func (s *MerkleSigner) HistoricalLeaf(seqno int64) (leafJSON, leafHashHex string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	leafJSON, jsonOK := s.leafJSONHistory[seqno]
	leafHashHex, hashOK := s.leafHashHistory[seqno]
	return leafJSON, leafHashHex, jsonOK && hashOK
}

// HistoricalEnvelope returns the cached merkle root envelope for a past
// seqno. Returns false if the seqno is unknown. Callers must treat the map
// as read-only (it's the same instance stored in the cache).
func (s *MerkleSigner) HistoricalEnvelope(seqno int64) (map[string]any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, ok := s.rootEnvelopeHistory[seqno]
	return env, ok
}

// EnvelopeByHashMeta walks rootEnvelopeHistory to find the envelope whose
// `hash_meta` field matches `hashMetaHex`. Used by handleMerklePath when
// the daemon's FastTeamChainLoader takes the LookupLeafAtHashMeta path —
// the daemon passes `start_hash_meta=<hex>` in the query, expecting back
// an envelope whose root.HashMeta matches and whose body.seqno is what we
// stored at that point.
//
// Returns the envelope, its seqno, and the leaf JSON + hash at that
// seqno. Returns ok=false if no envelope matches.
func (s *MerkleSigner) EnvelopeByHashMeta(hashMetaHex string) (envelope map[string]any, seqno int64, leafJSON, leafHashHex string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sn, env := range s.rootEnvelopeHistory {
		hm, _ := env["hash_meta"].(string)
		if hm != hashMetaHex {
			continue
		}
		lj, ljOK := s.leafJSONHistory[sn]
		lh, lhOK := s.leafHashHistory[sn]
		if !ljOK || !lhOK {
			continue
		}
		return env, sn, lj, lh, true
	}
	return nil, 0, "", "", false
}

// HistoryKeys returns the seqnos for which a cached envelope exists. Used
// by main.go to decide whether boot-time bootstrap is needed (a freshly
// restored signer already has history; a brand-new install does not).
// Returned in arbitrary order; callers that need ordering should sort.
func (s *MerkleSigner) HistoryKeys() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int64, 0, len(s.rootEnvelopeHistory))
	for k := range s.rootEnvelopeHistory {
		out = append(out, k)
	}
	return out
}

// userEldestSeed is sha256("keybase-server emulator eldest key v1:" + username)
// — deterministic per username so the eldest KID for alice is stable across
// emulator restarts. NOT for production.
func userEldestSeed(username string) [32]byte {
	return sha256.Sum256([]byte("keybase-server emulator eldest key v1:" + username))
}

// UserEldestKID returns the public KID for the user's deterministic eldest
// signing key. Used by user/lookup (so the bundle list contains the eldest)
// and by the merkle leaf builder (so the leaf carries it at index 3).
func UserEldestKID(username string) string {
	seed := userEldestSeed(username)
	edPriv := ed25519.NewKeyFromSeed(seed[:])
	var pub kbcrypto.NaclSigningKeyPublic
	copy(pub[:], edPriv.Public().(ed25519.PublicKey))
	return pub.GetKID().String()
}

// LeafNodeForUsers returns the JSON-serialized leaf node containing every
// seeded user's leaf array under tab[uid]. The node is the only path step
// the emulator ships from merkle/path — it has type=MerkleTreeLeaf so the
// daemon goes straight to extracting tab[uid] without further navigation.
//
// Layout per user: [version=2, public_triple=[seqno, linkID], private_triple=null,
//
//	eldest_kid, reset_chain=null].
//
// public_triple advertises the user's published chain tail (seqno=2 because
// we serve 2 links from sig/get: eldest at 1, sibkey at 2). The daemon's
// SigChain#dirtyReturns cross-checks the merkle leaf's triple against the
// client's cached chain tail; if the leaf claims "no chain" (nil triple) but
// the client has cached links, it fails with "Server claimed not to have
// this user in its tree". So the leaf has to be consistent with sig/get.
//
// parseV2 (libkb/merkle_client.go:1475) consumes the leaf array; the
// triples are parsed via parseTriple (line 1426) which accepts a 2-element
// [seqno, link_id] array.
func (s *MerkleSigner) LeafNodeForUsers() (string, error) {
	tab := map[string]interface{}{}
	users := s.users.AllByUID()
	uids := make([]string, 0, len(users))
	for uid := range users {
		uids = append(uids, uid)
	}
	sortedUIDs(uids)
	for _, uid := range uids {
		u := users[uid]
		if u.SelfChain {
			tab[uid] = selfChainLeaf(s.sigchain, uid)
			continue
		}
		eldest := UserEldestKID(u.Username)
		// Default tail: the subkey link at seqno=4 (eldest@1, sibkey@2,
		// per_user_key@3, subkey@4). If sig/multi has accepted post-bootstrap
		// links for this user (kex2 device-add sibkeys, follow links, etc.)
		// the tail advances accordingly so the daemon's dirtyReturns check
		// against [seqno, linkID] stays consistent with what sig/get serves.
		tailSeqno := 4
		tailLinkID := userChainTailHex(u.Username, uid)
		if s.sigchain != nil {
			if stored := s.sigchain.UserLinks(uid); len(stored) > 0 {
				last := stored[len(stored)-1]
				tailSeqno = 4 + len(stored)
				if last.Version >= 2 {
					if _, lid, err := ReplayV2Link(last); err == nil {
						tailLinkID = lid
					}
				} else if last.SigInner != "" {
					tailLinkID = sha256HexUnsafe(last.SigInner)
				}
			}
		}
		var publicTriple interface{}
		if tailLinkID != "" {
			publicTriple = []interface{}{tailSeqno, tailLinkID}
		}
		tab[uid] = []interface{}{2, publicTriple, nil, eldest, nil}
	}
	// Teams: for every team_id that has at least one accepted sig/multi link,
	// publish a leaf entry [version=2, public_triple=[seqno, linkID], nil,
	// nil, nil]. The daemon's verifyTeam parses the same shape via
	// parseMerkleTeamLeaf — accepting null where parseV2 reads eldest/reset.
	if s.sigchain != nil {
		teamIDs, tails := s.sigchain.TeamChainTails()
		for i, tid := range teamIDs {
			t := tails[i]
			// Team leaf layout (libkb/merkle_client.go::parseMerkleTeamLeaf):
			//   [version=2, public_triple, private_triple, ...]
			// Public teams have triple in index 1; private teams in index 2.
			// We dispatch on team_id's suffix byte ("27" = public, "24" =
			// private, per Keybase's team ID format).
			triple := []interface{}{t.Seqno, t.LinkID}
			var publicTriple, privateTriple interface{}
			if len(tid) >= 2 && tid[len(tid)-2:] == "27" {
				publicTriple = triple
			} else {
				privateTriple = triple
			}
			tab[tid] = []interface{}{2, publicTriple, privateTriple, nil, nil}
		}
	}
	leaf := map[string]interface{}{
		"prev_root": "",
		"tab":       tab,
		"type":      2,
	}
	b, err := json.Marshal(leaf)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// userChainTailHex computes the sha256 hex of the last link payload in the
// seeded user chain: eldest@1, sibkey@2, per_user_key@3, subkey@4. Must
// match what handleSigGet ships from sig/get so the daemon's chain
// freshness check (sig_chain.go::dirtyReturns) doesn't reject the merkle
// triple.
func userChainTailHex(username, uid string) string {
	_, eldestID, err := EldestLinkV1WithID(username, uid, 0)
	if err != nil {
		return ""
	}
	sib, err := SibkeyLinkV1(username, uid, IntegrationPaperKeyPhrase, eldestID, 0)
	if err != nil {
		return ""
	}
	sibID, _ := sib["link_id"].(string)
	puk, err := PerUserKeyLinkV1(username, uid, sibID, 0)
	if err != nil {
		return ""
	}
	pukID, _ := puk["link_id"].(string)
	sub, err := SubkeyLinkV1(username, uid, IntegrationPaperKeyPhrase, pukID, 4, 0)
	if err != nil {
		return ""
	}
	tail, _ := sub["link_id"].(string)
	return tail
}

// LeafNodeHashHex returns sha512(leafNode JSON) as 128-hex. This becomes the
// signed root's body.root field, so the daemon's first hash check inside
// VerifyPath (curr.Check(payload) at line 1711) succeeds.
func (s *MerkleSigner) LeafNodeHashHex() (string, error) {
	leaf, err := s.LeafNodeForUsers()
	if err != nil {
		return "", err
	}
	h := sha512.Sum512([]byte(leaf))
	return hex.EncodeToString(h[:]), nil
}

// LeafNodeHashHexUnsafe is the error-discarding form for handler-side use
// where we tolerate "" on failure (the daemon will reject with a hash
// mismatch, which is the correct failure mode anyway).
func (s *MerkleSigner) LeafNodeHashHexUnsafe() string {
	h, _ := s.LeafNodeHashHex()
	return h
}

// KID returns the public key's KID in canonical lowercase-hex form (e.g.
// "0120…0a") — the value to pass via KEYBASE_MERKLE_KIDS to the daemon.
func (s *MerkleSigner) KID() string {
	return s.pub.GetKID().String()
}

// merkleRootPayload mirrors libkb.MerkleRootPayloadUnpacked closely enough
// that NewMerkleRootPayloadFromJSONString accepts it. Required fields per
// merkle_client.go:373.
type merkleRootPayload struct {
	Body struct {
		Kbfs                kbfsRoots      `json:"kbfs"`
		LegacyUIDRoot       string         `json:"legacy_uid_root"`
		Prev                string         `json:"prev"`
		Root                string         `json:"root"`
		Seqno               int64          `json:"seqno"`
		Skips               map[string]any `json:"skips"`
		Txid                string         `json:"txid"`
		Type                string         `json:"type"`
		Version             int            `json:"version"`
		PvlHash             string         `json:"pvl_hash"`
		ProofServicesHash   string         `json:"proof_services_hash"`
		ExternalURLHash     string         `json:"external_urls_hash"`
		BlindMerkleRootHash string         `json:"blind_merkle_root_hash"`
	} `json:"body"`
	Ctime int64  `json:"ctime"`
	Tag   string `json:"tag"`
}

type kbfsHash struct {
	Root    string `json:"root"`
	Version *int64 `json:"version"`
}

// kbfsRoots is body.kbfs: per KBFS tree the base64 of the msgpack
// kbfsmd.MerkleRoot (keybase1.KBFSRootHash) and its seqno (libkb
// VerifyMerkleRootAndKBFS compares the root bytes with what the kbfs
// server's findNextMD returned).
type kbfsRoots struct {
	Private     kbfsHash `json:"private"`
	Public      kbfsHash `json:"public"`
	PrivateTeam kbfsHash `json:"privateteam"`
}

// RecordKBFSRoots mints a main root carrying the KBFS roots given (trees
// left out keep their previous root) and returns its seqno and hash_meta,
// which the kbfs server hands the daemon with the KBFS root.
func (s *MerkleSigner) RecordKBFSRoots(roots map[string]kbfsHash) (int64, string, error) {
	leafJSON, err := s.LeafNodeForUsers()
	if err != nil {
		return 0, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.kbfs
	for name, r := range roots {
		switch name {
		case "private":
			next.Private = r
		case "public":
			next.Public = r
		case "privateteam":
			next.PrivateTeam = r
		default:
			return 0, "", fmt.Errorf("unknown KBFS tree %q", name)
		}
	}
	s.kbfs = next
	env, err := s.recordMutationLocked(leafJSON)
	if err != nil {
		return 0, "", err
	}
	hm, _ := env["hash_meta"].(string)
	return s.seqno, hm, nil
}

// IssueRoot returns the signed merkle root envelope at the current seqno,
// suitable for use as a `merkle/root.json` response body.
//
// Top-level fields follow the production shape observed in the corpus
// (observed responses) verbatim: seqno + payload_json + sigs are
// the daemon-verified ones; ctime, ctime_string, hash, hash160, hash_meta,
// payload_hash, txid, key_fingerprint are cosmetic / informational.
//
// This is now a thin read: every RecordMutation pre-mints + caches the
// envelope for the new seqno, so the typical call path is a map lookup. If
// the emulator hasn't recorded any mutation yet (e.g. first boot before the
// main.go bootstrap, or a test that constructs a MerkleSigner directly and
// asks for a root without calling RecordMutation), we materialize the
// current live leaf and record a synthetic mutation at seqno=1.
func (s *MerkleSigner) IssueRoot() (map[string]any, error) {
	s.mu.Lock()
	if s.seqno > 0 {
		if cached, ok := s.rootEnvelopeHistory[s.seqno]; ok {
			s.mu.Unlock()
			return cached, nil
		}
	}
	s.mu.Unlock()

	// No cached envelope at the current seqno — bootstrap by materializing
	// the live leaf and recording. Done outside MerkleSigner.mu to keep the
	// lock-order invariant (LeafNodeForUsers acquires UserStore.mu and
	// SigchainStore.mu via its helpers; we never hold MerkleSigner.mu while
	// re-entering those).
	leafJSON, err := s.LeafNodeForUsers()
	if err != nil {
		return nil, err
	}
	return s.RecordMutation(leafJSON)
}

// IssueRootAtSeqno mints a fresh signed envelope whose payload's
// body.seqno is set to `desiredSeqno`, using the CURRENT user/team leaf
// snapshot. The envelope's TOP-LEVEL `seqno` field is set to
// `envelopeSeqno` (a separate, lower value) so the daemon's
// assertRespSeqnoPrecedesCurrentRoot check (merkle_client.go:894), which
// reads the top-level seqno, sees a value ≤ its cached root's seqno —
// while the daemon's lookupLeafAtSeqno checker (line 1902), which reads
// the parsed payload's body.seqno, sees `desiredSeqno`.
//
// Diverging these two seqno fields is the trick that satisfies both
// checks simultaneously. Without it, with start_seqno=999_999_999 the
// daemon would fail with either "seqno mismatch" (if top-level seqno is
// low) or "The server unexpectedly returned root ahead of cache" (if
// top-level seqno is the desired 999_999_999).
//
// `envelopeSeqno` must be ≤ the daemon's cached root seqno AND must NOT
// equal it (else daemon takes the path.root=currentRoot shortcut at
// line 1951, bypassing the payload re-parse and tripping the checker on
// the cached root's lower seqno). Setting envelopeSeqno=1 is safe in
// practice because the daemon's cache is always at the live seqno
// (≥1) post-bootstrap.
//
// body.skips is populated with placeholder zero hashes at the keys
// expected by verifyRootSkips (computeExpectedRootSkips schedule) so
// that verifyRootHelper accepts the root structurally. The daemon does
// not cross-check these values against any other state in the
// historical/no-cross-walk flow.
//
// Used by handleMerklePath when the daemon's FastTeamChainLoader
// checkpoint path (libkb/teams/loader_ctx.go::merkleLookupTripleInPast)
// asks for start_seqno=firstSkip (999_999_999) during subteam inflate.
//
// Lock order: LeafNodeForUsers (UserStore.mu / SigchainStore.mu) is
// called outside s.mu, matching IssueRoot.
func (s *MerkleSigner) IssueRootAtSeqno(desiredSeqno int64) (envelope map[string]any, leafJSON, leafHashHex string, err error) {
	leafJSON, err = s.LeafNodeForUsers()
	if err != nil {
		return nil, "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	leafBytes := []byte(leafJSON)
	leafHashSum := sha512.Sum512(leafBytes)
	leafHashHex = hex.EncodeToString(leafHashSum[:])

	// Placeholder skip table matching the upstream
	// computeExpectedRootSkips schedule for desiredSeqno. verifyRootSkips
	// asserts COUNT + KEYS match, values are not checked.
	skips := map[string]any{}
	if desiredSeqno > 1 {
		expected := computeExpectedRootSkips(uint(desiredSeqno))
		zeroHash := "0000000000000000000000000000000000000000000000000000000000000000"
		for _, prior := range expected {
			skips[fmt.Sprintf("%d", prior)] = zeroHash
		}
	}

	var p merkleRootPayload
	p.Body.Seqno = desiredSeqno
	p.Body.Skips = skips
	p.Body.Type = "merkle_root"
	p.Body.Version = 1
	p.Body.Root = leafHashHex
	p.Ctime = s.ctime
	p.Tag = "signature"

	payloadBytes, err := json.Marshal(p)
	if err != nil {
		return nil, "", "", err
	}
	sig, _, err := s.priv.SignToStringV0(payloadBytes, s.pub)
	if err != nil {
		return nil, "", "", err
	}
	sha512Sum := sha512.Sum512(payloadBytes)
	sha256Sum := sha256.Sum256(payloadBytes)
	sha1Sum := sha1.Sum(payloadBytes)
	txid := make([]byte, 16)
	_, _ = rand.Read(txid)

	// Top-level envelope.seqno is intentionally LOW (envelopeSeqno=1) so
	// assertRespSeqnoPrecedesCurrentRoot passes. The daemon then re-parses
	// the payload to extract the body.seqno (desiredSeqno) for the
	// checker.
	const envelopeSeqno = int64(1)
	envelope = map[string]any{
		"ctime":           s.ctime,
		"ctime_string":    time.Unix(s.ctime, 0).UTC().Format("2006-01-02T15:04:05.000Z"),
		"hash":            hex.EncodeToString(sha512Sum[:]),
		"hash160":         hex.EncodeToString(sha1Sum[:]),
		"hash_meta":       hex.EncodeToString(sha256Sum[:]),
		"payload_hash":    hex.EncodeToString(sha256Sum[:]),
		"key_fingerprint": "",
		"payload_json":    string(payloadBytes),
		"seqno":           envelopeSeqno,
		"sigs": map[string]any{
			s.pub.GetKID().String(): map[string]any{
				"sig":      sig,
				"sig_type": 32, // SIG_KB_EDDSA
			},
		},
		"txid":       hex.EncodeToString(txid),
		"fetched_ns": time.Now().UnixNano(),
		"skips":      []string{},
	}
	return envelope, leafJSON, leafHashHex, nil
}

// SkipSequencePayloads returns the ordered list of historical merkle root
// payload_json strings the daemon expects in the top-level `skips` field of
// the merkle/root response, given a lastSeqno (the daemon's cached tail).
// The intermediate seqnos are determined by upstream's
// libkb/merkle_client.go::computeLogPatternMerkleSkips — for each set bit in
// (thisSeqno - lastSeqno) except the highest, we step back by that power of
// 2 from thisSeqno and record the resulting seqno. The daemon then bookends
// the sequence with thisRoot (the most recent root in the response) and
// lastRoot (its cached one) and runs verifySkipSequence over the whole
// sequence: each consecutive pair must satisfy hash-chain + body.skips
// pointer consistency.
//
// Returns nil when lastSeqno is 0 (daemon has no cache; sequence verification
// is skipped) or when lastSeqno >= current (no intermediates needed). Missing
// intermediate seqnos (e.g. after a server bounce that lost history) get an
// empty string so the slice length still matches the count the daemon
// derives from the same formula; verifySkipSequence will reject the empty
// entry honestly rather than us silently returning a shorter slice.
func (s *MerkleSigner) SkipSequencePayloads(lastSeqno int64) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lastSeqno <= 0 || lastSeqno >= s.seqno {
		return nil
	}
	intermediates := computeLogPatternMerkleSkips(uint(lastSeqno), uint(s.seqno))
	out := make([]string, 0, len(intermediates))
	for _, seqno := range intermediates {
		if payload, ok := s.rootHistory[int64(seqno)]; ok {
			out = append(out, string(payload))
		} else {
			out = append(out, "")
		}
	}
	return out
}

// computeLogPatternMerkleSkips mirrors the upstream function of the same
// name in libkb/merkle_client.go. Returns the intermediate seqnos the daemon
// expects between lastSeqno and thisSeqno (exclusive on both ends), walking
// backwards from thisSeqno by each set bit of (thisSeqno-lastSeqno) ascending
// EXCEPT the highest. Quick example: lastSeqno=4, thisSeqno=7 →
// diff=3=0b11 → set bits ascending = [1,2] → walk from 7 by 1 then by 2,
// emitting after each step but the last → ret=[6] (after curr-=1) → the
// upstream loop ignores curr-=2 because that's the highest-set-bit step
// closing the gap to lastSeqno.
func computeLogPatternMerkleSkips(lastSeqno, thisSeqno uint) []uint {
	if thisSeqno <= lastSeqno {
		return nil
	}
	diff := thisSeqno - lastSeqno
	bits := computeSetBitsBigEndian(diff)
	curr := thisSeqno
	ret := make([]uint, 0, len(bits))
	// Upstream: `for i := len(skips) - 1; i > 0; i--` — iterates indices N-1
	// down to 1 inclusive (skipping index 0). With bits stored ascending,
	// that walks from the highest set bit down to (but not including) the
	// lowest. Each step subtracts that bit from curr and records the result.
	for i := len(bits) - 1; i > 0; i-- {
		curr -= bits[i]
		ret = append(ret, curr)
	}
	return ret
}

// computeSetBitsBigEndian returns the powers of 2 in v's binary expansion
// in ASCENDING order (despite the name). v=7 (0b111) returns [1, 2, 4];
// v=3 (0b11) returns [1, 2]; v=0 returns nil. Bit-equivalent to upstream
// libkb/merkle_client.go::computeSetBitsBigEndian; the function name is
// preserved verbatim so a grep against either codebase finds both. The
// "big-endian" in the upstream name refers to the iteration direction in
// the *consumer* (computeLogPatternMerkleSkips), not the slice itself.
func computeSetBitsBigEndian(v uint) []uint {
	if v == 0 {
		return nil
	}
	if v == 1 {
		return []uint{1}
	}
	var out []uint
	bit := uint(1)
	for bit <= v {
		if v&bit != 0 {
			out = append(out, bit)
		}
		bit <<= 1
	}
	return out
}

// computeSkipsLocked builds the body.skips table for the current seqno using
// the actual sha256(payload_json) hashes of prior roots stored in
// rootHistory. Caller must hold s.mu. For seqno=1 returns an empty map (no
// prior roots to point to).
func (s *MerkleSigner) computeSkipsLocked() map[string]any {
	out := map[string]any{}
	if s.seqno <= 1 {
		return out
	}
	expected := computeExpectedRootSkips(uint(s.seqno))
	for _, prior := range expected {
		key := fmt.Sprintf("%d", prior)
		if bytes, ok := s.rootHistory[int64(prior)]; ok {
			h := sha256.Sum256(bytes)
			out[key] = hex.EncodeToString(h[:])
		} else {
			// Prior root wasn't issued (e.g. seqno jump). Emit a zero hash
			// so the structural check passes; verifySkipSequence will catch
			// the actual hash mismatch downstream, which is honest.
			out[key] = "0000000000000000000000000000000000000000000000000000000000000000"
		}
	}
	return out
}

// computeExpectedRootSkips mirrors the upstream function of the same name
// (libkb/merkle_client.go) — for seqno N, expected skip seqnos are
// {N-1, N-2, N-4, N-8, ...} with ceil(log2(N)) entries.
func computeExpectedRootSkips(start uint) []uint {
	if start <= 1 {
		return nil
	}
	high := mathCeilLog2(start)
	ret := make([]uint, high)
	for i, skip := 0, uint(1); i < high; i, skip = i+1, skip*2 {
		ret[i] = start - skip
	}
	return ret
}

// merkleSnapshot is the on-disk shape for the persisted merkle state. The
// signing keypair is NOT persisted — it's derived deterministically from a
// fixed seed in NewMerkleSigner, so restoring a snapshot produces the same
// KID and the same signatures over the same payloads. UserStore /
// SigchainStore references are similarly not persisted; they're wired by
// main.go and SetSigchain after NewMerkleSigner.
//
// JSON-encoded int64 map keys: Go's encoding/json supports integer-keyed
// maps by quoting the keys as JSON strings (e.g. `"5": ...`). On Restore
// the same map shape comes back.
type merkleSnapshot struct {
	Seqno               int64                    `json:"seqno"`
	Ctime               int64                    `json:"ctime"`
	RootHistory         map[int64][]byte         `json:"root_history"`
	RootEnvelopeHistory map[int64]map[string]any `json:"root_envelope_history"`
	LeafJSONHistory     map[int64]string         `json:"leaf_json_history"`
	LeafHashHistory     map[int64]string         `json:"leaf_hash_history"`
	Kbfs                *kbfsRoots               `json:"kbfs,omitempty"`
}

// Snapshot serializes the merkle history so it survives server restarts.
// Without this, daemons that cached a prior root would see "Server rolled
// back Merkle tree" after a bounce because the server would re-issue from
// seqno=1 while the daemon still holds seqno=N>1.
func (s *MerkleSigner) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := merkleSnapshot{
		Seqno:               s.seqno,
		Ctime:               s.ctime,
		RootHistory:         s.rootHistory,
		RootEnvelopeHistory: s.rootEnvelopeHistory,
		LeafJSONHistory:     s.leafJSONHistory,
		LeafHashHistory:     s.leafHashHistory,
		Kbfs:                &s.kbfs,
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("merkle marshal: %w", err)
	}
	return b, nil
}

// Restore replaces the in-memory merkle history with the snapshot's
// contents. main.go's boot-time RecordMutation is gated on seqno==0 after
// Restore, so a restored signer skips the seqno=1 bootstrap. After a fresh
// install (no merkle.json on disk) Restore is not called and the
// bootstrap runs normally.
func (s *MerkleSigner) Restore(data []byte) error {
	var snap merkleSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("merkle unmarshal: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seqno = snap.Seqno
	if snap.Ctime != 0 {
		s.ctime = snap.Ctime
	}
	if snap.RootHistory == nil {
		snap.RootHistory = map[int64][]byte{}
	}
	s.rootHistory = snap.RootHistory
	if snap.RootEnvelopeHistory == nil {
		snap.RootEnvelopeHistory = map[int64]map[string]any{}
	}
	s.rootEnvelopeHistory = snap.RootEnvelopeHistory
	if snap.LeafJSONHistory == nil {
		snap.LeafJSONHistory = map[int64]string{}
	}
	s.leafJSONHistory = snap.LeafJSONHistory
	if snap.LeafHashHistory == nil {
		snap.LeafHashHistory = map[int64]string{}
	}
	s.leafHashHistory = snap.LeafHashHistory
	if snap.Kbfs != nil {
		s.kbfs = *snap.Kbfs
	}
	return nil
}

// MerkleKIDHex is a convenience so tests can compute the same hardcoded KID
// from the same seed without instantiating a MerkleSigner.
func MerkleKIDHex() string {
	edPriv := ed25519.NewKeyFromSeed(emulatorMerkleSeed[:])
	var pub kbcrypto.NaclSigningKeyPublic
	copy(pub[:], edPriv.Public().(ed25519.PublicKey))
	return pub.GetKID().String()
}

func mathCeilLog2(n uint) int {
	if n <= 1 {
		return 0
	}
	// CeilLog2(N) = number of bits needed minus (1 if N is a power of 2 else 0).
	high := 0
	for v := n - 1; v > 0; v >>= 1 {
		high++
	}
	return high
}

// sortedUIDs sorts a UID slice in place (alphabetic hex order — stable).
func sortedUIDs(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// selfChainLeaf is the merkle tab entry for a daemon-created user: the
// tail is the last link the daemon posted (seqno = its position, link id =
// sha256 of its payload, or the replayed V2 outer link) and the eldest KID
// is the daemon's own eldest key. Before the first key/multi the user has
// no chain yet, as on production right after /signup.
func selfChainLeaf(sc *SigchainStore, uid string) []interface{} {
	var stored []*SigchainLink
	if sc != nil {
		stored = sc.UserLinks(uid)
	}
	if len(stored) == 0 {
		return []interface{}{2, nil, nil, nil, nil}
	}
	last := stored[len(stored)-1]
	linkID := ""
	if last.Version >= 2 {
		if _, lid, err := ReplayV2Link(last); err == nil {
			linkID = lid
		}
	} else if last.SigInner != "" {
		linkID = sha256HexUnsafe(last.SigInner)
	}
	var eldest interface{}
	if kid, _ := selfChainEldest(stored); kid != "" {
		eldest = kid
	}
	var triple interface{}
	if linkID != "" {
		triple = []interface{}{len(stored), linkID}
	}
	return []interface{}{2, triple, nil, eldest, nil}
}
