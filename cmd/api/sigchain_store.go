// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

// sigchainCtxKey carries a *SigchainStore through request context, mirroring
// merkleCtxKey. Lets handlers wired through adapters that don't take a
// SigchainStore positionally (e.g. team/member_eks via adaptTeam) reach the
// chain when they need cross-store lookups.
type sigchainCtxKey struct{}

// sigchainFromCtx returns the sigchain attached to the request context, or
// nil if none was wired.
func sigchainFromCtx(ctx context.Context) *SigchainStore {
	v, _ := ctx.Value(sigchainCtxKey{}).(*SigchainStore)
	return v
}

// sha256HexUnsafe returns sha256(data) as hex; suppresses error since
// sha256.Sum256 cannot fail.
func sha256HexUnsafe(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SigchainStore is the "Bucket A" accept-and-store surface from the council
// review. Real Keybase sig/multi + sig/post endpoints accept signed chain
// links posted by the daemon, validate them, then store them per-user or
// per-team. The emulator side-steps validation (the client re-verifies
// cryptographically anyway, per the README's "Why no sigchain validation
// yet" section) and just keeps the bytes. That's enough to let `keybase
// team create`, `keybase pgp gen`, etc. report success from the daemon's
// side — the chain links exist on the server, even if no one validated.
//
// Storage is keyed by:
//   - team_id (32-hex ending in 24/27) for team sigs (team.root,
//     team.change_membership, …)
//   - signing_kid → UID lookup for user sigs (eldest, sibkey, follow, …)
//
// Each entry records the raw bytes the daemon posted (sig + sig_inner +
// signing_kid + type + seq_type) plus a CTime so the order is preserved.
type SigchainStore struct {
	mu        sync.RWMutex
	team      map[string][]*SigchainLink            // team_id → ordered links
	user      map[string][]*SigchainLink            // uid     → ordered links
	teamBoxes map[string]map[string]*PerUserTeamBox // team_id → uid → per-user PTK box (from sig/multi's per_team_key POST)
	// teamPrevs records, per team and generation, the prior-gen seed
	// encrypted under the gen-N PTK signing key. Posted as the `prev`
	// field of per_team_key on each rotation (N>1). Returned in
	// handleTeamGet's `prevs` map; lets the daemon walk down from the
	// box's generation to gen=1 via decryptPrevSingle in
	// teams/loader2.go::unboxPerTeamSecrets so PerTeamKeySeedsUnverified
	// is fully populated.
	teamPrevs map[string]map[int]string // team_id → generation → base64 prevKeySealed
	// implicitTeams maps a canonical implicit-team display name (e.g.
	// "alice,bob" or "alice,bob#carol") to the team_id the daemon created
	// for it. Keyed on "<public>|<display>" with public ∈ {"0","1"}.
	// Populated when sig/multi accepts a team_root link whose body says
	// is_implicit=true; consulted by team/implicit lookups so subsequent
	// FindConversations/delete calls resolve the same team_id rather than
	// falling through to "team does not exist".
	implicitTeams map[string]string
	// explicitTeams maps an explicit team's flat name (e.g. "alicebobteam")
	// to its team_id. Populated when sig/multi accepts a team_root link
	// whose body has is_implicit=false (or missing) and a human-readable
	// name. Consulted by team/get?lookup_only=1&team=<name> to resolve
	// the daemon's name → id step in `keybase team add-member` and chat
	// flows targeting a named team.
	explicitTeams map[string]string
	nextID        int
	// players caches the replayed team chain state per team_id
	// (team_player.go); rebuilt lazily from team, never persisted.
	players map[string]*teamPlayerEntry
	// userKeys caches the replayed key state per uid (user_player.go);
	// rebuilt lazily from user, never persisted.
	userKeys map[string]*userKeyState
}

// SigchainLink is one accepted chain link. Fields mirror the request body
// shape observed in sig/multi responses verbatim.
type SigchainLink struct {
	ID         int    `json:"id"`
	CTime      int64  `json:"ctime_unix"`
	Type       string `json:"type"`        // e.g. "team.root", "team.change_membership", "eldest", "sibkey"
	SeqType    int    `json:"seq_type"`    // 1=public, 2=semiprivate, 3=team
	Sig        string `json:"sig"`         // base64 NaclSigInfo / PGP armored
	SigningKID string `json:"signing_kid"` // KID hex
	SigInner   string `json:"sig_inner"`   // serialized JSON link body
	TeamID     string `json:"team_id,omitempty"`
	UID        string `json:"uid,omitempty"`
	Version    int    `json:"version"`
	// PGPPublicKey is the armored PGP public key a key/add link delegated
	// (its public_key argument), kept so later links signed by that key can
	// be verified (link_verify_pgp.go).
	PGPPublicKey string `json:"pgp_public_key,omitempty"`
	// SignerEldestSeqno and SignerImplicitAdmin record, for a team link,
	// the signer's UserVersion eldest seqno and whether it signed with
	// admin power derived from an ancestor team, so the team chain player
	// can replay the stored chain (team_player.go).
	SignerEldestSeqno   int  `json:"signer_eldest_seqno,omitempty"`
	SignerImplicitAdmin bool `json:"signer_implicit_admin,omitempty"`
}

func NewSigchainStore() *SigchainStore {
	return &SigchainStore{
		team:          make(map[string][]*SigchainLink),
		user:          make(map[string][]*SigchainLink),
		teamBoxes:     make(map[string]map[string]*PerUserTeamBox),
		teamPrevs:     make(map[string]map[int]string),
		implicitTeams: make(map[string]string),
		explicitTeams: make(map[string]string),
		players:       make(map[string]*teamPlayerEntry),
		userKeys:      make(map[string]*userKeyState),
	}
}

// implicitKey forms the lookup key for the implicitTeams map.
func implicitKey(displayName string, public bool) string {
	if public {
		return "1|" + displayName
	}
	return "0|" + displayName
}

// RegisterImplicitTeam records that an implicit team with the given canonical
// display name maps to teamID. The display name uses the canonical format
// "writer1,writer2,...#reader1,reader2,..." (readers suffix omitted when
// empty) with writers and readers each sorted alphabetically — this matches
// the form the daemon sends to GET team/implicit.json (see upstream
// FormatImplicitTeamDisplayName).
func (s *SigchainStore) RegisterImplicitTeam(displayName string, public bool, teamID string) {
	if displayName == "" || teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.implicitTeams == nil {
		s.implicitTeams = make(map[string]string)
	}
	s.implicitTeams[implicitKey(displayName, public)] = teamID
}

// LookupImplicitTeam returns the team_id previously registered for the
// canonical display name, or "" if none.
func (s *SigchainStore) LookupImplicitTeam(displayName string, public bool) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.implicitTeams[implicitKey(displayName, public)]
}

// RegisterExplicitTeam records that an explicit (non-implicit) team with
// the given name maps to teamID. Names are stored verbatim — the daemon
// looks them up via the same string it provided on `keybase team create`,
// no canonicalization beyond exact match.
func (s *SigchainStore) RegisterExplicitTeam(name string, teamID string) {
	if name == "" || teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.explicitTeams == nil {
		s.explicitTeams = make(map[string]string)
	}
	s.explicitTeams[name] = teamID
}

// RenameExplicitTeam atomically clears any existing name entries for
// teamID and registers newName → teamID. Used to drive team.rename_subteam
// + team.rename_up_pointer through the name registry: after the daemon
// posts the two-link rename sig/multi, our handleSigMulti fires this
// so subsequent team/get?team=newName resolves to the same team_id and
// the stale team/get?team=oldName no longer matches. Without the clear
// step, ExplicitTeamName(teamID) would non-deterministically return
// either the old or new string depending on map iteration order, which
// would leak the wrong name into chat server pushes.
func (s *SigchainStore) RenameExplicitTeam(teamID string, newName string) {
	if teamID == "" || newName == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.explicitTeams == nil {
		s.explicitTeams = make(map[string]string)
	}
	for name, id := range s.explicitTeams {
		if id == teamID {
			delete(s.explicitTeams, name)
		}
	}
	s.explicitTeams[newName] = teamID
}

// DeleteExplicitTeam removes any name → teamID rows pointing at teamID
// from the explicit team registry. Called by handleSigMulti when a
// team.delete_up_pointer link lands. After this, team/get?lookup_only=1
// queries by the old name return TEAM_NOT_FOUND. Idempotent: a teamID
// that isn't registered is a no-op.
//
// Note: this only clears the name registry. The underlying sigchain
// links for the team_id remain in s.team for replay/audit; deleting
// them would break GET team/get?id=<tid> which the daemon still
// expects to succeed (or return a tombstone marker) for cached
// references. Leaving the chain intact mirrors upstream behavior
// where deleted teams remain in DB with a tombstone bit set.
func (s *SigchainStore) DeleteExplicitTeam(teamID string) {
	if teamID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, id := range s.explicitTeams {
		if id == teamID {
			delete(s.explicitTeams, name)
		}
	}
}

// LookupExplicitTeam returns the team_id previously registered for the
// explicit team name, or "" if none.
func (s *SigchainStore) LookupExplicitTeam(name string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.explicitTeams[name]
}

// ExplicitTeamName returns the registered name for the given teamID, or
// "" if no name was ever recorded. The inverse of LookupExplicitTeam,
// used by handleTeamGet to populate the {name: {parts: [...]}} field
// when serving a non-implicit team.
func (s *SigchainStore) ExplicitTeamName(teamID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name, id := range s.explicitTeams {
		if id == teamID {
			return name
		}
	}
	return ""
}

// TeamBox returns the team-key box the daemon POSTed for (team_id, uid).
// nil/false if no box has been ingested for that pair yet.
func (s *SigchainStore) TeamBox(teamID, uid string) (*PerUserTeamBox, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byUID, ok := s.teamBoxes[teamID]
	if !ok {
		return nil, false
	}
	b, ok := byUID[uid]
	return b, ok
}

// IngestTeamBoxes records the per-team-key boxes the daemon ships in a
// sig/multi POST. teamBoxes is the PerTeamSharedSecretBoxes struct
// (libkb/teams/keys.go:67). See team_box_store.go for the wire format
// description and the per-recipient transformation. Also captures the
// optional `prev` field (set on rotations gen>1) into teamPrevs so the
// daemon's loader2.unboxPerTeamSecrets can walk down to gen=1.
func (s *SigchainStore) IngestTeamBoxes(teamID string, raw map[string]interface{}) error {
	if raw == nil {
		return nil
	}
	parsed, err := parsePerTeamKeyBoxes(raw)
	if err != nil {
		return err
	}
	generation, _ := jsonToInt(raw["generation"])
	prevSealed, _ := raw["prev"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.teamBoxes[teamID]; !ok {
		s.teamBoxes[teamID] = make(map[string]*PerUserTeamBox)
	}
	for uid, box := range parsed {
		s.teamBoxes[teamID][uid] = box
	}
	// `prev` is keyed by the gen that can decrypt it (i.e. this gen).
	// gen=1 has no prev (prev=null); gen=N>1 carries prev_{N-1→N}.
	if prevSealed != "" && generation > 1 {
		if _, ok := s.teamPrevs[teamID]; !ok {
			s.teamPrevs[teamID] = make(map[int]string)
		}
		s.teamPrevs[teamID][generation] = prevSealed
	}
	return nil
}

// TeamPrevs returns a copy of the per-generation prev_key chain for a
// team. The returned map's keys are PerTeamKeyGenerations; values are
// the base64-encoded NaclSecretBox-sealed prior seeds. Empty map if no
// rotation has happened.
func (s *SigchainStore) TeamPrevs(teamID string) map[int]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.teamPrevs[teamID]
	if len(src) == 0 {
		return nil
	}
	out := make(map[int]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// Accept stores a link. If team_id is present, the link is filed under that
// team; otherwise it's filed under uid. (Caller fills uid from the
// UserStore-side signing_kid → user lookup, since the link payload doesn't
// always carry uid at the top level.)
//
// A link whose signature is already in its chain is a retried post (libkb
// retries key/multi and sig/multi when a response is lost) and is dropped:
// appending it again would shift every later seqno.
//
// Accept does not check seqno or prev; the posting endpoints use
// AppendOrdered (sigchain_order.go) instead.
func (s *SigchainStore) Accept(link *SigchainLink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chain := s.user[link.UID]
	if link.TeamID != "" {
		chain = s.team[link.TeamID]
	}
	if link.Sig != "" && slices.ContainsFunc(chain, func(l *SigchainLink) bool { return l.Sig == link.Sig }) {
		return
	}
	s.appendLocked(link)
}

// appendLocked files link at the end of its chain. Caller holds s.mu.
func (s *SigchainStore) appendLocked(link *SigchainLink) {
	s.nextID++
	link.ID = s.nextID
	if link.CTime == 0 {
		link.CTime = time.Now().Unix()
	}
	switch {
	case link.TeamID != "":
		s.team[link.TeamID] = append(s.team[link.TeamID], link)
	case link.UID != "":
		s.user[link.UID] = append(s.user[link.UID], link)
	default:
		// Neither team nor uid — keep under "unfiled" using empty key so it
		// is at least retrievable via Snapshot.
		s.user[""] = append(s.user[""], link)
	}
}

// HasLink reports whether a link with signature sig is already stored in the
// chain Accept would file it under (teamID when set, else uid): a retried
// post of an accepted link.
func (s *SigchainStore) HasLink(uid, teamID, sig string) bool {
	if sig == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	chain := s.user[uid]
	if teamID != "" {
		chain = s.team[teamID]
	}
	return slices.ContainsFunc(chain, func(l *SigchainLink) bool { return l.Sig == sig })
}

// TeamLinks returns the ordered chain for a team, or nil if none.
func (s *SigchainStore) TeamLinks(teamID string) []*SigchainLink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*SigchainLink, len(s.team[teamID]))
	copy(out, s.team[teamID])
	return out
}

// MaxTeamPTKGeneration walks the team's accepted links and returns the
// highest `body.team.per_team_key.generation` advertised across them. Defaults
// to 1 for any team with at least one accepted link (the team.root link
// always lands a gen-1 PTK). Returns 0 only for unknown team_ids.
//
// PTK rotation events show up in two link shapes:
//   - team.root and team.change_membership can carry an inline
//     `per_team_key` block when the operation rotates (e.g. remove-member
//     forces a rotation so the removed user can't decrypt future traffic).
//   - team.rotate_key links exist purely for rotation with no membership
//     delta. Same body.team.per_team_key.generation shape.
//
// Used by handleTeamGet to drive reader_key_masks coverage across all gens
// the daemon's loader2 will inflate from the chain.
func (s *SigchainStore) MaxTeamPTKGeneration(teamID string) int {
	s.mu.RLock()
	links := make([]*SigchainLink, len(s.team[teamID]))
	copy(links, s.team[teamID])
	s.mu.RUnlock()
	if len(links) == 0 {
		return 0
	}
	maxGen := 1
	for _, link := range links {
		if link == nil || link.SigInner == "" {
			continue
		}
		var parsed struct {
			Body struct {
				Team struct {
					PerTeamKey struct {
						Generation int `json:"generation"`
					} `json:"per_team_key"`
				} `json:"team"`
			} `json:"body"`
		}
		if json.Unmarshal([]byte(link.SigInner), &parsed) != nil {
			continue
		}
		if g := parsed.Body.Team.PerTeamKey.Generation; g > maxGen {
			maxGen = g
		}
	}
	return maxGen
}

// TeamChainTail describes the latest link in a team's chain: seqno + linkID.
type TeamChainTail struct {
	Seqno  int
	LinkID string
}

// TeamChainTails returns the chain tail (latest seqno + linkID) for every
// team known to the store. The daemon's merkle/path consumer uses this to
// validate that the team's chain on disk matches what the server's merkle
// tree says it should be at.
//
// Returns parallel slices (team_id, tail) so callers can iterate in a
// stable order; the order is alphabetical by team_id.
func (s *SigchainStore) TeamChainTails() (teamIDs []string, tails []TeamChainTail) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	teamIDs = make([]string, 0, len(s.team))
	for tid := range s.team {
		teamIDs = append(teamIDs, tid)
	}
	// Sort for deterministic merkle leaf serialization.
	for i := 1; i < len(teamIDs); i++ {
		for j := i; j > 0 && teamIDs[j-1] > teamIDs[j]; j-- {
			teamIDs[j-1], teamIDs[j] = teamIDs[j], teamIDs[j-1]
		}
	}
	tails = make([]TeamChainTail, 0, len(teamIDs))
	for _, tid := range teamIDs {
		links := s.team[tid]
		if len(links) == 0 {
			tails = append(tails, TeamChainTail{})
			continue
		}
		// Use the index of the last link as the seqno. team_root is seqno 1,
		// subsequent links increment. We approximate from len(links) since
		// our SigchainStore doesn't record seqno explicitly per link, but
		// the daemon's tail check only cares about the *current* tail.
		tail := links[len(links)-1]
		// V2 chain links have link_id = sha256(outer_link) where outer_link
		// is a msgpack-encoded structure that wraps the inner payload's
		// sha256 + seqno + prev + type. Compute via ReplayV2Link so the
		// merkle leaf's tail matches what team/get produces.
		//
		// Upstream's sigTeamItemRaw helper omits SigMultiItem.Version for
		// non-team.root team links (change_membership, settings, etc.), so
		// `tail.Version` is 0 even when the link is structurally V2 (the
		// inner JSON body declares version=2). Derive an effective version
		// from sig_inner's body.version before deciding which codepath to
		// use. Without this, the merkle leaf falls back to sha256(sig_inner)
		// (the *inner* link_id) while team/get serves the V2 outer link_id,
		// and the daemon's `ret.Chain.LastLinkID != lastLinkID` check fires.
		effectiveVersion := tail.Version
		if effectiveVersion < 2 && tail.SigInner != "" {
			var probe struct {
				Body struct {
					Version int `json:"version"`
				} `json:"body"`
			}
			if json.Unmarshal([]byte(tail.SigInner), &probe) == nil && probe.Body.Version >= 2 {
				effectiveVersion = probe.Body.Version
			}
		}
		var linkID string
		if effectiveVersion >= 2 {
			replay := *tail
			if replay.Version < 2 {
				replay.Version = effectiveVersion
			}
			if _, lid, err := ReplayV2Link(&replay); err == nil {
				linkID = lid
			}
		}
		if linkID == "" && tail.SigInner != "" {
			// V1 NaCl + fallback path: link_id = sha256(payload_json bytes).
			linkID = sha256HexUnsafe(tail.SigInner)
		}
		tails = append(tails, TeamChainTail{
			Seqno:  len(links), // seqno 1 for team_root, 2+ for subsequent
			LinkID: linkID,
		})
	}
	return teamIDs, tails
}

// UserLinks returns the ordered chain for a user, or nil if none.
func (s *SigchainStore) UserLinks(uid string) []*SigchainLink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*SigchainLink, len(s.user[uid]))
	copy(out, s.user[uid])
	return out
}

// Counts is a debug helper.
func (s *SigchainStore) Counts() (teams int, users int, links int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ls := range s.team {
		links += len(ls)
	}
	for _, ls := range s.user {
		links += len(ls)
	}
	return len(s.team), len(s.user), links
}

// On-disk shape. TeamBoxes is included so the per-team-key boxes the
// daemon POSTed via sig/multi survive a server restart — without that,
// GET team/get after a bounce returns no `box` field and the daemon
// trips the old "no key box from server" wall again.
type sigchainSnapshot struct {
	NextID        int                                   `json:"next_id"`
	Team          map[string][]*SigchainLink            `json:"team"`
	User          map[string][]*SigchainLink            `json:"user"`
	TeamBoxes     map[string]map[string]*PerUserTeamBox `json:"team_boxes"`
	TeamPrevs     map[string]map[int]string             `json:"team_prevs,omitempty"`
	ImplicitTeams map[string]string                     `json:"implicit_teams,omitempty"`
	ExplicitTeams map[string]string                     `json:"explicit_teams,omitempty"`
}

// Snapshot serializes the store. Wired into persist.go alongside teams.json.
func (s *SigchainStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := sigchainSnapshot{
		NextID:        s.nextID,
		Team:          s.team,
		User:          s.user,
		TeamBoxes:     s.teamBoxes,
		TeamPrevs:     s.teamPrevs,
		ImplicitTeams: s.implicitTeams,
		ExplicitTeams: s.explicitTeams,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sigchain marshal: %w", err)
	}
	return b, nil
}

// Restore replaces store contents from a JSON snapshot.
func (s *SigchainStore) Restore(data []byte) error {
	var snap sigchainSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("sigchain unmarshal: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID = snap.NextID
	s.team = snap.Team
	if s.team == nil {
		s.team = make(map[string][]*SigchainLink)
	}
	s.user = snap.User
	if s.user == nil {
		s.user = make(map[string][]*SigchainLink)
	}
	s.teamBoxes = snap.TeamBoxes
	if s.teamBoxes == nil {
		s.teamBoxes = make(map[string]map[string]*PerUserTeamBox)
	}
	s.teamPrevs = snap.TeamPrevs
	if s.teamPrevs == nil {
		s.teamPrevs = make(map[string]map[int]string)
	}
	s.implicitTeams = snap.ImplicitTeams
	if s.implicitTeams == nil {
		s.implicitTeams = make(map[string]string)
	}
	s.explicitTeams = snap.ExplicitTeams
	if s.explicitTeams == nil {
		s.explicitTeams = make(map[string]string)
	}
	s.players = make(map[string]*teamPlayerEntry)
	s.userKeys = make(map[string]*userKeyState)
	return nil
}
