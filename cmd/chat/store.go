// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// conversationState holds one conversation's metadata and the ordered list
// of messages posted to it. MessageID is assigned monotonically per-conv,
// starting at 1.
type conversationState struct {
	mu       sync.Mutex
	meta     chat1.ConversationMetadata
	messages []chat1.MessageBoxed
	// readPointer[uid] = highest MessageID that user has marked read.
	readPointer map[string]chat1.MessageID
	nextMsgID   chat1.MessageID
	// members is the set of UIDs that have posted at least one message to
	// this conversation. Used by the broker to scope chat.activity
	// notifications: only members get the push.
	members map[string]bool
}

func (c *conversationState) snapshot() chat1.Conversation {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Build MaxMsgSummaries with one entry per MessageType — the latest
	// server message of that type. The daemon's localizer
	// (chat/localizer.go:780-820) prefers this branch when
	// `len(conversationRemote.MaxMsgs) == 0`: it walks
	// MaxMsgSummaries to find the METADATA, HEADLINE, PIN, TLFNAME,
	// and snippet types, then fetches those specific IDs via
	// ConvSource.GetMessages (which lands on our GetMessagesRemote).
	// Without an entry for METADATA, conversationRemote.GetMaxMessage
	// (extras.go:1664) returns errMaxMessageNotFound and the
	// localizer never populates conv.Info.TopicName — bob's
	// FindConversationsLocal filter `tlfConv.Info.TopicName ==
	// "general"` then fails (helper.go:641) and the conv is filtered
	// out of bob's view.
	//
	// We intentionally leave MaxMsgs empty so the daemon takes the
	// fetch-by-ID branch instead of the "Use the attached MaxMsgs"
	// branch (line 826), which calls GetMessagesWithRemotes over
	// EVERY attached message — and used to wall when bob's daemon
	// lacked the team-key bundle to decrypt them.
	var maxSummaries []chat1.MessageSummary
	if n := len(c.messages); n > 0 {
		byType := make(map[chat1.MessageType]chat1.MessageSummary, n)
		for _, m := range c.messages {
			if m.ServerHeader == nil {
				continue
			}
			mt := m.ClientHeader.MessageType
			existing, ok := byType[mt]
			if !ok || m.ServerHeader.MessageID > existing.MsgID {
				byType[mt] = chat1.MessageSummary{
					MsgID:       m.ServerHeader.MessageID,
					MessageType: mt,
					TlfName:     m.ClientHeader.TlfName,
					TlfPublic:   m.ClientHeader.TlfPublic,
					Ctime:       m.ServerHeader.Ctime,
				}
			}
		}
		if len(byType) > 0 {
			maxSummaries = make([]chat1.MessageSummary, 0, len(byType))
			for _, s := range byType {
				maxSummaries = append(maxSummaries, s)
			}
		}
	}
	// ReaderInfo is dereferenced unconditionally by the daemon's
	// chat/utils.ApplyInboxQuery (utils.go:3072 reads conv.ReaderInfo.Status)
	// — a nil pointer there crashes the inbox read with a SIGSEGV. Emit a
	// zero-value ReaderInfo so the daemon's null-status check sees an
	// initialized struct.
	return chat1.Conversation{
		Metadata:        c.meta,
		MaxMsgSummaries: maxSummaries,
		ReaderInfo:      &chat1.ConversationReaderInfo{},
	}
}

// Store is the chat emulator's in-memory backing store.
type Store struct {
	mu            sync.RWMutex
	conversations map[string]*conversationState // key: ConversationID hex
	inboxVers     chat1.InboxVers
	// userVers is each user's own inbox version (uid hex → vers). The daemon
	// applies an inbox push only if its version is exactly one past what it
	// holds; anything else parks the push for 5s in gregorMessageOrderer and
	// queues everything after it. So a change bumps only the versions of the
	// users it concerns. inboxVers stays as the version for callers with no
	// known uid (unit tests, the standalone chat listener). A user with no
	// entry yet is at inboxVers and starts counting from there, so versions
	// never go backwards, also for state saved before per-user versions.
	userVers map[string]chat1.InboxVers
	// explicitTeams maps a (lowercase) team_id hex string to the set of UID
	// hex strings that are members of that explicit (non-implicit) team. The
	// api server pushes here when sig/multi accepts a team_root link whose
	// body has is_implicit=false (see auth_handlers.go::handleSigMulti). It's
	// what SeedMembersFromExplicitTeam consults when NewConversationRemote2
	// sees a TEAM-typed conv whose IdTriple.Tlfid equals the team_id — at
	// that point the TLF name is just "<teamname>" and the impteam-style
	// comma-split in SeedMembersFromTLF can't recover the membership.
	explicitTeams map[string]map[string]bool
	// explicitTeamName is informational only — maps team_id hex to the
	// flat team name (e.g. "alicebobteam"). Useful for log messages and
	// admin introspection; not consulted by the broadcast path.
	explicitTeamName map[string]string
	// teamRetention maps team_id hex → latest RetentionPolicy posted via
	// SetTeamRetention. The daemon's chat-retention CLI reads this back
	// through ConversationLocal.TeamRetention, which the daemon-side
	// localizer populates from team metadata; for the emulator the
	// authoritative copy is just whatever the latest Set call recorded.
	teamRetention map[string]chat1.RetentionPolicy
	// convRetention maps convID hex → per-conv RetentionPolicy override.
	// SetConvRetention writes here; team-level policy in teamRetention is
	// the fallback when no per-conv entry exists.
	convRetention map[string]chat1.RetentionPolicy
	// convMinWriterRole maps convID hex → minimum role required to post.
	// Populated by SetConvMinWriterRole. The daemon's
	// ConversationLocal.ConvSettings.MinWriterRoleInfo reads this back.
	convMinWriterRole map[string]keybase1.TeamRole
}

func NewStore() *Store {
	return &Store{
		conversations:     make(map[string]*conversationState),
		explicitTeams:     make(map[string]map[string]bool),
		explicitTeamName:  make(map[string]string),
		teamRetention:     make(map[string]chat1.RetentionPolicy),
		convRetention:     make(map[string]chat1.RetentionPolicy),
		convMinWriterRole: make(map[string]keybase1.TeamRole),
	}
}

// SetTeamRetentionPolicy records the team-level RetentionPolicy posted via
// the chat server's SetTeamRetention RPC. Last-write-wins.
func (s *Store) SetTeamRetentionPolicy(teamID keybase1.TeamID, policy chat1.RetentionPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.teamRetention[string(teamID)] = policy
}

// GetTeamRetentionPolicy returns the latest recorded policy for teamID, or
// the zero RetentionPolicy if none has been set (which encodes as Inherit
// on the daemon side, the upstream default).
func (s *Store) GetTeamRetentionPolicy(teamID keybase1.TeamID) chat1.RetentionPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.teamRetention[string(teamID)]
}

// SetConvRetentionPolicy records a per-conv retention policy.
func (s *Store) SetConvRetentionPolicy(convID chat1.ConversationID, policy chat1.RetentionPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.convRetention[convID.String()] = policy
}

// GetConvRetentionPolicy returns the per-conv policy, or zero if unset.
func (s *Store) GetConvRetentionPolicy(convID chat1.ConversationID) chat1.RetentionPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.convRetention[convID.String()]
}

// SetConvMinWriterRole records the minimum role required to post to the conv.
func (s *Store) SetConvMinWriterRole(convID chat1.ConversationID, role keybase1.TeamRole) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.convMinWriterRole[convID.String()] = role
}

// GetConvMinWriterRole returns the per-conv minimum role, or NONE if unset.
func (s *Store) GetConvMinWriterRole(convID chat1.ConversationID) keybase1.TeamRole {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.convMinWriterRole[convID.String()]
}

// BumpInboxVers increments and returns the inbox version. Callers that
// modify per-conv state (retention, settings) and want subscribers to
// invalidate their cached copy use this for the version embedded in the
// pushed OOBM update. Daemon's WaitForTurn (chat/push.go orderer) gates
// dispatch on a monotonically advancing inbox version.
func (s *Store) BumpInboxVers() chat1.InboxVers {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inboxVers++
	return s.inboxVers
}

// BumpUserVers advances the inbox version of every given uid (and the
// global one) and returns a lookup of the new versions, for stamping
// per-recipient pushes. uids == nil bumps every user known so far.
func (s *Store) BumpUserVers(uids []string) func(uid string) chat1.InboxVers {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bumpUserVersLocked(uids)
	return s.versLookupLocked()
}

func (s *Store) bumpUserVersLocked(uids []string) {
	if s.userVers == nil {
		s.userVers = make(map[string]chat1.InboxVers)
	}
	s.inboxVers++
	if uids == nil {
		for uid := range s.userVers {
			s.userVers[uid]++
		}
		return
	}
	for _, uid := range uids {
		if v, ok := s.userVers[uid]; ok {
			s.userVers[uid] = v + 1
		} else {
			s.userVers[uid] = s.inboxVers
		}
	}
}

func (s *Store) versLookupLocked() func(uid string) chat1.InboxVers {
	snap := make(map[string]chat1.InboxVers, len(s.userVers))
	for k, v := range s.userVers {
		snap[k] = v
	}
	global := s.inboxVers
	return func(uid string) chat1.InboxVers {
		if uid == "" {
			return global
		}
		if v, ok := snap[uid]; ok {
			return v
		}
		return global
	}
}

// InboxVersionFor is uid's inbox version ("" → the global one).
func (s *Store) InboxVersionFor(uid string) chat1.InboxVers {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.versLookupLocked()(uid)
}

// InboxFor is uid's inbox: the conversations uid belongs to and uid's
// version. uid == "" (no authenticated caller) gets no conversations.
func (s *Store) InboxFor(uid string) ([]chat1.Conversation, chat1.InboxVers) {
	if uid == "" {
		return nil, s.InboxVersion()
	}
	convs, _ := s.Inbox()
	return s.visibleConvs(convs, uid), s.InboxVersionFor(uid)
}

// NewConversation creates a fresh conversation. The convID MUST be derivable
// from the triple — protocol/chat1/extras.go:1311 ConversationIDTriple.
// Derivable hashes the triple and compares bytes [2:] of that hash against
// bytes [2:] of the convID; the daemon's localizer.go:928 rejects any
// inbox row whose ID doesn't satisfy this. We pick a random 2-byte shard
// prefix (matches upstream's ToConversationID(shardID) flow) and inherit
// the remaining 30 bytes from the triple hash.
func (s *Store) NewConversation(triple chat1.ConversationIDTriple, membersType chat1.ConversationMembersType) (*conversationState, chat1.ConversationID) {
	cs := &conversationState{
		meta: chat1.ConversationMetadata{
			IdTriple:    triple,
			MembersType: membersType,
			Version:     1,
			Status:      chat1.ConversationStatus_UNFILED,
			Existence:   chat1.ConversationExistence_ACTIVE,
			// Visibility default (zero value) is TLFVisibility_ANY, which makes
			// upstream ApplyInboxQuery reject private-only queries when they
			// reach this conv (chat/utils.go:3082 — the predicate
			// "*q.TlfVisibility != ANY && *q.TlfVisibility != conv.Visibility"
			// fails for ANY). DM/impteam convs are private; set that
			// explicitly so FindConversationsLocal's
			// `TlfVisibility: &PRIVATE` query keeps the conv.
			Visibility: keybase1.TLFVisibility_PRIVATE,
		},
		readPointer: make(map[string]chat1.MessageID),
		members:     make(map[string]bool),
		nextMsgID:   0,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Two conversations can share a triple (see ByTripleFor), so pick a
	// shard that doesn't replace an existing conversation.
	var convID chat1.ConversationID
	for {
		var shard [2]byte
		_, _ = rand.Read(shard[:])
		convID = triple.ToConversationID(shard)
		if _, taken := s.conversations[convID.String()]; !taken {
			break
		}
	}
	cs.meta.ConversationID = convID
	s.conversations[convID.String()] = cs
	return cs, convID
}

// Get returns a conversation by ID, or nil if it doesn't exist.
func (s *Store) Get(convID chat1.ConversationID) *conversationState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.conversations[convID.String()]
}

// MaxMsgSummariesByType returns the per-message-type max-msg summaries for
// the given conv: at most one MessageSummary per MessageType, picking the
// latest server message of that type. Returns nil if the conv is unknown.
//
// Used by Broker.BroadcastChatActivity to populate
// NewMessagePayload.MaxMsgs so the daemon's
// storage/inbox.go::NewMessage doesn't fall into the
// "fake version mismatch error because of delete" branch (line 1041),
// which clobbers conv state and surfaces "unable to get chat channel"
// on the receiving api-listen.
func (s *Store) MaxMsgSummariesByType(convID chat1.ConversationID) []chat1.MessageSummary {
	s.mu.RLock()
	cs := s.conversations[convID.String()]
	s.mu.RUnlock()
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	byType := make(map[chat1.MessageType]chat1.MessageSummary, len(cs.messages))
	for _, m := range cs.messages {
		if m.ServerHeader == nil {
			continue
		}
		mt := m.ClientHeader.MessageType
		existing, ok := byType[mt]
		if !ok || m.ServerHeader.MessageID > existing.MsgID {
			byType[mt] = chat1.MessageSummary{
				MsgID:       m.ServerHeader.MessageID,
				MessageType: mt,
				TlfName:     m.ClientHeader.TlfName,
				TlfPublic:   m.ClientHeader.TlfPublic,
				Ctime:       m.ServerHeader.Ctime,
			}
		}
	}
	if len(byType) == 0 {
		return nil
	}
	out := make([]chat1.MessageSummary, 0, len(byType))
	for _, s := range byType {
		out = append(out, s)
	}
	return out
}

// Inbox returns a snapshot of all conversations, ordered by the most recent
// message timestamp (newest first). Each conversation's TeamRetention /
// ConvRetention / ConvSettings is hydrated from the per-conv stores so the
// daemon's localizer reads back the policies SetTeamRetention /
// SetConvRetention / SetConvMinWriterRole have recorded.
func (s *Store) Inbox() ([]chat1.Conversation, chat1.InboxVers) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]chat1.Conversation, 0, len(s.conversations))
	for _, cs := range s.conversations {
		conv := cs.snapshot()
		s.hydrateRetentionLocked(&conv)
		out = append(out, conv)
	}
	return out, s.inboxVers
}

// hydrateRetentionLocked fills in conv.TeamRetention, conv.ConvRetention,
// and conv.ConvSettings.MinWriterRoleInfo from the store maps. Caller must
// hold s.mu (read or write). Zero policies / NONE role mean "no override
// set" and we leave the pointer nil so the daemon falls back to its
// default-derivation (Inherit for retention, no restriction for min-role).
func (s *Store) hydrateRetentionLocked(conv *chat1.Conversation) {
	teamID := keybase1.TeamID(conv.Metadata.IdTriple.Tlfid.String())
	if p, ok := s.teamRetention[string(teamID)]; ok {
		policy := p
		conv.TeamRetention = &policy
	}
	if p, ok := s.convRetention[conv.Metadata.ConversationID.String()]; ok {
		policy := p
		conv.ConvRetention = &policy
	}
	if role, ok := s.convMinWriterRole[conv.Metadata.ConversationID.String()]; ok && role != keybase1.TeamRole_NONE {
		conv.ConvSettings = &chat1.ConversationSettings{
			MinWriterRoleInfo: &chat1.ConversationMinWriterRoleInfo{
				Role: role,
			},
		}
	}
}

// Post stores a new MessageBoxed in the named conversation. The server header
// (MessageID, Ctime, Now) is assigned here. The sender (from
// msg.ClientHeader.Sender) is recorded as a member of the conversation so
// the broker can scope notifications. Returns the assigned server header.
// Trusted in-process callers (tests) only: chat.1.remote.postRemote goes
// through PostAndVersions, which records the authenticated caller instead.
func (s *Store) Post(convID chat1.ConversationID, msg chat1.MessageBoxed) (chat1.MessageServerHeader, error) {
	hdr, _, err := s.post(convID, msg, true)
	return hdr, err
}

// PostIntro stores a conversation's first (TLF intro) message without
// advancing anyone's inbox version: no push announces it, so members would
// otherwise see a gap at their next push. They pick the conversation up
// from its first real message. The
// creator (the authenticated caller) is recorded as a member.
func (s *Store) PostIntro(convID chat1.ConversationID, msg chat1.MessageBoxed, creator string) (chat1.MessageServerHeader, error) {
	hdr, _, err := s.postAs(convID, msg, false, creator)
	return hdr, err
}

// PostAndVersions is Post that also returns the members' new inbox versions
// for stamping the push. The member recorded is uid, the poster's
// authenticated identity, not the sender the client wrote in the header.
func (s *Store) PostAndVersions(convID chat1.ConversationID, msg chat1.MessageBoxed, uid string) (chat1.MessageServerHeader, func(uid string) chat1.InboxVers, error) {
	return s.postAs(convID, msg, true, uid)
}

func (s *Store) post(convID chat1.ConversationID, msg chat1.MessageBoxed, bump bool) (chat1.MessageServerHeader, func(uid string) chat1.InboxVers, error) {
	return s.postAs(convID, msg, bump, msg.ClientHeader.Sender.String())
}

// postAs stores msg and records member (if non-empty) as a member.
func (s *Store) postAs(convID chat1.ConversationID, msg chat1.MessageBoxed, bump bool, member string) (chat1.MessageServerHeader, func(uid string) chat1.InboxVers, error) {
	cs := s.Get(convID)
	if cs == nil {
		return chat1.MessageServerHeader{}, nil, errConvNotFound
	}
	now := gregor1.Time(time.Now().UnixMilli())
	cs.mu.Lock()
	cs.nextMsgID++
	hdr := chat1.MessageServerHeader{
		MessageID: cs.nextMsgID,
		Ctime:     now,
		Now:       now,
	}
	msg.ServerHeader = &hdr
	cs.messages = append(cs.messages, msg)
	if member != "" {
		if cs.members == nil {
			cs.members = make(map[string]bool)
		}
		cs.members[member] = true
	}
	members := sortedKeys(cs.members)
	cs.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if !bump {
		return hdr, s.versLookupLocked(), nil
	}
	s.bumpUserVersLocked(members)
	return hdr, s.versLookupLocked(), nil
}

// AddConvMember records uid as a member of the conversation.
func (s *Store) AddConvMember(convID chat1.ConversationID, uid string) {
	cs := s.Get(convID)
	if cs == nil || uid == "" {
		return
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.members == nil {
		cs.members = make(map[string]bool)
	}
	cs.members[uid] = true
}

// SeedMembersFromTLF resolves an implicit-team TLF name (e.g. "alice,bob")
// into the seeded users' UIDs and adds them to the conversation's
// membership set so BroadcastChatActivity reaches every participant from
// the very first PostRemote. Without this, only the sender is registered
// as a member (store.Post line 139-143). Unknown names (not in the
// chat server's seededUsers map) are silently skipped.
func (s *Store) SeedMembersFromTLF(convID chat1.ConversationID, tlfName string) {
	cs := s.Get(convID)
	if cs == nil {
		return
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.members == nil {
		cs.members = make(map[string]bool)
	}
	for _, uid := range uidsFromTLFName(tlfName) {
		cs.members[uid] = true
	}
}

// uidsFromTLFName maps an implicit-team TLF name ("alice,bob" or
// "alice,bob#carol" with readers after '#') to member UIDs. The api server
// assigns UIDs deterministically (cmd/api deriveUID: sha256(username)[:15]
// followed by the 0x19 user suffix), so every user resolves here, not only
// the seeded ones. Social assertions (bob@twitter) have no UID yet and are
// skipped, as are empty tokens.
func uidsFromTLFName(tlfName string) []string {
	var out []string
	tlfName = strings.ReplaceAll(tlfName, "#", ",")
	for _, name := range strings.Split(tlfName, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name, "@:") {
			continue
		}
		sum := sha256.Sum256([]byte(name))
		out = append(out, hex.EncodeToString(append(sum[:15:15], 0x19)))
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SeedMembersFromExplicitTeam seeds conversation membership from the
// explicit-team registry keyed on team_id hex (lowercased). For a TEAM-typed
// conv, IdTriple.Tlfid equals the team's team_id, so the chat server can
// look up "who's in this team" without parsing the TLF name (which for an
// explicit team is just "<teamname>", a single token that
// SeedMembersFromTLF's comma-split path can't resolve).
//
// The registry is populated via the /__emulator/explicit_team admin endpoint,
// which the api server POSTs to from sig/multi after accepting a non-implicit
// team_root link. Unknown teamIDs are silently skipped — the broker will then
// scope notifications only to the sender, matching pre-registry behavior.
func (s *Store) SeedMembersFromExplicitTeam(convID chat1.ConversationID, teamIDHex string) {
	teamIDHex = strings.ToLower(teamIDHex)
	cs := s.Get(convID)
	if cs == nil {
		return
	}
	s.mu.RLock()
	uids := s.explicitTeams[teamIDHex]
	s.mu.RUnlock()
	if len(uids) == 0 {
		return
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.members == nil {
		cs.members = make(map[string]bool)
	}
	for uid := range uids {
		cs.members[uid] = true
	}
}

// RegisterExplicitTeam records that the given (non-implicit) team has the
// listed UIDs as members. Subsequent SeedMembersFromExplicitTeam lookups by
// teamID hex will return this set. Replacing an existing registration is
// allowed — change_membership pushes will eventually want to extend or
// shrink the membership; for now we overwrite wholesale since the only
// caller is sig/multi at team-root acceptance time.
//
// The teamID is normalized to lowercase; UIDs are stored as-given (caller
// is expected to send lowercase 32-hex UIDs, matching the seededUsers map).
// teamName is informational only and may be empty.
func (s *Store) RegisterExplicitTeam(teamIDHex, teamName string, uids []string) {
	teamIDHex = strings.ToLower(teamIDHex)
	if teamIDHex == "" {
		return
	}
	set := make(map[string]bool, len(uids))
	for _, u := range uids {
		u = strings.TrimSpace(u)
		if u != "" {
			set[strings.ToLower(u)] = true
		}
	}
	s.mu.Lock()
	if s.explicitTeams == nil {
		s.explicitTeams = make(map[string]map[string]bool)
	}
	if s.explicitTeamName == nil {
		s.explicitTeamName = make(map[string]string)
	}
	s.explicitTeams[teamIDHex] = set
	if teamName != "" {
		s.explicitTeamName[teamIDHex] = teamName
	}
	// Re-seed members on every existing TEAM-typed conv whose Tlfid matches
	// this team_id. Without this propagation, a sig/multi change_membership
	// push that arrives AFTER NewConversationRemote2 already seeded cs.members
	// from the older registry leaves the conv's membership stale — the chat
	// broadcast then scopes only to the previous member set and the newly
	// added user never sees the message. Snapshot conv pointers under s.mu,
	// then drop the lock before walking cs.mu so we keep the documented
	// lock order (s.mu first, never re-entered while holding cs.mu).
	var teamConvs []*conversationState
	for _, cs := range s.conversations {
		if cs == nil {
			continue
		}
		if cs.meta.MembersType != chat1.ConversationMembersType_TEAM {
			continue
		}
		if strings.EqualFold(cs.meta.IdTriple.Tlfid.String(), teamIDHex) {
			teamConvs = append(teamConvs, cs)
		}
	}
	s.mu.Unlock()
	for _, cs := range teamConvs {
		cs.mu.Lock()
		if cs.members == nil {
			cs.members = make(map[string]bool)
		}
		for uid := range set {
			cs.members[uid] = true
		}
		cs.mu.Unlock()
	}
}

// ExplicitTeamMembers returns the registered UID list for the given team_id
// hex (lowercased), or nil if no membership is on file. The returned slice
// is a copy; callers may mutate it freely.
func (s *Store) ExplicitTeamMembers(teamIDHex string) []string {
	teamIDHex = strings.ToLower(teamIDHex)
	s.mu.RLock()
	defer s.mu.RUnlock()
	set := s.explicitTeams[teamIDHex]
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for uid := range set {
		out = append(out, uid)
	}
	return out
}

// ExplicitTeamName returns the registered (flat) name for a team_id hex, or
// "" if the team was never registered (or was registered with no name).
// Informational; safe to call without holding any external lock.
func (s *Store) ExplicitTeamName(teamIDHex string) string {
	teamIDHex = strings.ToLower(teamIDHex)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.explicitTeamName[teamIDHex]
}

// ConvMembers returns the UIDs that have posted to the given conversation.
// Returns nil for unknown conversations or conversations with no senders yet.
func (s *Store) ConvMembers(convID chat1.ConversationID) []string {
	cs := s.Get(convID)
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	out := make([]string, 0, len(cs.members))
	for uid := range cs.members {
		out = append(out, uid)
	}
	return out
}

// ConvAccessMembers is everyone who may read and act on the conversation:
// its recorded members plus, for an explicit-team conversation, every
// registered member of the team (who may preview and join any channel).
func (s *Store) ConvAccessMembers(convID chat1.ConversationID) []string {
	cs := s.Get(convID)
	if cs == nil {
		return nil
	}
	members := s.ConvMembers(convID)
	cs.mu.Lock()
	meta := cs.meta
	cs.mu.Unlock()
	if meta.MembersType == chat1.ConversationMembersType_TEAM {
		members = append(members, s.ExplicitTeamMembers(meta.IdTriple.Tlfid.String())...)
	}
	return members
}

// IsConvMember reports whether uid may access the conversation (see
// ConvAccessMembers). False for unknown conversations and uid "".
func (s *Store) IsConvMember(convID chat1.ConversationID, uid string) bool {
	return uid != "" && slices.Contains(s.ConvAccessMembers(convID), uid)
}

// TeamAccessMembers is everyone in the team named by teamIDHex: the
// explicit-team registry plus the members of every conversation whose TLF is
// that team (an implicit team's id is its conversations' Tlfid).
func (s *Store) TeamAccessMembers(teamIDHex string) []string {
	teamIDHex = strings.ToLower(teamIDHex)
	if teamIDHex == "" {
		return nil
	}
	set := map[string]bool{}
	for _, uid := range s.ExplicitTeamMembers(teamIDHex) {
		set[uid] = true
	}
	s.mu.RLock()
	var convs []*conversationState
	for _, cs := range s.conversations {
		convs = append(convs, cs)
	}
	s.mu.RUnlock()
	for _, cs := range convs {
		cs.mu.Lock()
		if strings.EqualFold(cs.meta.IdTriple.Tlfid.String(), teamIDHex) {
			for uid := range cs.members {
				set[uid] = true
			}
		}
		cs.mu.Unlock()
	}
	return sortedKeys(set)
}

// ByTripleFor finds the conversation NewConversationRemote2 should reuse
// for (triple, membersType, tlfName): same triple and members type and, for
// a TLF-named (non-team) conversation, the same set of TLF members as its
// intro message named. The server can't check that a client's triple really
// belongs to the TLF it names, so a conversation created under some triple
// by a user outside the real TLF (who must have named themselves in its TLF
// name to create it) never matches a request from the real members.
func (s *Store) ByTripleFor(triple chat1.ConversationIDTriple, membersType chat1.ConversationMembersType, tlfName string) (chat1.ConversationID, bool) {
	want := uidsFromTLFName(tlfName)
	slices.Sort(want)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, cs := range s.conversations {
		cs.mu.Lock()
		t := cs.meta.IdTriple
		mt := cs.meta.MembersType
		convID := cs.meta.ConversationID
		introName := ""
		if len(cs.messages) > 0 {
			introName = cs.messages[0].ClientHeader.TlfName
		}
		cs.mu.Unlock()
		if mt != membersType || t.TopicType != triple.TopicType ||
			!bytes.Equal(t.TopicID, triple.TopicID) || !bytes.Equal(t.Tlfid, triple.Tlfid) {
			continue
		}
		if membersType != chat1.ConversationMembersType_TEAM {
			got := uidsFromTLFName(introName)
			slices.Sort(got)
			if len(got) == 0 || !slices.Equal(got, want) {
				continue
			}
		}
		return convID, true
	}
	return nil, false
}

// Thread returns the messages in a conversation. If maxMsgs > 0 it limits to
// the most recent maxMsgs.
func (s *Store) Thread(convID chat1.ConversationID, maxMsgs int) ([]chat1.MessageBoxed, error) {
	cs := s.Get(convID)
	if cs == nil {
		return nil, errConvNotFound
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if maxMsgs <= 0 || maxMsgs >= len(cs.messages) {
		out := make([]chat1.MessageBoxed, len(cs.messages))
		copy(out, cs.messages)
		// Newest-first ordering matches upstream client expectations.
		reverseMessages(out)
		return out, nil
	}
	start := len(cs.messages) - maxMsgs
	out := make([]chat1.MessageBoxed, maxMsgs)
	copy(out, cs.messages[start:])
	reverseMessages(out)
	return out, nil
}

// MarkRead updates a user's read pointer for a conversation.
func (s *Store) MarkRead(convID chat1.ConversationID, uid string, msgID chat1.MessageID) error {
	cs := s.Get(convID)
	if cs == nil {
		return errConvNotFound
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.readPointer[uid] = msgID
	return nil
}

// FirstUnread returns the smallest server message ID strictly greater than
// readMsgID present in the conversation — the "unread line" the client draws
// its "new messages" divider at. Returns nil when the conversation is unknown
// or every message is at or below readMsgID (nothing unread). Read-only; the
// scan tolerates ID gaps rather than assuming readMsgID+1 exists.
func (s *Store) FirstUnread(convID chat1.ConversationID, readMsgID chat1.MessageID) *chat1.MessageID {
	cs := s.Get(convID)
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var best chat1.MessageID
	found := false
	for _, m := range cs.messages {
		if m.ServerHeader == nil {
			continue
		}
		if id := m.ServerHeader.MessageID; id > readMsgID && (!found || id < best) {
			best = id
			found = true
		}
	}
	if !found {
		return nil
	}
	return &best
}

// InboxVersion returns the current inbox version counter.
func (s *Store) InboxVersion() chat1.InboxVers {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inboxVers
}

// Count returns the number of conversations held.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.conversations)
}

func reverseMessages(m []chat1.MessageBoxed) {
	for i, j := 0, len(m)-1; i < j; i, j = i+1, j-1 {
		m[i], m[j] = m[j], m[i]
	}
}

// On-disk snapshot shape for one conversation.
type convSnapshot struct {
	ConvIDHex   string                     `json:"convIDHex"`
	Meta        chat1.ConversationMetadata `json:"meta"`
	Messages    []chat1.MessageBoxed       `json:"messages"`
	ReadPointer map[string]chat1.MessageID `json:"readPointer"`
	NextMsgID   chat1.MessageID            `json:"nextMsgID"`
	Members     []string                   `json:"members,omitempty"` // broadcast scope; lost on restart before this field existed
}

// explicitTeamSnapshot pairs a team_id hex with its registered member UIDs
// + optional flat name. Persisted so chat server restarts don't drop the
// membership state that the api server pushed at team-create time.
type explicitTeamSnapshot struct {
	TeamIDHex string   `json:"team_id"`
	Name      string   `json:"name,omitempty"`
	UIDs      []string `json:"uids"`
}

type storeSnapshot struct {
	Conversations []convSnapshot             `json:"conversations"`
	InboxVers     chat1.InboxVers            `json:"inboxVers"`
	UserVers      map[string]chat1.InboxVers `json:"userVers,omitempty"`
	ExplicitTeams []explicitTeamSnapshot     `json:"explicit_teams,omitempty"`
}

// Snapshot serializes the entire chat store as JSON.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := storeSnapshot{InboxVers: s.inboxVers, UserVers: s.userVers}
	for k, cs := range s.conversations {
		cs.mu.Lock()
		out.Conversations = append(out.Conversations, convSnapshot{
			ConvIDHex:   k,
			Meta:        cs.meta,
			Messages:    slices.Clone(cs.messages),
			ReadPointer: maps.Clone(cs.readPointer),
			NextMsgID:   cs.nextMsgID,
			Members:     sortedKeys(cs.members),
		})
		cs.mu.Unlock()
	}
	for teamID, set := range s.explicitTeams {
		uids := make([]string, 0, len(set))
		for uid := range set {
			uids = append(uids, uid)
		}
		out.ExplicitTeams = append(out.ExplicitTeams, explicitTeamSnapshot{
			TeamIDHex: teamID,
			Name:      s.explicitTeamName[teamID],
			UIDs:      uids,
		})
	}
	return jsonMarshal(out)
}

// Restore replaces the chat store's contents from a JSON snapshot.
func (s *Store) Restore(data []byte) error {
	var snap storeSnapshot
	if err := jsonUnmarshal(data, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conversations = make(map[string]*conversationState, len(snap.Conversations))
	s.inboxVers = snap.InboxVers
	s.userVers = snap.UserVers
	for _, c := range snap.Conversations {
		rp := c.ReadPointer
		if rp == nil {
			rp = map[string]chat1.MessageID{}
		}
		members := make(map[string]bool, len(c.Members))
		for _, uid := range c.Members {
			members[uid] = true
		}
		s.conversations[c.ConvIDHex] = &conversationState{
			meta:        c.Meta,
			messages:    c.Messages,
			readPointer: rp,
			nextMsgID:   c.NextMsgID,
			members:     members,
		}
	}
	s.explicitTeams = make(map[string]map[string]bool, len(snap.ExplicitTeams))
	s.explicitTeamName = make(map[string]string, len(snap.ExplicitTeams))
	for _, t := range snap.ExplicitTeams {
		set := make(map[string]bool, len(t.UIDs))
		for _, uid := range t.UIDs {
			if uid != "" {
				set[strings.ToLower(uid)] = true
			}
		}
		key := strings.ToLower(t.TeamIDHex)
		s.explicitTeams[key] = set
		if t.Name != "" {
			s.explicitTeamName[key] = t.Name
		}
	}
	return nil
}
