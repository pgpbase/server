// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"slices"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// chatRemote implements chat1.RemoteInterface (51 methods). The core 12
// methods that drive an actual chat flow have real implementations; the
// remaining ~39 are stubs returning empty results or "not supported" errors.
type chatRemote struct {
	store          *Store
	broker         *Broker      // nil disables push notifications
	attachmentsURL string       // base URL the client should PUT/GET attachments to
	gregor         *GregorStore // nil: syncAll returns an empty gregor state
}

func newChatRemote(s *Store) *chatRemote { return &chatRemote{store: s} }

func newChatRemoteWithBroker(s *Store, b *Broker) *chatRemote {
	return &chatRemote{store: s, broker: b}
}

// SetAttachmentsURL sets the base URL clients should use for attachment uploads.
// Format: "http://host:port" (no trailing slash, no bucket).
func (c *chatRemote) SetAttachmentsURL(u string) { c.attachmentsURL = u }

// SetGregorStore makes syncAll hand the daemon its stored gregor items.
func (c *chatRemote) SetGregorStore(g *GregorStore) { c.gregor = g }

// ----- Core path: inbox / threads / posting / sync -----

// member returns the caller's uid when it may act on convID. A caller that
// is not a member gets errConvNotFound, the same answer as for a
// conversation that doesn't exist.
func (c *chatRemote) member(ctx context.Context, convID chat1.ConversationID) (string, error) {
	uid := connUIDFrom(ctx)
	if uid == "" {
		return "", errNotAuthenticated
	}
	if !c.store.IsConvMember(convID, uid) {
		return "", errConvNotFound
	}
	return uid, nil
}

// NewConversationRemote is the legacy, TLF-less creation call (current
// daemons use NewConversationRemote2). The conversation it makes belongs to
// its creator alone, and is never reused by NewConversationRemote2.
func (c *chatRemote) NewConversationRemote(ctx context.Context, triple chat1.ConversationIDTriple) (chat1.NewConversationRemoteRes, error) {
	uid := connUIDFrom(ctx)
	if uid == "" {
		return chat1.NewConversationRemoteRes{}, errNotAuthenticated
	}
	_, convID := c.store.NewConversation(triple, chat1.ConversationMembersType_IMPTEAMNATIVE)
	c.store.AddConvMember(convID, uid)
	log.Printf("chat: NewConversationRemote → %s", convID.String())
	return chat1.NewConversationRemoteRes{ConvID: convID}, nil
}

func (c *chatRemote) NewConversationRemote2(ctx context.Context, arg chat1.NewConversationRemote2Arg) (chat1.NewConversationRemoteRes, error) {
	tlfName := arg.TLFMessage.ClientHeader.TlfName
	uid := connUIDFrom(ctx)
	if uid == "" {
		return chat1.NewConversationRemoteRes{}, errNotAuthenticated
	}
	// Only a member of the team (explicit-team registry, keyed by the
	// triple's Tlfid = team id) or of the TLF the intro message names may
	// create or reuse the conversation. An unregistered team has no known
	// members, so no one may.
	teamIDHex := hex.EncodeToString(arg.IdTriple.Tlfid)
	var allowed []string
	if arg.MembersType == chat1.ConversationMembersType_TEAM {
		allowed = c.store.ExplicitTeamMembers(teamIDHex)
	} else {
		allowed = uidsFromTLFName(tlfName)
	}
	if !slices.Contains(allowed, uid) {
		log.Printf("chat: NewConversationRemote2 refused: uid %s not a member of tlf=%q team=%s", uid, tlfName, teamIDHex)
		return chat1.NewConversationRemoteRes{}, errNotMember
	}
	// Server-side TLF dedup: real keybase returns the existing conv for a
	// given implicit-team TLF rather than creating a duplicate. Without
	// this, the second sender's daemon (e.g. bob replying to alice in
	// "alice,bob") creates a fresh convID, and the first sender's daemon
	// receives notifications for an unknown conv and api-listen surfaces
	// "unable to get chat channel" — breaking the receiver oracle across
	// both directions of the conversation.
	//
	// Don't post the intro message into the existing conv — it would bump
	// inboxVers without broadcasting, leaving the other member's daemon
	// at a stale version. The other member will see version-mismatch
	// errors when the second sender's real PostRemote arrives. The conv
	// already has its intro message from the original creator; just
	// return the convID so the second sender's daemon can call PostRemote
	// against it.
	// Dedup on the canonical conversation triple (Tlfid + TopicType + TopicID),
	// NOT the TLF name. For TEAM convs every channel shares the team name, so a
	// tlfName-only match collapsed `general` and every created channel into one
	// conversation — non-creator members could then never localize a
	// non-`general` channel's TopicName. The triple distinguishes channels by
	// TopicID while still letting a second sender to the same topic reuse the
	// conversation (impteam DMs derive a deterministic triple on both sides).
	//
	// The match also requires the same members type and, for TLF-named
	// conversations, the same TLF members (ByTripleFor), so a triple created
	// first by someone outside the TLF can't capture the real members'
	// conversation.
	if existingID, ok := c.store.ByTripleFor(arg.IdTriple, arg.MembersType, tlfName); ok {
		log.Printf("chat: NewConversationRemote2 reused %s for triple (tlf=%q topicID=%x)", existingID.String(), tlfName, []byte(arg.IdTriple.TopicID))
		return chat1.NewConversationRemoteRes{ConvID: existingID}, nil
	}
	cs, convID := c.store.NewConversation(arg.IdTriple, arg.MembersType)
	// Seed conversation membership so PostRemote's BroadcastChatActivity reaches
	// every member, not just the sender. Without this, only the first poster is
	// recorded as a member (store.Post line 139-143) and the recipient's daemon
	// never sees a chat.activity notification — which is exactly what
	// scenario_login_chat_push.go's broker_state oracle polls for.
	//
	// Two paths, dispatched on MembersType:
	//
	//   TEAM (explicit team) — the TLF name is a single token (e.g.
	//     "alicebobteam") that SeedMembersFromTLF can't resolve. Look up the
	//     team's member UIDs by IdTriple.Tlfid (== team_id) in the registry
	//     populated by the api server via /__emulator/explicit_team POSTs at
	//     team-create time. Falls back to the TLF-name path below if the team
	//     wasn't registered, on the off chance some pre-registry scenario
	//     happens to round-trip through here.
	//
	//   anything else (IMPTEAMNATIVE, KBFS, etc.) — comma-split the TLF name
	//     and resolve each token via seededUsers, the original behavior.
	if arg.MembersType == chat1.ConversationMembersType_TEAM {
		c.store.SeedMembersFromExplicitTeam(convID, teamIDHex)
	} else if tlfName != "" {
		c.store.SeedMembersFromTLF(convID, tlfName)
	}
	// The TLF "intro" message is posted as the first message in the new conv.
	hdr, err := c.store.PostIntro(convID, arg.TLFMessage, uid)
	if err != nil {
		return chat1.NewConversationRemoteRes{}, err
	}
	log.Printf("chat: NewConversationRemote2 → %s (intro msg #%d)", convID.String(), hdr.MessageID)
	_ = cs
	return chat1.NewConversationRemoteRes{ConvID: convID}, nil
}

func (c *chatRemote) GetInboxRemote(ctx context.Context, arg chat1.GetInboxRemoteArg) (chat1.GetInboxRemoteRes, error) {
	convs, vers := c.store.InboxFor(connUIDFrom(ctx))
	if arg.Vers != 0 && arg.Vers >= vers {
		// VERSIONHIT: client's cached version is current — no inbox payload.
		return chat1.GetInboxRemoteRes{
			Inbox: chat1.InboxView{Rtype__: chat1.InboxResType_VERSIONHIT},
		}, nil
	}
	return chat1.GetInboxRemoteRes{
		Inbox: chat1.InboxView{
			Rtype__: chat1.InboxResType_FULL,
			Full__: &chat1.InboxViewFull{
				Vers:          vers,
				Conversations: convs,
			},
		},
	}, nil
}

func (c *chatRemote) GetThreadRemote(ctx context.Context, arg chat1.GetThreadRemoteArg) (chat1.GetThreadRemoteRes, error) {
	if _, err := c.member(ctx, arg.ConversationID); err != nil {
		return chat1.GetThreadRemoteRes{}, err
	}
	max := 0
	if arg.Pagination != nil && arg.Pagination.Num > 0 {
		max = arg.Pagination.Num
	}
	msgs, err := c.store.Thread(arg.ConversationID, max)
	if err != nil {
		return chat1.GetThreadRemoteRes{}, err
	}
	cs := c.store.Get(arg.ConversationID)
	mt := chat1.ConversationMembersType_IMPTEAMNATIVE
	if cs != nil {
		mt = cs.meta.MembersType
	}
	return chat1.GetThreadRemoteRes{
		Thread:      chat1.ThreadViewBoxed{Messages: msgs},
		MembersType: mt,
		Visibility:  keybase1.TLFVisibility_PRIVATE,
	}, nil
}

func (c *chatRemote) GetMessagesRemote(ctx context.Context, arg chat1.GetMessagesRemoteArg) (chat1.GetMessagesRemoteRes, error) {
	if _, err := c.member(ctx, arg.ConversationID); err != nil {
		return chat1.GetMessagesRemoteRes{}, err
	}
	msgs, err := c.store.Thread(arg.ConversationID, 0)
	if err != nil {
		return chat1.GetMessagesRemoteRes{}, err
	}
	wanted := make(map[chat1.MessageID]bool, len(arg.MessageIDs))
	for _, id := range arg.MessageIDs {
		wanted[id] = true
	}
	out := make([]chat1.MessageBoxed, 0, len(arg.MessageIDs))
	for _, m := range msgs {
		if m.ServerHeader != nil && wanted[m.ServerHeader.MessageID] {
			out = append(out, m)
		}
	}
	// MembersType + Visibility must be populated here for the same reason
	// they are populated in GetThreadRemote: the daemon's localizer feeds
	// them straight into ConversationInfoLocal, and a missing MembersType
	// (the zero value is NONE) causes downstream callers to skip TLF name
	// resolution for TEAM-typed convs, surfacing as an empty channel.name
	// in api-listen output.
	mt := chat1.ConversationMembersType_IMPTEAMNATIVE
	if cs := c.store.Get(arg.ConversationID); cs != nil {
		mt = cs.meta.MembersType
	}
	return chat1.GetMessagesRemoteRes{
		Msgs:        out,
		MembersType: mt,
		Visibility:  keybase1.TLFVisibility_PRIVATE,
	}, nil
}

func (c *chatRemote) PostRemote(ctx context.Context, arg chat1.PostRemoteArg) (chat1.PostRemoteRes, error) {
	uid, err := c.member(ctx, arg.ConversationID)
	if err != nil {
		return chat1.PostRemoteRes{}, err
	}
	hdr, versFor, err := c.store.PostAndVersions(arg.ConversationID, arg.MessageBoxed, uid)
	if err != nil {
		return chat1.PostRemoteRes{}, err
	}
	log.Printf("chat: PostRemote conv=%s → msg #%d", arg.ConversationID.String(), hdr.MessageID)
	if c.broker != nil {
		// The boxed message in the OOBM body must carry the assigned
		// ServerHeader (id + ctime); upstream PushHandler.Activity calls
		// nm.Message.GetMessageID() which nil-derefs on an absent header
		// (extras.go:1199). Store.Post stamps a local copy — we have to
		// re-attach for the broadcast.
		boxedWithHdr := arg.MessageBoxed
		boxedWithHdr.ServerHeader = &hdr
		members := c.store.ConvMembers(arg.ConversationID)
		maxMsgs := c.store.MaxMsgSummariesByType(arg.ConversationID)
		c.broker.BroadcastChatActivity(arg.ConversationID, hdr.MessageID, boxedWithHdr, versFor, members, maxMsgs)
	}
	return chat1.PostRemoteRes{MsgHeader: hdr}, nil
}

func (c *chatRemote) MarkAsRead(ctx context.Context, arg chat1.MarkAsReadArg) (chat1.MarkAsReadRes, error) {
	uid, err := c.member(ctx, arg.ConversationID)
	if err != nil {
		return chat1.MarkAsReadRes{}, err
	}
	if err := c.store.MarkRead(arg.ConversationID, uid, arg.MsgID); err != nil {
		return chat1.MarkAsReadRes{}, err
	}
	return chat1.MarkAsReadRes{}, nil
}

// MarkAsReadBatch (client 0ab6f14899 / 66ddd4ee5c, after the 7c434a8686
// pin) marks several conversations read in one round trip. Each item gets
// its own result; a per-item failure is reported, not returned, so the
// daemon only retries the items that failed.
func (c *chatRemote) MarkAsReadBatch(ctx context.Context, items []chat1.MarkAsReadItem) (chat1.MarkAsReadBatchRes, error) {
	res := chat1.MarkAsReadBatchRes{Results: make([]chat1.MarkAsReadItemResult, 0, len(items))}
	for _, it := range items {
		r := chat1.MarkAsReadItemResult{ConversationID: it.ConversationID}
		uid, err := c.member(ctx, it.ConversationID)
		if err == nil {
			err = c.store.MarkRead(it.ConversationID, uid, it.MsgID)
		}
		if err != nil {
			msg := err.Error()
			r.Error = &msg
		}
		res.Results = append(res.Results, r)
	}
	return res, nil
}

// ValidateTeamGitChatConv (client e658b4afbd) reports whether convID is a
// live conversation and, for team convs, which team owns it, so a team's
// git-push notifications can be checked against the configured channel.
// Unknown convs answer IsActive=false rather than an error.
func (c *chatRemote) ValidateTeamGitChatConv(ctx context.Context, arg chat1.ValidateTeamGitChatConvArg) (chat1.ValidateTeamGitChatConvRes, error) {
	if connUIDFrom(ctx) == "" {
		return chat1.ValidateTeamGitChatConvRes{}, errNotAuthenticated
	}
	cs := c.store.Get(arg.ConvID)
	if _, err := c.member(ctx, arg.ConvID); cs == nil || err != nil {
		return chat1.ValidateTeamGitChatConvRes{}, nil
	}
	cs.mu.Lock()
	meta := cs.meta
	cs.mu.Unlock()
	res := chat1.ValidateTeamGitChatConvRes{
		TopicType:   meta.IdTriple.TopicType,
		MembersType: meta.MembersType,
	}
	switch meta.Status {
	case chat1.ConversationStatus_UNFILED, chat1.ConversationStatus_FAVORITE, chat1.ConversationStatus_MUTED:
		res.IsActive = meta.Existence == chat1.ConversationExistence_ACTIVE
	}
	if meta.MembersType == chat1.ConversationMembersType_TEAM {
		if tid, err := keybase1.TeamIDFromString(meta.IdTriple.Tlfid.String()); err == nil {
			res.TeamID = &tid
		}
	}
	return res, nil
}

func (c *chatRemote) GetInboxVersion(ctx context.Context, uid gregor1.UID) (chat1.InboxVers, error) {
	u := connUIDFrom(ctx)
	if u == "" {
		return 0, errNotAuthenticated
	}
	if len(uid) > 0 && uid.String() != u {
		return 0, errWrongUID
	}
	return c.store.InboxVersionFor(u), nil
}

func (c *chatRemote) ServerNow(_ context.Context) (chat1.ServerNowRes, error) {
	return chat1.ServerNowRes{Now: gregor1.Time(time.Now().UnixMilli())}, nil
}

func (c *chatRemote) GetUnreadUpdateFull(ctx context.Context, _ chat1.InboxVers) (chat1.UnreadUpdateFull, error) {
	return chat1.UnreadUpdateFull{InboxVers: c.store.InboxVersionFor(connUIDFrom(ctx))}, nil
}

func (c *chatRemote) SyncInbox(ctx context.Context, vers chat1.InboxVers) (chat1.SyncInboxRes, error) {
	convs, current := c.store.InboxFor(connUIDFrom(ctx))
	if vers >= current {
		return chat1.SyncInboxRes{Typ__: chat1.SyncInboxResType_CURRENT}, nil
	}
	return chat1.SyncInboxRes{
		Typ__: chat1.SyncInboxResType_INCREMENTAL,
		Incremental__: &chat1.SyncIncrementalRes{
			Vers:  current,
			Convs: convs,
		},
	}, nil
}

func (c *chatRemote) SyncChat(ctx context.Context, arg chat1.SyncChatArg) (chat1.SyncChatRes, error) {
	convs, current := c.store.InboxFor(connUIDFrom(ctx))
	return chat1.SyncChatRes{
		InboxRes: chat1.SyncInboxRes{
			Typ__: chat1.SyncInboxResType_INCREMENTAL,
			Incremental__: &chat1.SyncIncrementalRes{
				Vers:  current,
				Convs: convs,
			},
		},
	}, nil
}

func (c *chatRemote) SyncAll(ctx context.Context, arg chat1.SyncAllArg) (chat1.SyncAllResult, error) {
	// scopeChatProtocol has verified the session and bound the connection
	// to arg.Uid; anything else (no wrapper, another uid) gets nothing.
	if u := connUIDFrom(ctx); u == "" || u != arg.Uid.String() {
		return chat1.SyncAllResult{}, errNotAuthenticated
	}
	convs, current := c.store.InboxFor(arg.Uid.String())
	// The daemon's PushHandler caches SyncAllResult.Auth as the connection-
	// scoped auth (gregorHandler: "using previously obtained auth result"
	// in libkb/gregor.go), then compares Auth.Uid against its session UID
	// in OnConnect. If Auth.Uid is empty, the connection drops with
	// "auth result uid doesn't match session uid ..." and every
	// subsequent RPC times out. Echo the caller's UID back and look up the
	// username from the seeded list (same UID-keyed map used by
	// gregorAuth.AuthenticateSessionToken).
	uidHex := arg.Uid.String()
	username := seededUsers[uidHex]
	return chat1.SyncAllResult{
		Auth: gregor1.AuthResult{
			Uid:      arg.Uid,
			Username: username,
			Sid:      gregor1.SessionID("emulator-session"),
		},
		Chat: chat1.SyncChatRes{
			InboxRes: chat1.SyncInboxRes{
				Typ__:         chat1.SyncInboxResType_INCREMENTAL,
				Incremental__: &chat1.SyncIncrementalRes{Vers: current, Convs: convs},
			},
		},
		// Notification is a discriminated union: a default-zero value has
		// Typ__=STATE(0) but State__=nil, which trips
		// SyncAllNotificationRes.Typ() with "unexpected nil value for
		// State__" inside the daemon's gregorHandler.serverSync. Use the
		// constructor to pair the discriminator with a non-nil empty State.
		// The daemon takes this as its whole in-band state (freshSync), so
		// items created while it was offline (e.g. kbfs.favorites) reach it.
		Notification: chat1.NewSyncAllNotificationResWithState(c.gregorState(uidHex)),
	}, nil
}

// ----- Stubs for the remaining ~38 methods -----

func (c *chatRemote) GetUnreadlineRemote(ctx context.Context, arg chat1.GetUnreadlineRemoteArg) (chat1.GetUnreadlineRemoteRes, error) {
	if _, err := c.member(ctx, arg.ConvID); err != nil {
		if err == errConvNotFound {
			return chat1.GetUnreadlineRemoteRes{}, nil // as for an unknown conversation
		}
		return chat1.GetUnreadlineRemoteRes{}, err
	}
	// Report the first message after the caller's read pointer (the daemon's
	// remote fallback when it can't compute the unread line locally), instead
	// of always claiming "nothing unread".
	return chat1.GetUnreadlineRemoteRes{UnreadlineID: c.store.FirstUnread(arg.ConvID, arg.ReadMsgID)}, nil
}
func (c *chatRemote) GetPublicConversations(_ context.Context, _ chat1.GetPublicConversationsArg) (chat1.GetPublicConversationsRes, error) {
	return chat1.GetPublicConversationsRes{}, nil
}
func (c *chatRemote) SetConversationStatus(_ context.Context, _ chat1.SetConversationStatusArg) (chat1.SetConversationStatusRes, error) {
	return chat1.SetConversationStatusRes{}, nil
}

// GetS3Params returns S3-shaped upload params pointing at the emulator's own
// attachment server (started by main on -attachments-addr). The token is a
// random per-call identifier; the bundled object store accepts any token.
func (c *chatRemote) GetS3Params(_ context.Context, arg chat1.GetS3ParamsArg) (chat1.S3Params, error) {
	if c.attachmentsURL == "" {
		return chat1.S3Params{}, nil
	}
	objKey := arg.ConversationID.String() + "/" + randomHex(8)
	return chat1.S3Params{
		Bucket:         "emulator",
		ObjectKey:      objKey,
		AccessKey:      "EMULATORACCESSKEY",
		Acl:            "private",
		RegionName:     "emulator-region",
		RegionEndpoint: c.attachmentsURL,
		// No RegionBucketEndpoint: with one, the daemon's S3 client
		// (go/chat/s3 request.url) puts only the object key in the path
		// and drops the bucket, so bucket-level calls (multipart listing)
		// arrive as "/?uploads". Path style keeps /emulator/<key>.
		Token: randomHex(16),
	}, nil
}

// S3Sign returns a synthetic AWS v2 signature for the daemon's canonical
// request bytes. The daemon (upstream go/chat/s3/sign.go:130) builds the
// final header as `Authorization: AWS <AccessKey>:<our-return-value>` —
// so the return value MUST contain only valid HTTP header characters
// (printable ASCII, no newlines). Returning arg.Payload verbatim would
// fail Go's http.Header.Set validation because the canonical payload
// includes newlines.
//
// The emulator's attachment server doesn't validate signatures, so any
// well-formed value works. We use base64(sha256(payload)) for shape
// fidelity — a 44-char single-line ASCII string.
func (c *chatRemote) S3Sign(_ context.Context, arg chat1.S3SignArg) ([]byte, error) {
	sum := sha256.Sum256(arg.Payload)
	return []byte(base64.StdEncoding.EncodeToString(sum[:])), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
func (c *chatRemote) TlfFinalize(_ context.Context, _ chat1.TlfFinalizeArg) error { return nil }
func (c *chatRemote) TlfResolve(_ context.Context, _ chat1.TlfResolveArg) error   { return nil }
func (c *chatRemote) UpdateTypingRemote(_ context.Context, _ chat1.UpdateTypingRemoteArg) error {
	return nil
}
func (c *chatRemote) JoinConversation(_ context.Context, _ chat1.ConversationID) (chat1.JoinLeaveConversationRemoteRes, error) {
	return chat1.JoinLeaveConversationRemoteRes{}, nil
}
func (c *chatRemote) LeaveConversation(_ context.Context, _ chat1.ConversationID) (chat1.JoinLeaveConversationRemoteRes, error) {
	return chat1.JoinLeaveConversationRemoteRes{}, nil
}
func (c *chatRemote) PreviewConversation(_ context.Context, _ chat1.ConversationID) (chat1.JoinLeaveConversationRemoteRes, error) {
	return chat1.JoinLeaveConversationRemoteRes{}, nil
}
func (c *chatRemote) DeleteConversation(_ context.Context, _ chat1.ConversationID) (chat1.DeleteConversationRemoteRes, error) {
	return chat1.DeleteConversationRemoteRes{}, nil
}
func (c *chatRemote) RemoveFromConversation(_ context.Context, _ chat1.RemoveFromConversationArg) (chat1.RemoveFromConversationRemoteRes, error) {
	return chat1.RemoveFromConversationRemoteRes{}, nil
}
func (c *chatRemote) GetMessageBefore(_ context.Context, _ chat1.GetMessageBeforeArg) (chat1.GetMessageBeforeRes, error) {
	return chat1.GetMessageBeforeRes{}, nil
}
func (c *chatRemote) GetTLFConversations(_ context.Context, _ chat1.GetTLFConversationsArg) (chat1.GetTLFConversationsRes, error) {
	return chat1.GetTLFConversationsRes{}, nil
}
func (c *chatRemote) SetAppNotificationSettings(_ context.Context, _ chat1.SetAppNotificationSettingsArg) (chat1.SetAppNotificationSettingsRes, error) {
	return chat1.SetAppNotificationSettingsRes{}, nil
}
func (c *chatRemote) SetGlobalAppNotificationSettings(_ context.Context, _ chat1.GlobalAppNotificationSettings) error {
	return nil
}
func (c *chatRemote) GetGlobalAppNotificationSettings(_ context.Context) (chat1.GlobalAppNotificationSettings, error) {
	// Settings must be a non-nil map — upstream chat/notification_settings.go's
	// getGlobalAppNotificationSettings writes into it directly after this call
	// (for the PLAINTEXTDESKTOP + CONVERTHEIC keys), and a nil map would panic.
	return chat1.GlobalAppNotificationSettings{
		Settings: map[chat1.GlobalAppNotificationSetting]bool{},
	}, nil
}
func (c *chatRemote) RemoteNotificationSuccessful(_ context.Context, _ chat1.RemoteNotificationSuccessfulArg) error {
	return nil
}

// SetConvRetention: members of the conversation only (roles aren't
// tracked, so any member, not only admins). The push goes to the
// conversation's members, never to everyone (an empty member list would).
func (c *chatRemote) SetConvRetention(ctx context.Context, arg chat1.SetConvRetentionArg) (chat1.SetRetentionRes, error) {
	if _, err := c.member(ctx, arg.ConvID); err != nil {
		return chat1.SetRetentionRes{}, err
	}
	c.store.SetConvRetentionPolicy(arg.ConvID, arg.Policy)
	log.Printf("chat: SetConvRetention(%s) recorded", arg.ConvID.String())
	if members := c.store.ConvAccessMembers(arg.ConvID); c.broker != nil && len(members) > 0 {
		c.broker.BroadcastConvRetention(arg.ConvID, arg.Policy, c.store.BumpUserVers(members), members)
	}
	return chat1.SetRetentionRes{}, nil
}

// SetTeamRetention: members of the team only (registry, or the members of
// its conversations for an implicit team); the push goes to them.
func (c *chatRemote) SetTeamRetention(ctx context.Context, arg chat1.SetTeamRetentionArg) (chat1.SetRetentionRes, error) {
	uid := connUIDFrom(ctx)
	if uid == "" {
		return chat1.SetRetentionRes{}, errNotAuthenticated
	}
	members := c.store.TeamAccessMembers(string(arg.TeamID))
	if !slices.Contains(members, uid) {
		return chat1.SetRetentionRes{}, errNotMember
	}
	c.store.SetTeamRetentionPolicy(arg.TeamID, arg.Policy)
	log.Printf("chat: SetTeamRetention(%s) recorded", arg.TeamID)
	if c.broker != nil {
		c.broker.BroadcastTeamRetention(arg.TeamID, arg.Policy, c.store.BumpUserVers(members), members)
	}
	return chat1.SetRetentionRes{}, nil
}
func (c *chatRemote) SetConvMinWriterRole(ctx context.Context, arg chat1.SetConvMinWriterRoleArg) (chat1.SetConvMinWriterRoleRes, error) {
	if _, err := c.member(ctx, arg.ConvID); err != nil {
		return chat1.SetConvMinWriterRoleRes{}, err
	}
	c.store.SetConvMinWriterRole(arg.ConvID, arg.Role)
	log.Printf("chat: SetConvMinWriterRole(%s, %v) recorded", arg.ConvID.String(), arg.Role)
	return chat1.SetConvMinWriterRoleRes{}, nil
}
func (c *chatRemote) RetentionSweepConv(_ context.Context, _ chat1.ConversationID) (chat1.SweepRes, error) {
	return chat1.SweepRes{}, nil
}
func (c *chatRemote) UpgradeKBFSToImpteam(_ context.Context, _ chat1.UpgradeKBFSToImpteamArg) error {
	return nil
}
func (c *chatRemote) RegisterSharePost(_ context.Context, _ chat1.RegisterSharePostArg) error {
	return nil
}
func (c *chatRemote) FailSharePost(_ context.Context, _ chat1.FailSharePostArg) error { return nil }
func (c *chatRemote) BroadcastGregorMessageToConv(_ context.Context, _ chat1.BroadcastGregorMessageToConvArg) error {
	return nil
}
func (c *chatRemote) TeamIDOfConv(_ context.Context, _ chat1.ConversationID) (*keybase1.TeamID, error) {
	return nil, nil
}
func (c *chatRemote) GetExternalAPIKeys(_ context.Context, _ []chat1.ExternalAPIKeyTyp) ([]chat1.ExternalAPIKey, error) {
	return nil, nil
}
func (c *chatRemote) AdvertiseBotCommands(_ context.Context, _ []chat1.RemoteBotCommandsAdvertisement) (chat1.AdvertiseBotCommandsRes, error) {
	return chat1.AdvertiseBotCommandsRes{}, nil
}
func (c *chatRemote) ClearBotCommands(_ context.Context, _ *chat1.RemoteClearBotCommandsFilter) (chat1.ClearBotCommandsRes, error) {
	return chat1.ClearBotCommandsRes{}, nil
}
func (c *chatRemote) GetBotInfo(_ context.Context, _ chat1.GetBotInfoArg) (chat1.GetBotInfoRes, error) {
	return chat1.GetBotInfoRes{}, nil
}
func (c *chatRemote) GetDefaultTeamChannels(_ context.Context, _ keybase1.TeamID) (chat1.GetDefaultTeamChannelsRes, error) {
	return chat1.GetDefaultTeamChannelsRes{}, nil
}
func (c *chatRemote) SetDefaultTeamChannels(_ context.Context, _ chat1.SetDefaultTeamChannelsArg) (chat1.SetDefaultTeamChannelsRes, error) {
	return chat1.SetDefaultTeamChannelsRes{}, nil
}
func (c *chatRemote) GetRecentJoins(_ context.Context, _ chat1.ConversationID) (chat1.GetRecentJoinsRes, error) {
	return chat1.GetRecentJoinsRes{}, nil
}
func (c *chatRemote) RefreshParticipantsRemote(_ context.Context, _ chat1.RefreshParticipantsRemoteArg) (chat1.RefreshParticipantsRemoteRes, error) {
	return chat1.RefreshParticipantsRemoteRes{}, nil
}
func (c *chatRemote) GetLastActiveAt(_ context.Context, _ chat1.GetLastActiveAtArg) (chat1.GetLastActiveAtRes, error) {
	return chat1.GetLastActiveAtRes{}, nil
}
func (c *chatRemote) GetResetConversations(_ context.Context) (chat1.GetResetConversationsRes, error) {
	return chat1.GetResetConversationsRes{}, nil
}

func (c *chatRemote) gregorState(uidHex string) gregor1.State {
	if c.gregor == nil {
		return gregor1.State{}
	}
	return c.gregor.State(uidHex)
}
