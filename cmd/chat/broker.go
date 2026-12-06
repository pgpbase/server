// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"log"
	"sync"
	"time"

	"github.com/keybase/go-codec/codec"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// subscriber is one gregor-connected client. UID is set later by the gregor
// auth handler (initially empty); the broker uses it to filter broadcasts so
// users only see notifications for conversations they're members of.
type subscriber struct {
	client gregor1.OutgoingClient
	uid    string
}

// Broker tracks gregor-connected clients and pushes notifications back to
// them. Each subscriber gets a UID (set after authenticateSessionToken) and
// the broker uses per-conversation member lists to filter chat.activity
// broadcasts so only members of a conversation are notified about it.
//
// Subscribers without a UID set yet (mid-handshake) receive every broadcast
// — better to over-deliver during a brief window than drop an event.
//
// The broker also keeps a per-UID delivery log (capped at recentCap) so the
// /__emulator/broker_state admin endpoint can answer "did UID X receive a
// notification for conv Y / msg N?" — used as the fast oracle in the
// integration test's push-verification step.
type Broker struct {
	mu          sync.RWMutex
	nextID      int
	subscribers map[int]*subscriber
	recent      map[string][]DeliveryRecord // uid → recent deliveries
	// authRequired skips subscribers that have not authenticated. Set when
	// sessions are verified (-api-url): there an empty uid means "has not
	// proven who it is", not "still mid-handshake".
	authRequired bool
}

// DeliveryRecord describes one chat.activity broadcast that was dispatched to
// a UID. Lightweight on purpose; the integration test only needs the
// (convID, msgID, ctime) tuple to assert delivery.
type DeliveryRecord struct {
	ConvID string `json:"conv_id"`
	MsgID  int    `json:"msg_id"`
	CTime  int64  `json:"ctime_unix"`
}

const recentCap = 128

func NewBroker() *Broker {
	return &Broker{
		subscribers: make(map[int]*subscriber),
		recent:      make(map[string][]DeliveryRecord),
	}
}

// RecentByUID returns a copy of the delivery records for the given UID, oldest
// first. Returns an empty slice if the UID has received nothing.
func (b *Broker) RecentByUID(uid string) []DeliveryRecord {
	b.mu.RLock()
	defer b.mu.RUnlock()
	in := b.recent[uid]
	out := make([]DeliveryRecord, len(in))
	copy(out, in)
	return out
}

// recordDelivery appends a record under the given UID, dropping the oldest
// entry once the log exceeds recentCap. Caller must hold b.mu.
func (b *Broker) recordDelivery(uid string, r DeliveryRecord) {
	rs := b.recent[uid]
	if len(rs) >= recentCap {
		rs = rs[1:]
	}
	b.recent[uid] = append(rs, r)
}

// Register adds an OutgoingClient and returns the subscriber ID. UID is
// initially empty; call SetUID with the returned ID once the gregor auth
// handshake completes.
func (b *Broker) Register(c gregor1.OutgoingClient) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	id := b.nextID
	b.subscribers[id] = &subscriber{client: c}
	log.Printf("broker: subscriber #%d registered (total=%d)", id, len(b.subscribers))
	return id
}

// SetUID associates a UID with a previously-registered subscriber. Called by
// the gregor auth handler after authenticateSessionToken returns the UID.
func (b *Broker) SetUID(id int, uid string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.subscribers[id]; ok {
		s.uid = uid
		log.Printf("broker: subscriber #%d → uid=%s", id, uid)
	}
}

func (b *Broker) Unregister(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.subscribers[id]; ok {
		delete(b.subscribers, id)
		log.Printf("broker: subscriber #%d removed (total=%d)", id, len(b.subscribers))
	}
}

// BroadcastChatActivity pushes a gregor message about new chat activity to
// subscribers who are members of the conversation. `members` is the set of
// UIDs allowed to receive this broadcast — typically derived from the
// chat store's per-conversation sender history. An empty `members` slice
// means "fall back to all subscribers" (e.g. during initial conv creation).
//
// The push is delivered as an OUT-OF-BAND message with System="chat.activity"
// and a msgpack-encoded chat1.NewMessagePayload as the body. The upstream
// daemon's chat PushHandler.Activity dispatches on the OOBM System value
// (see chat/push.go:1347, types.PushActivity); IBM-shaped activity is silently
// ignored.
// versFor gives each recipient's own inbox version (Store.PostAndVersions);
// the payload is encoded per recipient with it.
func (b *Broker) BroadcastChatActivity(convID chat1.ConversationID, msgID chat1.MessageID, boxed chat1.MessageBoxed, versFor func(uid string) chat1.InboxVers, members []string, maxMsgs []chat1.MessageSummary) {
	memberSet := make(map[string]bool, len(members))
	for _, m := range members {
		memberSet[m] = true
	}
	allowAll := len(memberSet) == 0

	rec := DeliveryRecord{
		ConvID: convID.String(),
		MsgID:  int(msgID),
		CTime:  time.Now().Unix(),
	}
	type delivery struct {
		client gregor1.OutgoingClient
		uidHex string
	}
	b.mu.Lock()
	targets := make([]delivery, 0, len(b.subscribers))
	for _, s := range b.subscribers {
		// Deliver if (a) we don't have a member list yet (early-conv case),
		// (b) the subscriber hasn't authenticated yet (UID unknown — be
		// generous), or (c) the subscriber's UID is in the member set.
		if s.uid == "" && b.authRequired {
			continue
		}
		if allowAll || s.uid == "" || memberSet[s.uid] {
			targets = append(targets, delivery{client: s.client, uidHex: s.uid})
			if allowAll && s.uid != "" {
				// allowAll path: record under each connected, authed subscriber.
				b.recordDelivery(s.uid, rec)
			}
		}
	}
	// When a member set was supplied, record one entry per member regardless
	// of whether that member's UID is connected — this is "the broker's intent
	// to notify," which is what /__emulator/broker_state surfaces.
	if !allowAll {
		for m := range memberSet {
			b.recordDelivery(m, rec)
		}
	}
	b.mu.Unlock()

	log.Printf("broker: chat.activity broadcast conv=%s msg=%d → %d/%d subscribers (members=%v)",
		convID.String(), msgID, len(targets), len(b.subscribers), members)
	for _, t := range targets {
		go func(d delivery) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			body, err := encodeNewMessagePayload(convID, boxed, versFor(d.uidHex), maxMsgs)
			if err != nil {
				log.Printf("broker: encode NewMessagePayload conv=%s msg=%d: %v", convID, msgID, err)
				return
			}
			uidBytes, _ := hex.DecodeString(d.uidHex)
			msg := gregor1.Message{
				Oobm_: &gregor1.OutOfBandMessage{
					Uid_:    gregor1.UID(uidBytes),
					System_: gregor1.System("chat.activity"),
					Body_:   gregor1.Body(body),
				},
			}
			if err := d.client.BroadcastMessage(ctx, msg); err != nil {
				log.Printf("broker: BroadcastMessage failed: %v", err)
			}
		}(t)
	}
}

// encodeNewMessagePayload msgpack-encodes a chat1.NewMessagePayload in the
// shape the upstream daemon expects (Action="newMessage"). The handle uses
// WriteExt:true to match push.go:530's decoder.
func encodeNewMessagePayload(convID chat1.ConversationID, boxed chat1.MessageBoxed, inboxVers chat1.InboxVers, maxMsgs []chat1.MessageSummary) ([]byte, error) {
	payload := chat1.NewMessagePayload{
		Action:    "newMessage",
		ConvID:    convID,
		Message:   boxed,
		InboxVers: inboxVers,
		TopicType: chat1.TopicType_CHAT,
		MaxMsgs:   maxMsgs,
	}
	var buf bytes.Buffer
	enc := codec.NewEncoder(&buf, &codec.MsgpackHandle{WriteExt: true})
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BroadcastTeamRetention pushes a chat.teamretention OOBM with the new
// SetTeamRetentionUpdate body so each subscribed daemon's PushHandler.
// SetTeamRetention (upstream chat/push.go:1164) invalidates the local
// inbox cache and refetches the conv with the new policy. Without this
// push, the daemon's CLI flow reads stale cached convs after every
// SetTeamRetention RPC and shows the OLD policy.
//
// Subscribers list is the same as BroadcastChatActivity: empty members
// → all authed subscribers (early-conv); non-empty → filtered to UIDs.
func (b *Broker) BroadcastTeamRetention(teamID keybase1.TeamID, policy chat1.RetentionPolicy, versFor func(uid string) chat1.InboxVers, members []string) {
	b.broadcastOOBM("chat.teamretention", func(uid string) ([]byte, error) {
		return encodeSetTeamRetentionUpdate(teamID, policy, versFor(uid))
	}, members)
}

// BroadcastConvRetention is the per-conv sibling of BroadcastTeamRetention,
// routed via the chat.convretention OOBM to PushHandler.SetConvRetention.
func (b *Broker) BroadcastConvRetention(convID chat1.ConversationID, policy chat1.RetentionPolicy, versFor func(uid string) chat1.InboxVers, members []string) {
	b.broadcastOOBM("chat.convretention", func(uid string) ([]byte, error) {
		return encodeSetConvRetentionUpdate(convID, policy, versFor(uid))
	}, members)
}

// broadcastOOBM is the shared dispatch path for system-typed OOBM pushes —
// extracted from BroadcastChatActivity's tail. memberSet/allowAll logic
// matches the activity path so subscribers who haven't authenticated yet
// still receive (chat server can't enforce membership on those).
func (b *Broker) broadcastOOBM(system string, encode func(uid string) ([]byte, error), members []string) {
	memberSet := make(map[string]bool, len(members))
	for _, m := range members {
		memberSet[m] = true
	}
	allowAll := len(memberSet) == 0
	type delivery struct {
		client gregor1.OutgoingClient
		uidHex string
	}
	b.mu.Lock()
	targets := make([]delivery, 0, len(b.subscribers))
	for _, s := range b.subscribers {
		if s.uid == "" && b.authRequired {
			continue
		}
		if allowAll || s.uid == "" || memberSet[s.uid] {
			targets = append(targets, delivery{client: s.client, uidHex: s.uid})
		}
	}
	b.mu.Unlock()
	log.Printf("broker: %s broadcast → %d/%d subscribers (members=%v)", system, len(targets), len(b.subscribers), members)
	for _, t := range targets {
		go func(d delivery) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			body, err := encode(d.uidHex)
			if err != nil {
				log.Printf("broker: encode %s: %v", system, err)
				return
			}
			uidBytes, _ := hex.DecodeString(d.uidHex)
			msg := gregor1.Message{
				Oobm_: &gregor1.OutOfBandMessage{
					Uid_:    gregor1.UID(uidBytes),
					System_: gregor1.System(system),
					Body_:   gregor1.Body(body),
				},
			}
			if err := d.client.BroadcastMessage(ctx, msg); err != nil {
				log.Printf("broker: BroadcastMessage(%s) failed: %v", system, err)
			}
		}(t)
	}
}

func encodeSetTeamRetentionUpdate(teamID keybase1.TeamID, policy chat1.RetentionPolicy, inboxVers chat1.InboxVers) ([]byte, error) {
	update := chat1.SetTeamRetentionUpdate{
		InboxVers: inboxVers,
		TeamID:    teamID,
		Policy:    policy,
	}
	var buf bytes.Buffer
	enc := codec.NewEncoder(&buf, &codec.MsgpackHandle{WriteExt: true})
	if err := enc.Encode(update); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeSetConvRetentionUpdate(convID chat1.ConversationID, policy chat1.RetentionPolicy, inboxVers chat1.InboxVers) ([]byte, error) {
	update := chat1.SetConvRetentionUpdate{
		InboxVers: inboxVers,
		ConvID:    convID,
		Policy:    policy,
	}
	var buf bytes.Buffer
	enc := codec.NewEncoder(&buf, &codec.MsgpackHandle{WriteExt: true})
	if err := enc.Encode(update); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SendInBand delivers an in-band gregor message to every connection
// authenticated as uidHex. Used for server-originated items (e.g.
// kbfs.favorites); the caller also stores the item so a daemon that is
// offline picks it up on its next Sync.
func (b *Broker) SendInBand(uidHex string, msg gregor1.Message) int {
	b.mu.RLock()
	var targets []gregor1.OutgoingClient
	for _, s := range b.subscribers {
		if s.uid == uidHex {
			targets = append(targets, s.client)
		}
	}
	b.mu.RUnlock()
	for _, c := range targets {
		go func(c gregor1.OutgoingClient) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := c.BroadcastMessage(ctx, msg); err != nil {
				log.Printf("broker: in-band BroadcastMessage uid=%s: %v", uidHex, err)
			}
		}(c)
	}
	return len(targets)
}
