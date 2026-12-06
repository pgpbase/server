// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"testing"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

// asUser is a call context as scopeChatProtocol builds it for a connection
// authenticated as uid, for calling handlers directly.
func asUser(uid string) context.Context {
	return context.WithValue(context.Background(), connUIDKey{}, uid)
}

// startScopedTestServer serves protos the way the gregor port (and the
// optional -chat-addr port) does: serveGregor per connection, so every
// connection has its own identity and the session checks apply.
func startScopedTestServer(t *testing.T, broker *Broker, protos ...rpc.Protocol) string {
	t.Helper()
	cert, err := loadOrGenerateCert("", "", "chat-test")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveGregor(context.Background(), conn, broker, nil, protos, rpc.NewSimpleLogFactory(nil, nil))
		}
	}()
	return ln.Addr().String()
}

// syncAllAs authenticates the connection the way the daemon does (OnConnect's
// first call). Without a verifier the uid is trusted; with one, the session
// must be a token it maps to uid.
func syncAllAs(ctx context.Context, t *testing.T, cli *rpc.Client, uidHex string, session ...string) {
	t.Helper()
	arg := chat1.SyncAllArg{Uid: gregor1.UID(mustHex(uidHex))}
	if len(session) > 0 {
		arg.Session = gregor1.SessionToken(session[0])
	}
	if _, err := (chat1.RemoteClient{Cli: cli}).SyncAll(ctx, arg); err != nil {
		t.Fatalf("syncAll(%s): %v", uidHex, err)
	}
}

// withVerifier turns session verification on (as -api-url does) with a
// fixed token → uid table.
func withVerifier(t *testing.T, tokens map[string]string) {
	t.Helper()
	old := verifySession
	verifySession = func(tok string) (string, error) {
		if uid, ok := tokens[tok]; ok {
			return uid, nil
		}
		return "", errors.New("bad token")
	}
	t.Cleanup(func() { verifySession = old })
}

func uidOf(name string) string { return uidsFromTLFName(name)[0] }

// TestChatPortRequiresSession (lead #3): the chat-only port is served like
// the gregor port, so an unauthenticated peer can't list conversations and
// syncAll for another uid with a bad session is refused. InboxFor("") is
// empty.
func TestChatPortRequiresSession(t *testing.T) {
	withVerifier(t, map[string]string{"T-A": aliceUIDHex})
	store := NewStore()
	gs := NewGregorStore()
	for _, uid := range []string{aliceUIDHex, bobUIDHex} {
		_, convID := store.NewConversation(chat1.ConversationIDTriple{
			Tlfid: chat1.TLFID(mustHex(uid)), TopicType: chat1.TopicType_CHAT, TopicID: chat1.TopicID("t"),
		}, chat1.ConversationMembersType_IMPTEAMNATIVE)
		_, _ = store.Post(convID, chat1.MessageBoxed{ClientHeader: chat1.MessageClientHeader{Sender: mustHex(uid)}})
	}
	gs.Add(gregor1.Metadata{Uid_: mustHex(bobUIDHex), MsgID_: gregor1.MsgID("01"), Ctime_: 1}, gregor1.Item{Category_: "test.secret"})

	if convs, _ := store.InboxFor(""); len(convs) != 0 {
		t.Fatalf("InboxFor(\"\") = %d conversations, want none", len(convs))
	}

	h := newChatRemote(store)
	h.SetGregorStore(gs)
	addr := startScopedTestServer(t, NewBroker(), chat1.RemoteProtocol(h))
	cli, closer := dialTestClient(t, addr)
	defer closer()
	rc := chat1.RemoteClient{Cli: cli}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if res, err := rc.GetInboxRemote(ctx, chat1.GetInboxRemoteArg{}); err == nil {
		t.Fatalf("unauthenticated getInboxRemote = %+v, want an error", res)
	}
	if res, err := rc.SyncAll(ctx, chat1.SyncAllArg{Uid: mustHex(bobUIDHex), Session: "bogus"}); err == nil {
		t.Fatalf("syncAll(bob, bogus session) = %+v, want an error", res)
	}
	// alice's own token for bob's uid is refused too.
	if _, err := rc.SyncAll(ctx, chat1.SyncAllArg{Uid: mustHex(bobUIDHex), Session: "T-A"}); err == nil {
		t.Fatal("syncAll(bob, alice's session) succeeded")
	}
	// A real session gets alice's conversation only, and alice's state.
	res, err := rc.SyncAll(ctx, chat1.SyncAllArg{Uid: mustHex(aliceUIDHex), Session: "T-A"})
	if err != nil {
		t.Fatalf("syncAll(alice): %v", err)
	}
	if n := len(res.Chat.InboxRes.Incremental__.Convs); n != 1 {
		t.Fatalf("alice's syncAll inbox = %d conversations, want 1", n)
	}
	if st := res.Notification.State__; st == nil || len(st.Items_) != 0 {
		t.Fatalf("alice's syncAll got %d gregor items (bob's), want 0", len(st.Items_))
	}
}

// TestChatRemoteMembership (lead #4): per-conversation calls check that the
// connection's uid is a member; posting doesn't enroll the header's sender;
// conversation creation needs TLF/team membership and can't be captured by
// an outsider pre-creating the triple; retention pushes go to members only.
func TestChatRemoteMembership(t *testing.T) {
	carolUID, malloryUID := uidOf("carol"), uidOf("mallory")
	withVerifier(t, map[string]string{"T-A": aliceUIDHex, "T-M": malloryUID})
	store := NewStore()
	broker := NewBroker()
	broker.authRequired = true
	addr := startScopedTestServer(t, broker, chat1.RemoteProtocol(newChatRemoteWithBroker(store, broker)))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	aCli, aClose := dialTestClient(t, addr)
	defer aClose()
	syncAllAs(ctx, t, aCli, aliceUIDHex, "T-A")
	alice := chat1.RemoteClient{Cli: aCli}
	mCli, mClose := dialTestClient(t, addr)
	defer mClose()
	syncAllAs(ctx, t, mCli, malloryUID, "T-M")
	mallory := chat1.RemoteClient{Cli: mCli}
	uCli, uClose := dialTestClient(t, addr)
	defer uClose()
	anon := chat1.RemoteClient{Cli: uCli}

	triple := chat1.ConversationIDTriple{Tlfid: chat1.TLFID("alice-carol-tlf"), TopicType: chat1.TopicType_CHAT, TopicID: chat1.TopicID("topic")}
	newArg := func(tlfName string) chat1.NewConversationRemote2Arg {
		return chat1.NewConversationRemote2Arg{IdTriple: triple, MembersType: chat1.ConversationMembersType_IMPTEAMNATIVE,
			TLFMessage: chat1.MessageBoxed{ClientHeader: chat1.MessageClientHeader{TlfName: tlfName}}}
	}

	// An outsider can't create the conversation of a TLF it isn't in...
	if _, err := mallory.NewConversationRemote2(ctx, newArg("alice,carol")); err == nil {
		t.Fatal("mallory created a conversation for alice,carol")
	}
	// ...and one it pre-creates under the same triple naming itself isn't
	// the one the real members get.
	pre, err := mallory.NewConversationRemote2(ctx, newArg("alice,carol,mallory"))
	if err != nil {
		t.Fatalf("mallory's own conversation: %v", err)
	}
	created, err := alice.NewConversationRemote2(ctx, newArg("alice,carol"))
	if err != nil {
		t.Fatalf("alice NewConversationRemote2: %v", err)
	}
	convID := created.ConvID
	if convID.Eq(pre.ConvID) {
		t.Fatal("alice,carol reused mallory's pre-created conversation")
	}
	if _, err := alice.PostRemote(ctx, chat1.PostRemoteArg{ConversationID: convID, MessageBoxed: chat1.MessageBoxed{
		ClientHeader: chat1.MessageClientHeader{Sender: mustHex(aliceUIDHex), MessageType: chat1.MessageType_TEXT},
	}}); err != nil {
		t.Fatalf("alice postRemote: %v", err)
	}

	policy := chat1.NewRetentionPolicyWithRetain(chat1.RpRetain{})
	expire := chat1.NewRetentionPolicyWithExpire(chat1.RpExpire{Age: 1})
	for name, c := range map[string]chat1.RemoteClient{"mallory": mallory, "unauthenticated": anon} {
		if _, err := c.GetThreadRemote(ctx, chat1.GetThreadRemoteArg{ConversationID: convID}); err == nil {
			t.Errorf("%s: getThreadRemote succeeded", name)
		}
		if _, err := c.GetMessagesRemote(ctx, chat1.GetMessagesRemoteArg{ConversationID: convID, MessageIDs: []chat1.MessageID{1, 2}}); err == nil {
			t.Errorf("%s: getMessagesRemote succeeded", name)
		}
		if _, err := c.PostRemote(ctx, chat1.PostRemoteArg{ConversationID: convID, MessageBoxed: chat1.MessageBoxed{
			ClientHeader: chat1.MessageClientHeader{Sender: mustHex(malloryUID), MessageType: chat1.MessageType_TEXT},
		}}); err == nil {
			t.Errorf("%s: postRemote succeeded", name)
		}
		if _, err := c.SetConvRetention(ctx, chat1.SetConvRetentionArg{ConvID: convID, Policy: expire}); err == nil {
			t.Errorf("%s: setConvRetention succeeded", name)
		}
		if _, err := c.SetConvMinWriterRole(ctx, chat1.SetConvMinWriterRoleArg{ConvID: convID, Role: keybase1.TeamRole_ADMIN}); err == nil {
			t.Errorf("%s: setConvMinWriterRole succeeded", name)
		}
		if _, err := c.MarkAsRead(ctx, chat1.MarkAsReadArg{ConversationID: convID, MsgID: 1}); err == nil {
			t.Errorf("%s: markAsRead succeeded", name)
		}
		if _, err := c.GetInboxVersion(ctx, mustHex(aliceUIDHex)); err == nil {
			t.Errorf("%s: getInboxVersion(alice) succeeded", name)
		}
		if res, err := c.GetInboxRemote(ctx, chat1.GetInboxRemoteArg{}); err == nil && res.Inbox.Full__ != nil {
			for _, conv := range res.Inbox.Full__.Conversations {
				if conv.Metadata.ConversationID.Eq(convID) {
					t.Errorf("%s: inbox lists alice,carol's conversation", name)
				}
			}
		}
	}
	if slices.Contains(store.ConvMembers(convID), malloryUID) {
		t.Fatal("mallory enrolled in alice,carol's conversation")
	}
	if store.GetConvMinWriterRole(convID) != keybase1.TeamRole_NONE || store.GetConvRetentionPolicy(convID).Typ__ == chat1.RetentionPolicyType_EXPIRE {
		t.Fatal("non-member changed the conversation's settings")
	}
	// A member can.
	if _, err := alice.GetThreadRemote(ctx, chat1.GetThreadRemoteArg{ConversationID: convID}); err != nil {
		t.Fatalf("alice getThreadRemote: %v", err)
	}

	// Explicit team: only registered members create channels or set team
	// retention.
	store.RegisterExplicitTeam(testTeamIDHex, testTeamName, []string{aliceUIDHex, bobUIDHex})
	teamTriple := chat1.ConversationIDTriple{Tlfid: chat1.TLFID(mustHex(testTeamIDHex)), TopicType: chat1.TopicType_CHAT, TopicID: chat1.TopicID("general")}
	teamArg := chat1.NewConversationRemote2Arg{IdTriple: teamTriple, MembersType: chat1.ConversationMembersType_TEAM,
		TLFMessage: chat1.MessageBoxed{ClientHeader: chat1.MessageClientHeader{TlfName: testTeamName}}}
	if _, err := mallory.NewConversationRemote2(ctx, teamArg); err == nil {
		t.Fatal("mallory created a channel of a team she isn't in")
	}
	if _, err := alice.NewConversationRemote2(ctx, teamArg); err != nil {
		t.Fatalf("alice team channel: %v", err)
	}
	if _, err := mallory.SetTeamRetention(ctx, chat1.SetTeamRetentionArg{TeamID: keybase1.TeamID(testTeamIDHex), Policy: policy}); err == nil {
		t.Fatal("mallory set the team's retention")
	}
	if _, err := alice.SetTeamRetention(ctx, chat1.SetTeamRetentionArg{TeamID: keybase1.TeamID(testTeamIDHex), Policy: policy}); err != nil {
		t.Fatalf("alice setTeamRetention: %v", err)
	}

	// Retention pushes reach the conversation's members, not everyone.
	carolSink := &pushSink{got: make(chan gregor1.Message, 4)}
	broker.SetUID(broker.Register(gregor1.OutgoingClient{Cli: nullClient(t, carolSink)}), carolUID)
	bobSink := &pushSink{got: make(chan gregor1.Message, 4)}
	broker.SetUID(broker.Register(gregor1.OutgoingClient{Cli: nullClient(t, bobSink)}), bobUIDHex)
	if _, err := alice.SetConvRetention(ctx, chat1.SetConvRetentionArg{ConvID: convID, Policy: policy}); err != nil {
		t.Fatalf("alice setConvRetention: %v", err)
	}
	select {
	case m := <-carolSink.got:
		if m.Oobm_ == nil || m.Oobm_.System_ != "chat.convretention" {
			t.Fatalf("carol got %+v, want chat.convretention", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("carol (member) got no chat.convretention push")
	}
	select {
	case m := <-bobSink.got:
		t.Fatalf("bob (not a member) got a push: %+v", m)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestGregorIncomingBoundToConnection (lead #5): gregor.1.incoming state
// calls need an authenticated connection and act only on its own uid; both
// identity paths (authenticateSessionToken, syncAll) set the same identity.
func TestGregorIncomingBoundToConnection(t *testing.T) {
	withVerifier(t, map[string]string{"T-A": aliceUIDHex, "T-B": bobUIDHex})
	gs := NewGregorStore()
	bob := gregor1.UID(mustHex(bobUIDHex))
	alice := gregor1.UID(mustHex(aliceUIDHex))
	gs.Add(gregor1.Metadata{Uid_: bob, MsgID_: gregor1.MsgID{0x01}, Ctime_: 1}, gregor1.Item{Category_: "test.secret"})
	store := NewStore()
	addr := startScopedTestServer(t, NewBroker(),
		gregor1.IncomingProtocol(gregorIncoming{store: gs}),
		chat1.RemoteProtocol(newChatRemote(store)))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	create := func(uid gregor1.UID, id byte) gregor1.Message {
		return gregor1.Message{Ibm_: &gregor1.InBandMessage{StateUpdate_: &gregor1.StateUpdateMessage{
			Md_:       gregor1.Metadata{Uid_: uid, MsgID_: gregor1.MsgID{id}, Ctime_: 2},
			Creation_: &gregor1.Item{Category_: "test.injected"},
		}}}
	}
	dismiss := gregor1.Message{Ibm_: &gregor1.InBandMessage{StateUpdate_: &gregor1.StateUpdateMessage{
		Md_:        gregor1.Metadata{Uid_: bob, MsgID_: gregor1.MsgID{0x03}, Ctime_: 3},
		Dismissal_: &gregor1.Dismissal{MsgIDs_: []gregor1.MsgID{{0x01}}},
	}}}
	attack := func(stage string, in gregor1.IncomingClient) {
		t.Helper()
		if st, err := in.State(ctx, gregor1.StateArg{Uid: bob}); err == nil {
			t.Errorf("%s: State(bob) = %d items, want an error", stage, len(st.Items_))
		}
		if _, err := in.StateByCategoryPrefix(ctx, gregor1.StateByCategoryPrefixArg{Uid: bob, CategoryPrefix: "test"}); err == nil {
			t.Errorf("%s: StateByCategoryPrefix(bob) succeeded", stage)
		}
		if _, err := in.Sync(ctx, gregor1.SyncArg{Uid: bob}); err == nil {
			t.Errorf("%s: Sync(bob) succeeded", stage)
		}
		if err := in.ConsumeMessage(ctx, create(bob, 0x02)); err == nil {
			t.Errorf("%s: ConsumeMessage(create for bob) succeeded", stage)
		}
		if err := in.ConsumeMessageMulti(ctx, gregor1.ConsumeMessageMultiArg{Msg: create(bob, 0x04), Uids: []gregor1.UID{bob}}); err == nil {
			t.Errorf("%s: ConsumeMessageMulti(create for bob) succeeded", stage)
		}
		if err := in.ConsumeMessage(ctx, dismiss); err == nil {
			t.Errorf("%s: ConsumeMessage(dismiss bob's item) succeeded", stage)
		}
		if items := gs.State(bobUIDHex).Items_; len(items) != 1 || items[0].Item_.Category_ != "test.secret" {
			t.Fatalf("%s: bob's gregor state changed: %+v", stage, items)
		}
	}

	cli, closer := dialTestClient(t, addr)
	defer closer()
	in := gregor1.IncomingClient{Cli: cli}
	if _, err := in.Ping(ctx); err != nil {
		t.Fatalf("unauthenticated ping: %v", err)
	}
	attack("unauthenticated", in)
	if _, err := in.State(ctx, gregor1.StateArg{Uid: alice}); err == nil {
		t.Error("unauthenticated State(alice) succeeded")
	}
	if _, err := (gregor1.AuthClient{Cli: cli}).AuthenticateSessionToken(ctx, "not-a-session"); err == nil {
		t.Fatal("bad session token accepted")
	}

	// Authenticated as alice through gregor.1.auth: still not bob's.
	if _, err := (gregor1.AuthClient{Cli: cli}).AuthenticateSessionToken(ctx, "T-A"); err != nil {
		t.Fatalf("authenticateSessionToken(alice): %v", err)
	}
	attack("alice via authenticateSessionToken", in)
	if err := in.ConsumeMessage(ctx, create(alice, 0x05)); err != nil {
		t.Fatalf("alice's own ConsumeMessage: %v", err)
	}
	if st, err := in.State(ctx, gregor1.StateArg{Uid: alice}); err != nil || len(st.Items_) != 1 {
		t.Fatalf("alice's own State = %+v, %v; want her 1 item", st, err)
	}
	// The same identity serves chat.1.remote, without a syncAll.
	if _, err := (chat1.RemoteClient{Cli: cli}).GetInboxVersion(ctx, alice); err != nil {
		t.Fatalf("chat call after authenticateSessionToken: %v", err)
	}

	// The other path: a connection authenticated by syncAll as alice is
	// alice for gregor.1.incoming too, and still not bob.
	cli2, closer2 := dialTestClient(t, addr)
	defer closer2()
	syncAllAs(ctx, t, cli2, aliceUIDHex, "T-A")
	in2 := gregor1.IncomingClient{Cli: cli2}
	attack("alice via syncAll", in2)
	if _, err := in2.State(ctx, gregor1.StateArg{Uid: alice}); err != nil {
		t.Fatalf("State(alice) after syncAll: %v", err)
	}
}

// TestSessionTokenFailsClosed: without -api-url a token that isn't a NIST no
// longer maps to the seeded user alice.
func TestSessionTokenFailsClosed(t *testing.T) {
	old := verifySession
	verifySession = nil
	t.Cleanup(func() { verifySession = old })
	if uid, ok := identifyFromSessionToken("fake-session-token"); ok || uid != "" {
		t.Fatalf("identifyFromSessionToken(non-NIST) = %q, %v; want no identity", uid, ok)
	}
	ident := newConnIdentity(nil)
	if _, err := (gregorAuth{ident: ident}).AuthenticateSessionToken(context.Background(), "fake-session-token"); err == nil {
		t.Fatal("non-NIST session accepted")
	}
	if ident.UID() != "" {
		t.Fatalf("connection identity set to %q", ident.UID())
	}
}
