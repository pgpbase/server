// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

func startTestServer(t *testing.T, protos ...rpc.Protocol) string {
	t.Helper()
	cert, err := loadOrGenerateCert("", "", "chat-test")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
				srv := rpc.NewServer(xp, nil)
				for _, p := range protos {
					_ = srv.Register(p)
				}
				_ = srv.Run()
			}()
		}
	}()
	return ln.Addr().String()
}

func dialTestClient(t *testing.T, addr string) (*rpc.Client, func()) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
	return rpc.NewClient(xp, nil, nil), func() { _ = conn.Close() }
}

// TestChatRoundTrip exercises the chat happy path over the real wire format:
// create a conversation, post a message into it, fetch the inbox, fetch the
// thread, and verify everything lines up.
func TestChatRoundTrip(t *testing.T) {
	store := NewStore()
	addr := startScopedTestServer(t, NewBroker(), chat1.RemoteProtocol(newChatRemote(store)))
	cli, closer := dialTestClient(t, addr)
	defer closer()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	syncAllAs(ctx, t, cli, aliceUIDHex)

	// 1. ServerNow — proves we can reach the chat protocol.
	var nowRes chat1.ServerNowRes
	if err := cli.Call(ctx, "chat.1.remote.serverNow", nil, &nowRes, 0); err != nil {
		t.Fatalf("serverNow: %v", err)
	}
	if nowRes.Now == 0 {
		t.Fatalf("serverNow returned zero time")
	}

	// 2. NewConversationRemote → fresh ConvID
	triple := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID([]byte("emulator-tlfid-1234567890")),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte("topic-1")),
	}
	newArg := [1]chat1.ConversationIDTriple{triple}
	var newRes chat1.NewConversationRemoteRes
	if err := cli.Call(ctx, "chat.1.remote.newConversationRemote", &newArg, &newRes, 0); err != nil {
		t.Fatalf("newConversationRemote: %v", err)
	}
	convID := newRes.ConvID
	if len(convID) == 0 {
		t.Fatalf("got empty ConvID")
	}

	// 3. PostRemote — store a boxed message.
	post := [1]chat1.PostRemoteArg{{
		ConversationID: convID,
		MessageBoxed: chat1.MessageBoxed{
			Version: chat1.MessageBoxedVersion_V1,
			ClientHeader: chat1.MessageClientHeader{
				Conv:        triple,
				TlfName:     "alice",
				MessageType: chat1.MessageType_TEXT,
			},
			HeaderCiphertext: chat1.SealedData{V: 1, E: []byte("encrypted-header")},
			BodyCiphertext:   chat1.EncryptedData{V: 1, E: []byte("encrypted-body-hello")},
		},
	}}
	var postRes chat1.PostRemoteRes
	if err := cli.Call(ctx, "chat.1.remote.postRemote", &post, &postRes, 0); err != nil {
		t.Fatalf("postRemote: %v", err)
	}
	if postRes.MsgHeader.MessageID != 1 {
		t.Fatalf("first message should be #1, got #%d", postRes.MsgHeader.MessageID)
	}

	// 4. GetInboxRemote — should see our new conv.
	getInbox := [1]chat1.GetInboxRemoteArg{{Vers: 0}}
	var inboxRes chat1.GetInboxRemoteRes
	if err := cli.Call(ctx, "chat.1.remote.getInboxRemote", &getInbox, &inboxRes, 0); err != nil {
		t.Fatalf("getInboxRemote: %v", err)
	}
	if inboxRes.Inbox.Rtype__ != chat1.InboxResType_FULL {
		t.Fatalf("inbox rtype = %v, want FULL", inboxRes.Inbox.Rtype__)
	}
	if inboxRes.Inbox.Full__ == nil || len(inboxRes.Inbox.Full__.Conversations) != 1 {
		t.Fatalf("expected 1 conversation in inbox, got %+v", inboxRes.Inbox.Full__)
	}

	// 5. GetThreadRemote — should return the message we posted.
	getThread := [1]chat1.GetThreadRemoteArg{{ConversationID: convID, Reason: chat1.GetThreadReason_GENERAL}}
	var threadRes chat1.GetThreadRemoteRes
	if err := cli.Call(ctx, "chat.1.remote.getThreadRemote", &getThread, &threadRes, 0); err != nil {
		t.Fatalf("getThreadRemote: %v", err)
	}
	if len(threadRes.Thread.Messages) != 1 {
		t.Fatalf("expected 1 message in thread, got %d", len(threadRes.Thread.Messages))
	}
	msg := threadRes.Thread.Messages[0]
	if string(msg.BodyCiphertext.E) != "encrypted-body-hello" {
		t.Fatalf("body mismatch: %q", string(msg.BodyCiphertext.E))
	}

	// 6. MarkAsRead
	mark := [1]chat1.MarkAsReadArg{{ConversationID: convID, MsgID: 1}}
	var markRes chat1.MarkAsReadRes
	if err := cli.Call(ctx, "chat.1.remote.markAsRead", &mark, &markRes, 0); err != nil {
		t.Fatalf("markAsRead: %v", err)
	}
}

// pushSink is a tiny gregor1.OutgoingInterface implementation that captures
// incoming broadcasts into a channel.
type pushSink struct {
	got chan gregor1.Message
}

func (s *pushSink) BroadcastMessage(_ context.Context, m gregor1.Message) error {
	select {
	case s.got <- m:
	default:
	}
	return nil
}

// TestPushNotification verifies the bidirectional path: a client connected
// to gregor receives a push notification when somebody (anybody) posts a
// message via the chat service. Proves that:
//
//  1. The broker correctly registers gregor-connected clients
//  2. PostRemote in the chat service triggers a broadcast
//  3. The broadcast reaches the connected client over the open gregor
//     transport via go-framed-msgpack-rpc's bidirectional channel
//
// Subscriber has no UID set, so the broker falls back to delivering even
// without a member match (per the "be generous during handshake" rule).
func TestPushNotification(t *testing.T) {
	store := NewStore()
	broker := NewBroker()

	gregorAddr := startTestServerWithBroker(t, broker,
		gregor1.AuthProtocol(gregorAuth{}),
		gregor1.IncomingProtocol(gregorIncoming{store: NewGregorStore()}),
	)
	chatAddr := startScopedTestServer(t, broker, chat1.RemoteProtocol(newChatRemoteWithBroker(store, broker)))

	// Client A connects to gregor and registers a handler for incoming
	// broadcastMessage calls (server → client direction).
	sink := &pushSink{got: make(chan gregor1.Message, 4)}
	gregorConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", gregorAddr,
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial gregor: %v", err)
	}
	defer gregorConn.Close()
	gregorXp := rpc.NewTransport(gregorConn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
	gregorSrv := rpc.NewServer(gregorXp, nil)
	if err := gregorSrv.Register(gregor1.OutgoingProtocol(sink)); err != nil {
		t.Fatalf("register outgoing: %v", err)
	}
	go func() { _ = gregorSrv.Run() }()

	// Wait briefly for the server-side accept to register the subscriber.
	time.Sleep(100 * time.Millisecond)

	// Client B connects to chat and posts a message.
	chatCli, chatCloser := dialTestClient(t, chatAddr)
	defer chatCloser()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	syncAllAs(ctx, t, chatCli, aliceUIDHex)

	triple := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID([]byte("push-test-tlf")),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte("push-test-topic")),
	}
	var newRes chat1.NewConversationRemoteRes
	if err := chatCli.Call(ctx, "chat.1.remote.newConversationRemote",
		&[1]chat1.ConversationIDTriple{triple}, &newRes, 0); err != nil {
		t.Fatalf("newConv: %v", err)
	}
	postArg := [1]chat1.PostRemoteArg{{
		ConversationID: newRes.ConvID,
		MessageBoxed: chat1.MessageBoxed{
			Version:      chat1.MessageBoxedVersion_V1,
			ClientHeader: chat1.MessageClientHeader{Conv: triple, MessageType: chat1.MessageType_TEXT, TlfName: "alice"},
		},
	}}
	var postRes chat1.PostRemoteRes
	if err := chatCli.Call(ctx, "chat.1.remote.postRemote", &postArg, &postRes, 0); err != nil {
		t.Fatalf("postRemote: %v", err)
	}

	// Verify the gregor subscriber received the push. chat.activity is
	// dispatched as an OOBM with System="chat.activity" — the upstream
	// daemon's PushHandler.HandleOobm switches on System() to find the
	// chat-specific handler.
	select {
	case msg := <-sink.got:
		if msg.Oobm_ == nil {
			t.Fatalf("got broadcast but missing OOBM: %+v", msg)
		}
		if sys := msg.Oobm_.System_.String(); sys != "chat.activity" {
			t.Fatalf("push system = %q, want chat.activity", sys)
		}
		if len(msg.Oobm_.Body_) == 0 {
			t.Fatalf("OOBM body is empty; expected msgpack-encoded NewMessagePayload")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for push notification after chat post")
	}
}

// TestPushScopingByMembership verifies the per-UID scoping rule:
// when conversation members are known (someone has posted with a Sender
// UID), only subscribers whose UID matches a member receive the broadcast.
// Subscribers whose UID is not a member of the conv do not.
func TestPushScopingByMembership(t *testing.T) {
	store := NewStore()
	broker := NewBroker()
	chatAddr := startScopedTestServer(t, broker, chat1.RemoteProtocol(newChatRemoteWithBroker(store, broker)))

	// Pre-seed a conv with one member ("uid-alice") so the broker has a
	// non-empty member list when the post fires.
	triple := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID([]byte("scope-test-tlf")),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte("scope-test-topic")),
	}
	_, convID := store.NewConversation(triple, chat1.ConversationMembersType_IMPTEAMNATIVE)
	_, _ = store.Post(convID, chat1.MessageBoxed{
		Version:      chat1.MessageBoxedVersion_V1,
		ClientHeader: chat1.MessageClientHeader{Sender: gregor1.UID("uid-alice")},
	})

	// Two subscribers: alice (member), bob (not member).
	aliceSink := &pushSink{got: make(chan gregor1.Message, 4)}
	aliceClient := gregor1.OutgoingClient{Cli: nullClient(t, aliceSink)}
	aliceID := broker.Register(aliceClient)
	// UID is hex-encoded everywhere in the emulator (gregor1.UID.String()
	// returns hex of the bytes). Match that here.
	broker.SetUID(aliceID, gregor1.UID("uid-alice").String())

	bobSink := &pushSink{got: make(chan gregor1.Message, 4)}
	bobClient := gregor1.OutgoingClient{Cli: nullClient(t, bobSink)}
	bobID := broker.Register(bobClient)
	broker.SetUID(bobID, gregor1.UID("uid-bob").String())

	// Now have alice post via the real wire (so the broadcast fires).
	cli, closer := dialTestClient(t, chatAddr)
	defer closer()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	syncAllAs(ctx, t, cli, gregor1.UID("uid-alice").String())
	postArg := [1]chat1.PostRemoteArg{{
		ConversationID: convID,
		MessageBoxed: chat1.MessageBoxed{
			Version:      chat1.MessageBoxedVersion_V1,
			ClientHeader: chat1.MessageClientHeader{Sender: gregor1.UID("uid-alice"), MessageType: chat1.MessageType_TEXT},
		},
	}}
	var postRes chat1.PostRemoteRes
	if err := cli.Call(ctx, "chat.1.remote.postRemote", &postArg, &postRes, 0); err != nil {
		t.Fatalf("postRemote: %v", err)
	}

	// alice should receive within 1s; bob should NOT receive (within 500ms grace).
	select {
	case <-aliceSink.got:
		// good
	case <-time.After(1 * time.Second):
		t.Fatalf("alice (member) did not receive push within 1s")
	}
	select {
	case msg := <-bobSink.got:
		t.Fatalf("bob (non-member) received push: %+v", msg)
	case <-time.After(500 * time.Millisecond):
		// good — scoping worked
	}
}

// nullClient returns an rpc.Client that loops back to a local OutgoingProtocol
// handler. Lets us test broker delivery without spinning up a real TLS
// listener for every subscriber.
func nullClient(t *testing.T, sink *pushSink) *rpc.Client {
	t.Helper()
	a, b := net.Pipe()
	logFactory := rpc.NewSimpleLogFactory(nil, nil)
	go func() {
		xp := rpc.NewTransport(b, logFactory, nil, nil, rpc.DefaultMaxFrameLength)
		srv := rpc.NewServer(xp, nil)
		_ = srv.Register(gregor1.OutgoingProtocol(sink))
		<-srv.Run()
		_ = a.Close()
		_ = b.Close()
	}()
	xp := rpc.NewTransport(a, logFactory, nil, nil, rpc.DefaultMaxFrameLength)
	return rpc.NewClient(xp, nil, nil)
}

// startTestServerWithBroker is a variant that wires up the broker for
// push notifications.
func startTestServerWithBroker(t *testing.T, broker *Broker, protos ...rpc.Protocol) string {
	t.Helper()
	cert, err := loadOrGenerateCert("", "", "chat-test")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
				srv := rpc.NewServer(xp, nil)
				for _, p := range protos {
					_ = srv.Register(p)
				}
				outClient := gregor1.OutgoingClient{Cli: rpc.NewClient(xp, nil, nil)}
				id := broker.Register(outClient)
				defer broker.Unregister(id)
				<-srv.Run()
			}()
		}
	}()
	return ln.Addr().String()
}

// TestAttachmentRoundTrip drives the full chat-attachment flow:
// 1. client calls chat.1.remote.getS3Params  → gets bucket + URL
// 2. client PUTs blob to the returned URL    → emulator's HTTP store accepts
// 3. client GETs from the same URL           → byte-identical bytes come back
func TestAttachmentRoundTrip(t *testing.T) {
	store := NewStore()
	attachments := NewAttachmentStore()
	// Start the attachment HTTP server on a random port and wire its URL
	// back into the chat handler.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen attachments: %v", err)
	}
	defer httpLn.Close()
	go func() {
		_ = http.Serve(httpLn, attachments)
	}()
	httpURL := "http://" + httpLn.Addr().String()
	chatHandler := newChatRemote(store)
	chatHandler.SetAttachmentsURL(httpURL)
	chatAddr := startScopedTestServer(t, NewBroker(), chat1.RemoteProtocol(chatHandler))

	cli, closer := dialTestClient(t, chatAddr)
	defer closer()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	syncAllAs(ctx, t, cli, aliceUIDHex)

	// 1. get S3 params
	getArg := [1]chat1.GetS3ParamsArg{{ConversationID: chat1.ConversationID([]byte("attach-conv-id")), TempCreds: false}}
	var params chat1.S3Params
	if err := cli.Call(ctx, "chat.1.remote.getS3Params", &getArg, &params, 0); err != nil {
		t.Fatalf("getS3Params: %v", err)
	}
	if params.RegionEndpoint == "" || params.Bucket == "" || params.ObjectKey == "" {
		t.Fatalf("expected RegionEndpoint+Bucket+ObjectKey, got %+v", params)
	}

	// 2. PUT blob to the returned URL
	uploadURL := params.RegionEndpoint + "/" + params.Bucket + "/" + params.ObjectKey
	body := []byte("hello, this is an attached cat picture (well, bytes thereof)")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bytesReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", uploadURL, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, want 200", resp.StatusCode)
	}

	// 3. GET it back
	getResp, err := http.Get(uploadURL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer getResp.Body.Close()
	got, _ := io.ReadAll(getResp.Body)
	if string(got) != string(body) {
		t.Fatalf("body mismatch: got %q, want %q", string(got), string(body))
	}

	// Bonus: confirm storage was reached via the chat handler's wire format
	if attachments.Count() != 1 {
		t.Fatalf("attachments count = %d, want 1", attachments.Count())
	}
}

// bytesReader is a minimal io.Reader over a byte slice.
func bytesReader(b []byte) io.Reader { return &byteSliceReader{b: b} }

type byteSliceReader struct {
	b   []byte
	off int
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}

// TestGregorRoundTrip exercises the gregor service over its wire format.
func TestGregorRoundTrip(t *testing.T) {
	addr := startTestServer(t,
		gregor1.AuthProtocol(gregorAuth{}),
		gregor1.IncomingProtocol(gregorIncoming{store: NewGregorStore()}),
	)
	cli, closer := dialTestClient(t, addr)
	defer closer()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// auth: a token that isn't a NIST is refused, even without -api-url
	// (it used to be mapped to alice).
	authArg := [1]gregor1.AuthenticateSessionTokenArg{{Session: "fake-session-token"}}
	var authRes gregor1.AuthResult
	if err := cli.Call(ctx, "gregor.1.auth.authenticateSessionToken", &authArg, &authRes, 0); err == nil {
		t.Fatalf("authenticateSessionToken(non-NIST) = %+v, want an error", authRes)
	}

	// ping
	var pingRes string
	if err := cli.Call(ctx, "gregor.1.incoming.ping", nil, &pingRes, 0); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if pingRes != "pong" {
		t.Fatalf("ping = %q, want pong", pingRes)
	}
}
