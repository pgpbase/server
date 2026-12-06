// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package main is the entrypoint for the Keybase chat server emulator.
//
// Two TLS listeners, each speaking framed-msgpack-RPC:
//
//	-gregor-addr  serves gregor.1.auth + gregor.1.incoming + chat.1.remote
//	-chat-addr    optional (off by default): a chat-only port, gregor.1.auth +
//	              chat.1.remote, with the same session checks
//
// Together these cover the server-facing surface for chat. Notifications
// (server → client push via gregor.1.outgoing.broadcastMessage) are not
// emitted by the emulator — registerForUpdates-style subscriptions are
// stored but never fire. Clients that poll (SyncAll, GetInboxRemote) still
// see new messages.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
	"github.com/pgpbase/server/internal/blobstore"
	"github.com/pgpbase/server/internal/loopback"
	"github.com/pgpbase/server/internal/userkeys"
)

type config struct {
	gregorAddr      string
	chatAddr        string
	attachmentsAddr string
	attachmentsURL  string
	certPath        string
	keyPath         string
	stateDir        string
	apiURL          string
	apiCA           string
	blobStore       string
	noTLS           bool
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.gregorAddr, "gregor-addr", ":9911",
		"listen address for the gregor service (gregor.1.auth + gregor.1.incoming + chat.1.remote)")
	flag.StringVar(&c.chatAddr, "chat-addr", "",
		"listen address for an extra chat-only port (chat.1.remote + gregor.1.auth), with the same session verification and per-user scoping as the gregor port. Empty (default) = off. Real upstream daemons dial chat.remote on the gregor connection (per service/gregor.go), so it is only useful for tests that want an isolated chat-only endpoint.")
	flag.StringVar(&c.attachmentsAddr, "attachments-addr", ":9913",
		"plain-HTTP listen address for the S3-shaped attachment store")
	flag.StringVar(&c.attachmentsURL, "attachments-url", "",
		"base URL clients should use for attachment PUT/GET (default: http://<host of attachments-addr>)")
	flag.StringVar(&c.certPath, "cert", "", "TLS certificate (PEM). Self-signed in memory if unset.")
	flag.StringVar(&c.keyPath, "key", "", "TLS private key (PEM). Required iff -cert is set.")
	flag.StringVar(&c.stateDir, "state-dir", "",
		"directory for JSON state snapshots (chat.json, attachments.json). Empty = no persistence.")
	flag.StringVar(&c.apiURL, "api-url", "",
		"api base URL. When set, gregor connections must present a session (NIST) that verifies against the user's keys from user/lookup before they see any conversation. Empty = trust the uid the client names.")
	flag.StringVar(&c.apiCA, "api-ca", "", "root CA PEM for an https -api-url with a private CA")
	flag.StringVar(&c.blobStore, "blob-store", "",
		"where attachments go: memory (default; inside attachments.json), fs (<state-dir>/blobs), fs:<dir>, or s3://bucket[/prefix] "+
			"(S3_ENDPOINT, S3_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY). Objects go under chat/ in it. "+
			"An existing attachments.json's contents are moved into it on start.")
	flag.BoolVar(&c.noTLS, "no-tls", false,
		"listen with plain TCP on the gregor/chat ports. Required when the daemon connects via fmprpc:// (devel mode).")
	flag.Parse()
	if c.attachmentsURL == "" {
		c.attachmentsURL = "http://localhost" + c.attachmentsAddr
	}
	return c
}

func main() {
	cfg := parseFlags()
	if cfg.apiCA != "" {
		if err := userkeys.TrustCA(cfg.apiCA); err != nil {
			log.Fatalf("chat: -api-ca: %v", err)
		}
	}
	if cfg.apiURL != "" {
		verifySession = sessionVerifier(cfg.apiURL)
	} else {
		log.Printf("chat: no -api-url, so gregor sessions are not verified")
	}
	if (cfg.certPath == "") != (cfg.keyPath == "") {
		fmt.Fprintln(os.Stderr, "chat: -cert and -key must be set together")
		os.Exit(2)
	}
	var tlsCfg *tls.Config
	if !cfg.noTLS {
		cert, err := loadOrGenerateCert(cfg.certPath, cfg.keyPath, "chat")
		if err != nil {
			log.Fatalf("chat: cert: %v", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	store := NewStore()
	broker := NewBroker()
	broker.authRequired = verifySession != nil
	blobs, err := blobstore.Open(cfg.blobStore, blobstore.DefaultDir(cfg.stateDir))
	if err != nil {
		log.Fatalf("chat: -blob-store: %v", err)
	}
	blobs = blobstore.WithPrefix(blobs, "chat")
	if blobs != nil {
		log.Printf("chat: attachments in %s", blobs)
	}
	attachments := NewAttachmentStoreWithBlobs(blobs)
	gregorStore := NewGregorStore()

	startPersistence(cfg.stateDir, 30*time.Second, map[string]snapshotter{
		"chat.json":        store,
		"attachments.json": attachments,
		"gregor.json":      gregorStore,
	})

	chatHandler := newChatRemoteWithBroker(store, broker)
	chatHandler.SetAttachmentsURL(cfg.attachmentsURL)
	chatHandler.SetGregorStore(gregorStore)

	// authProto isn't pre-built — each gregor connection gets its own with a
	// closure tying the auth result to that connection's broker subscriber ID.
	// See serveGregor below.
	incomingProto := gregor1.IncomingProtocol(gregorIncoming{store: gregorStore})
	chatProto := chat1.RemoteProtocol(chatHandler)

	logFactory := rpc.NewSimpleLogFactory(nil, nil)
	ctx := context.Background()

	errs := make(chan error, 3)
	go func() {
		// The upstream daemon dials gregor and uses the SAME RPC connection
		// for chat.1.remote (see go/service/gregor.go:339 — chatCli wraps the
		// gregor RPC client). So we register chat.1.remote on the gregor
		// connection in addition to gregor.auth + gregor.incoming.
		errs <- runGregorListener(ctx, cfg.gregorAddr, tlsCfg, logFactory, broker, store, incomingProto, chatProto)
	}()
	if cfg.chatAddr != "" {
		go func() {
			// Optional chat-only listener for isolated tests. Real daemons
			// don't use it. Served like the gregor port (per-connection
			// identity, session check, uid scoping), minus gregor.1.incoming.
			errs <- runGregorListener(ctx, cfg.chatAddr, tlsCfg, logFactory, broker, store, chatProto)
		}()
	}
	go func() {
		log.Printf("chat/attachments: listening on http://%s — S3-shaped object store (+ /__emulator/* admin)", cfg.attachmentsAddr)
		// One mux: /__emulator/* admin endpoints take precedence; everything
		// else falls through to the S3-shaped attachment handler.
		adminMux := emulatorAdminHandler(broker, store, gregorStore)
		root := http.NewServeMux()
		root.Handle("/__emulator/", loopback.Only(http.StripPrefix("/__emulator", adminMux)))
		root.Handle("/", attachments)
		errs <- http.ListenAndServe(cfg.attachmentsAddr, root)
	}()
	log.Fatalf("chat: listener exited: %v", <-errs)
}

// listen returns a TCP or TLS listener depending on whether tlsCfg is nil.
// scheme is "tcp" or "tls" for logging. Centralized so every listener path in
// this binary handles -no-tls the same way.
func listen(addr string, tlsCfg *tls.Config) (net.Listener, string, error) {
	if tlsCfg == nil {
		ln, err := net.Listen("tcp", addr)
		return ln, "tcp", err
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	return ln, "tls", err
}

// runGregorListener serves the gregor port (and the optional chat-only
// port): each connection gets one identity record shared by its
// gregor.1.auth, chat.1.remote and gregor.1.incoming handlers; recording a
// uid also calls broker.SetUID, so the broker can scope chat.activity
// broadcasts by membership.
func runGregorListener(ctx context.Context, addr string, tlsCfg *tls.Config, lf rpc.LogFactory, broker *Broker, store *Store, extraProtos ...rpc.Protocol) error {
	ln, scheme, err := listen(addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("gregor: listen %s: %w", addr, err)
	}
	defer ln.Close()
	names := []string{gregor1.AuthProtocol(nil).Name}
	for _, p := range extraProtos {
		names = append(names, p.Name)
	}
	log.Printf("chat/gregor: listening on %s://%s — %v", scheme, addr, names)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("gregor: accept: %w", err)
		}
		go serveGregor(ctx, conn, broker, store, extraProtos, lf)
	}
}

func serveGregor(_ context.Context, conn net.Conn, broker *Broker, store *Store, extraProtos []rpc.Protocol, lf rpc.LogFactory) {
	log.Printf("chat/gregor: new connection from %s", conn.RemoteAddr())
	xp := rpc.NewTransport(conn, lf, nil, nil, rpc.DefaultMaxFrameLength)
	srv := rpc.NewServer(xp, nil)
	outClient := gregor1.OutgoingClient{Cli: rpc.NewClient(xp, nil, nil)}
	subID := broker.Register(outClient)
	defer broker.Unregister(subID)
	// One identity per connection, shared by every protocol on it.
	ident := newConnIdentity(func(uid string) { broker.SetUID(subID, uid) })
	if err := srv.Register(gregor1.AuthProtocol(gregorAuth{ident: ident})); err != nil {
		log.Printf("gregor/register auth: %v", err)
		_ = conn.Close()
		return
	}
	for _, p := range extraProtos {
		switch p.Name {
		case chat1.RemoteProtocol(nil).Name:
			p = scopeChatProtocol(p, ident)
		case gregor1.IncomingProtocol(nil).Name:
			p = scopeIncomingProtocol(p, ident)
		}
		if err := srv.Register(p); err != nil {
			log.Printf("gregor/register %s: %v", p.Name, err)
			_ = conn.Close()
			return
		}
	}
	<-srv.Run()
	if err := srv.Err(); err != nil {
		log.Printf("chat/gregor: connection from %s closed: %v", conn.RemoteAddr(), err)
	}
}
