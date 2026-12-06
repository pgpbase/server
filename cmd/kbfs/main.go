// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package main is the entrypoint for the KBFS server emulator.
//
// Two parallel TLS listeners, each speaking framed-msgpack-RPC:
//
//	-block-addr  serves keybase.1.block   (17 methods, see blockserver.go)
//	-md-addr     serves keybase.1.metadata (27 methods, see mdserver.go)
//
// The wire formats match the upstream client's bserver_remote.go and
// mdserver_remote.go: same protocol names, same generated arg/return types
// (imported from github.com/keybase/client/go/protocol/keybase1 via the
// go.mod replace directive).
//
// Both listeners share a single TLS certificate (the same cert is fine for
// "bserver.host:port" and "mdserver.host:port" in dev — for production the
// client expects distinct CN/SAN, which is out of scope for this emulator).
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"

	"github.com/pgpbase/server/internal/blobstore"
	"github.com/pgpbase/server/internal/loopback"
	"github.com/pgpbase/server/internal/userkeys"
)

type config struct {
	blockAddr string
	mdAddr    string
	adminAddr string
	apiURL    string
	apiCA     string
	certPath  string
	keyPath   string
	stateDir  string
	blobStore string
	noTLS     bool
	merkleInt time.Duration
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.blockAddr, "block-addr", ":7443",
		"listen address for the BlockServer (keybase.1.block)")
	flag.StringVar(&c.mdAddr, "md-addr", ":7444",
		"listen address for the MDServer (keybase.1.metadata)")
	flag.StringVar(&c.adminAddr, "admin-addr", "",
		"listen address for the plain-HTTP /__emulator/* admin surface (public-folder resolution for kbfs-public). Empty = disabled.")
	flag.StringVar(&c.certPath, "cert", "",
		"TLS certificate (PEM). If unset and -no-tls is false, a self-signed cert is generated in memory.")
	flag.StringVar(&c.keyPath, "key", "",
		"TLS private key (PEM). Required iff -cert is set.")
	flag.StringVar(&c.stateDir, "state-dir", "",
		"directory for JSON state snapshots (block.json, md.json). Empty = no persistence.")
	flag.StringVar(&c.apiURL, "api-url", "",
		"base URL of the api server (e.g. http://localhost:3000). When set, session auth also checks that the signing KID belongs to the claimed uid via user/lookup. Empty = signature + challenge only.")
	flag.StringVar(&c.apiCA, "api-ca", "",
		"root CA PEM for an https -api-url with a private CA (e.g. tls/ca.crt). Empty = system roots.")
	flag.StringVar(&c.blobStore, "blob-store", "",
		"where block contents go: memory (default; inside block.json), fs (<state-dir>/blobs), fs:<dir>, or s3://bucket[/prefix] "+
			"(S3_ENDPOINT, S3_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY). Blocks go under kbfs/ in it. "+
			"An existing block.json's contents are moved into it on start.")
	flag.DurationVar(&c.merkleInt, "merkle-interval", 10*time.Second,
		"how often KBFS merkle trees of changed folders are rebuilt and committed to the api's main merkle root (-api-url)")
	flag.BoolVar(&c.noTLS, "no-tls", false,
		"listen with plain TCP instead of TLS. Required when the daemon connects via fmprpc:// (devel mode).")
	flag.Parse()
	return c
}

func main() {
	cfg := parseFlags()
	if cfg.apiCA != "" {
		if err := userkeys.TrustCA(cfg.apiCA); err != nil {
			fmt.Fprintln(os.Stderr, "kbfs: -api-ca:", err)
			os.Exit(2)
		}
	}
	if (cfg.certPath == "") != (cfg.keyPath == "") {
		fmt.Fprintln(os.Stderr, "kbfs: -cert and -key must be set together")
		os.Exit(2)
	}

	var tlsCfg *tls.Config
	if !cfg.noTLS {
		cert, err := loadOrGenerateCert(cfg.certPath, cfg.keyPath, "kbfs")
		if err != nil {
			log.Fatalf("kbfs: cert: %v", err)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}

	blobs, err := blobstore.Open(cfg.blobStore, blobstore.DefaultDir(cfg.stateDir))
	if err != nil {
		log.Fatalf("kbfs: -blob-store: %v", err)
	}
	blobs = blobstore.WithPrefix(blobs, "kbfs")
	if blobs != nil {
		log.Printf("kbfs: block contents in %s", blobs)
	}
	blockStore := NewStoreWithBlobs(blobs)
	mdStore := NewMDStore()
	keyHalfStore := NewKeyHalfStore()
	publicStore := NewPublicStore()
	merkleTrees := newMerkleTrees(mdStore)

	startPersistence(cfg.stateDir, 30*time.Second, map[string]snapshotter{
		"block.json":     blockStore,
		"md.json":        mdStore,
		"keyhalves.json": keyHalfStore,
		"public.json":    publicStore,
		"merkle.json":    merkleTrees,
	})

	// Optional plain-HTTP /__emulator/* admin surface — public-folder
	// resolution consumed by kbfs-public. Off unless -admin-addr is set, so
	// the daemon-facing RPC listeners are unaffected by default.
	if cfg.adminAddr != "" {
		go func() {
			mux := http.NewServeMux()
			mux.Handle("/__emulator/", loopback.Only(http.StripPrefix("/__emulator", emulatorAdminHandler(publicStore))))
			log.Printf("kbfs/admin: listening on http://%s — /__emulator/public/*", cfg.adminAddr)
			if err := http.ListenAndServe(cfg.adminAddr, mux); err != nil {
				log.Printf("kbfs/admin: listener exited: %v", err)
			}
		}()
	}

	// Per-folder access checks (acl.go) need team roles from the api, so
	// they are on exactly when -api-url is set. Without it (dev, unit
	// tests) any authenticated connection may read and write any folder.
	var acl *folderACL
	var anon map[string]bool
	if cfg.apiURL != "" {
		teams, err := newAPITeamRoles(cfg.apiURL, cfg.apiCA)
		if err != nil {
			fmt.Fprintln(os.Stderr, "kbfs: -api-ca:", err)
			os.Exit(2)
		}
		acl = newFolderACL(mdStore, teams)
		anon = anonReadMethods
		api := apiMerkleClient{base: strings.TrimRight(cfg.apiURL, "/") + "/__emulator", client: teams.client}
		merkleTrees.commit = api.commit
		merkleTrees.teamKey = api.teamKey
		log.Printf("kbfs: per-folder access checks on (team roles from %s)", cfg.apiURL)
	} else {
		log.Printf("kbfs: no -api-url: per-folder access checks are OFF; any authenticated user may read and write any folder")
	}

	newBlockProto := func() rpc.Protocol {
		h := newBlockServerForConn(blockStore, cfg.apiURL, acl)
		return requireAuth(keybase1.BlockProtocol(h), h.auth, anon)
	}
	mdBroker := NewMDBroker()

	logFactory := rpc.NewSimpleLogFactory(nil, nil)
	ctx := context.Background()
	go merkleTrees.run(ctx, cfg.merkleInt)

	errs := make(chan error, 2)
	go func() {
		errs <- runListener(ctx, "block", cfg.blockAddr, tlsCfg, newBlockProto, logFactory)
	}()
	go func() {
		errs <- runMDListener(ctx, cfg.mdAddr, tlsCfg, mdStore, keyHalfStore, merkleTrees, mdBroker, cfg.apiURL, acl, anon, logFactory)
	}()
	log.Fatalf("kbfs: listener exited: %v", <-errs)
}

// runMDListener serves the metadata protocol with per-connection MetadataUpdate
// push: each connection gets an outgoing MetadataUpdate client registered with
// the broker, so PutMetadata can call back daemons that RegisterForUpdates.
// (Block serving uses the shared runListener/serve path.)
func runMDListener(_ context.Context, addr string, tlsCfg *tls.Config, mdStore *MDStore, keyHalfStore *KeyHalfStore, trees *merkleTrees, broker *MDBroker, apiURL string, acl *folderACL, anon map[string]bool, lf rpc.LogFactory) error {
	var ln net.Listener
	var err error
	scheme := "tls"
	if tlsCfg == nil {
		ln, err = net.Listen("tcp", addr)
		scheme = "tcp"
	} else {
		ln, err = tls.Listen("tcp", addr, tlsCfg)
	}
	if err != nil {
		return fmt.Errorf("md: listen %s: %w", addr, err)
	}
	defer ln.Close()
	log.Printf("kbfs/md: listening on %s://%s — keybase.1.metadata (+ MetadataUpdate push)", scheme, addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("md: accept: %w", err)
		}
		go serveMD(conn, mdStore, keyHalfStore, trees, broker, apiURL, acl, anon, lf)
	}
}

func serveMD(conn net.Conn, mdStore *MDStore, keyHalfStore *KeyHalfStore, trees *merkleTrees, broker *MDBroker, apiURL string, acl *folderACL, anon map[string]bool, lf rpc.LogFactory) {
	log.Printf("kbfs/md: new connection from %s", conn.RemoteAddr())
	xp := rpc.NewTransport(conn, lf, nil, nil, rpc.DefaultMaxFrameLength)
	srv := newRPCServer(xp, wrapMDError)
	// Build an outgoing MetadataUpdate client on the SAME transport
	// (go-framed-msgpack-rpc is bidirectional) and register it so PutMetadata
	// can push keybase.1.metadataUpdate.metadataUpdate back to this daemon.
	outClient := keybase1.MetadataUpdateClient{Cli: rpc.NewClient(xp, nil, nil)}
	subID := broker.Register(outClient)
	defer broker.Unregister(subID)
	handler := newMDServerWithBroker(mdStore, keyHalfStore, broker, subID)
	handler.auth = newAuthSession(kbfsmd.ServerTokenServer, kbfsmd.ServerTokenExpireIn, apiURL)
	handler.acl = acl
	handler.merkle = trees
	broker.SetReadCheck(subID, handler.checkRead)
	if err := srv.Register(requireAuth(keybase1.MetadataProtocol(handler), handler.auth, anon)); err != nil {
		log.Printf("md/register: %v", err)
		_ = conn.Close()
		return
	}
	// Block for the connection's lifetime so the subscriber stays registered.
	<-srv.Run()
	if err := srv.Err(); err != nil {
		log.Printf("kbfs/md: connection from %s closed: %v", conn.RemoteAddr(), err)
	}
}

// runListener serves one protocol, building a fresh handler per connection
// (handlers hold per-connection auth state).
func runListener(ctx context.Context, name, addr string, tlsCfg *tls.Config, newProto func() rpc.Protocol, lf rpc.LogFactory) error {
	var ln net.Listener
	var err error
	scheme := "tls"
	if tlsCfg == nil {
		ln, err = net.Listen("tcp", addr)
		scheme = "tcp"
	} else {
		ln, err = tls.Listen("tcp", addr, tlsCfg)
	}
	if err != nil {
		return fmt.Errorf("%s: listen %s: %w", name, addr, err)
	}
	defer ln.Close()
	proto := newProto()
	log.Printf("kbfs/%s: listening on %s://%s — %s (%d methods)", name, scheme, addr, proto.Name, len(proto.Methods))
	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("%s: accept: %w", name, err)
		}
		go serve(ctx, name, conn, newProto(), lf)
	}
}

// newRPCServer serves one daemon connection. rpc.Server.Register replaces
// each protocol's WrapError with the server's own, so the server-wide one
// must be wrapMDError or wrapBlockError: the daemon's error unwrappers
// (kbfsmd/kbfsblock.ServerErrorUnwrapper) decode only a keybase1.Status,
// and an error sent as a string fails to decode, which tears down its
// connection (libkbfs then reconnects and retries the put forever).
func newRPCServer(xp rpc.Transporter, wrap rpc.WrapErrorFunc) *rpc.Server {
	return rpc.NewServer(xp, wrap)
}

func serve(_ context.Context, name string, conn net.Conn, proto rpc.Protocol, lf rpc.LogFactory) {
	log.Printf("kbfs/%s: new connection from %s", name, conn.RemoteAddr())
	xp := rpc.NewTransport(conn, lf, nil, nil, rpc.DefaultMaxFrameLength)
	srv := newRPCServer(xp, wrapBlockError) // serve runs the block listener
	if err := srv.Register(proto); err != nil {
		log.Printf("%s/register: %v", name, err)
		_ = conn.Close()
		return
	}
	if err := srv.Run(); err != nil {
		log.Printf("kbfs/%s: connection from %s closed: %v", name, conn.RemoteAddr(), err)
	}
}
