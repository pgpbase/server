// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package main is the entrypoint for the minimal api.keybase.io REST emulator.
//
// Implements the auth subset (login, getsalt, new_session, me, user/lookup,
// sig/multi, merkle/path, key/multi) — enough to bring an unmodified Keybase
// daemon past startup so it can talk to the KBFS emulator from Phase 2.
//
// Endpoint URL format mirrors the upstream client (go/libkb/constants.go):
//
//	<server_uri>/_/api/1.0/<endpoint>.json
//
// In devel mode (DevelServerURI = http://localhost:3000) the client speaks
// plain HTTP, which is what this emulator defaults to. For staging/production
// mode the client requires TLS — supply -cert and -key.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pgpbase/server/internal/loopback"
)

const apiURIPathPrefix = "/_/api/1.0"

type config struct {
	addr         string
	certPath     string
	keyPath      string
	stateDir     string
	chatAdminURL string
	sourceURL    string
	merkleSeed   string
	instance     instanceConfig
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.addr, "addr", ":3000",
		"listen address (default :3000 matches upstream DevelServerURI)")
	flag.StringVar(&c.certPath, "cert", "",
		"TLS certificate (PEM); if empty, the server speaks plain HTTP")
	flag.StringVar(&c.keyPath, "key", "",
		"TLS private key (PEM); required when -cert is set")
	flag.StringVar(&c.stateDir, "state-dir", "",
		"directory for JSON state snapshots (teams.json). Empty = no persistence.")
	flag.StringVar(&c.chatAdminURL, "chat-admin-url", "",
		"base URL of the chat server admin surface (e.g. http://localhost:19913/__emulator). "+
			"When non-empty, sig/multi pushes explicit-team memberships to "+
			"<url>/explicit_team so chat server broadcasts reach every team member.")
	flag.StringVar(&c.sourceURL, "source-url", "https://github.com/pgpbase/server",
		"where users can get this server's source code, served at /source (AGPL-3.0 section 13: "+
			"if you run a modified version, point this at your modified source)")
	flag.StringVar(&c.merkleSeed, "merkle-seed-file", "",
		"file holding this server's merkle signing key seed (64 hex chars); created with a random seed if missing. "+
			"Empty = the built-in development key, which anyone can sign with: tests and local use only.")
	c.instance.register()
	flag.Parse()
	return c
}

func main() {
	cfg := parseFlags()
	if (cfg.certPath == "") != (cfg.keyPath == "") {
		fmt.Fprintln(os.Stderr, "api: -cert and -key must be set together")
		os.Exit(2)
	}

	if cfg.merkleSeed != "" {
		created, err := loadMerkleSeed(cfg.merkleSeed)
		if err != nil {
			log.Fatalf("api: -merkle-seed-file: %v", err)
		}
		if created {
			log.Printf("api: created a new merkle signing key in %s", cfg.merkleSeed)
		}
	} else {
		log.Printf("api: WARNING: signing merkle roots with the built-in development key; set -merkle-seed-file for anything but local testing")
	}
	log.Printf("api: merkle signing KID %s", MerkleKIDHex())

	store := NewUserStore()
	activeUsers.Store(store)
	store.Seed()
	sessions := NewSessions()
	teams := NewTeamStore()
	teams.Seed()
	kex := NewKexStore()
	merkle := NewMerkleSigner(store)
	activeMerkle.Store(merkle)
	log.Printf("api: merkle signing KID = %s (add to KEYBASE_MERKLE_KIDS)", merkle.KID())
	sigchain := NewSigchainStore()
	activeSigchain.Store(sigchain)
	merkle.SetSigchain(sigchain)
	ek := NewEKStore()
	stellar := NewStellarStore()

	// Stores that persist across restarts. merkle.json carries the signed
	// root history + per-seqno leaf snapshots so daemons that cached a prior
	// root don't see "Server rolled back Merkle tree" after a bounce.
	startPersistence(cfg.stateDir, 30*time.Second, map[string]snapshotter{
		"teams.json":     teams,
		"users.json":     store,
		"sigchain.json":  sigchain,
		"merkle.json":    merkle,
		"ek.json":        ek,
		"stellar.json":   stellar,
		"favorites.json": favorites,
	})

	// AFTER restore: stamp the demo users with exactly one device each. Placed
	// here (not before restore) so persisted state can't clobber it, and it
	// replaces any stale/duplicate persisted demo devices.
	store.SeedDemoDevices()

	// Issue the boot/checkpoint merkle root at seqno=1 if (and only if) no
	// merkle history was restored from disk. After a restart with a populated
	// merkle.json, seqno is already > 0 and the history is intact — bumping
	// here would advance the clock unnecessarily and emit a no-op envelope.
	//
	// On a fresh install (no merkle.json), this seeds seqno=1 covering every
	// user + team chain tail that exists after Seed/Restore. Subsequent leaf
	// mutations (sig/multi, signup) call merkle.RecordMutation to advance.
	if merkle.CurrentSeqno() == 1 && len(merkle.HistoryKeys()) == 0 {
		bootLeaf, err := merkle.LeafNodeForUsers()
		if err != nil {
			log.Fatalf("api: build initial merkle leaf: %v", err)
		}
		if _, err := merkle.RecordMutation(bootLeaf); err != nil {
			log.Fatalf("api: record initial merkle root: %v", err)
		}
		log.Printf("api: merkle bootstrapped at seqno=%d (fresh)", merkle.CurrentSeqno())
	} else {
		log.Printf("api: merkle restored at seqno=%d (%d historical roots cached)", merkle.CurrentSeqno(), len(merkle.HistoryKeys()))
	}

	chatPusher := NewChatPusher(cfg.chatAdminURL)
	log.Printf("api: chat-admin pusher %s", chatPusherDescription(chatPusher))

	mux := http.NewServeMux()
	mux.Handle(apiURIPathPrefix+"/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, apiURIPathPrefix+"/")
		endpoint = strings.TrimSuffix(endpoint, ".json")
		h, ok := handlers[endpoint]
		if !ok {
			log.Printf("unknown endpoint: %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound,
				statusErr(SCNotFound, "NOT_FOUND", "unknown endpoint: "+endpoint),
				nil)
			return
		}
		// Stash merkle + chatPusher in the request context. sig/multi pulls
		// merkle out to bump the seqno after accepting links, and the new
		// pusher out to forward explicit-team memberships to the
		// chat server's admin port.
		ctx := context.WithValue(r.Context(), merkleCtxKey{}, merkle)
		ctx = context.WithValue(ctx, chatPusherCtxKey{}, chatPusher)
		ctx = context.WithValue(ctx, ekCtxKey{}, ek)
		ctx = context.WithValue(ctx, sigchainCtxKey{}, sigchain)
		ctx = context.WithValue(ctx, stellarStoreCtxKey{}, stellar)
		ctx = context.WithValue(ctx, teamsCtxKey{}, teams)
		r = r.WithContext(ctx)
		h(w, r, store, sessions, teams, kex, merkle, sigchain)
	}))
	mux.Handle("/__emulator/", loopback.Only(http.StripPrefix("/__emulator", emulatorAdminMux(store, teams))))
	tlsAPIAddr := ""
	if cfg.certPath != "" {
		tlsAPIAddr = cfg.addr
	}
	instanceH, err := cfg.instance.instanceHandler(tlsAPIAddr)
	if err != nil {
		log.Fatalf("api: -instance-ca: %v", err)
	}
	if instanceH != nil {
		mux.Handle("/.well-known/keybase-instance.json", instanceH)
		log.Printf("api: serving /.well-known/keybase-instance.json (CA %s)", cfg.instance.caPath)
		if cfg.instance.httpAddr != "" {
			plain := http.NewServeMux()
			plain.Handle("/.well-known/keybase-instance.json", instanceH)
			go func() {
				log.Fatal(http.ListenAndServe(cfg.instance.httpAddr, plain))
			}()
			log.Printf("api: instance description also on http://%s", cfg.instance.httpAddr)
		}
	}
	mux.Handle("/source", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "This server runs pgpbase, licensed under the GNU AGPL v3 or later.\nSource code: %s\n", cfg.sourceURL)
	}))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("non-API path: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintln(w, "pgpbase api: only "+apiURIPathPrefix+"/* and /source are served")
	}))

	srv := &http.Server{Addr: cfg.addr, Handler: mux}
	if cfg.certPath != "" {
		log.Printf("api: listening with TLS on %s", cfg.addr)
		log.Fatal(srv.ListenAndServeTLS(cfg.certPath, cfg.keyPath))
	} else {
		log.Printf("api: listening on http://%s (devel mode)", cfg.addr)
		log.Fatal(srv.ListenAndServe())
	}
}
