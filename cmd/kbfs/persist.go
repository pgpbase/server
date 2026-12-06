// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// snapshotter knows how to dump and restore one store as JSON.
type snapshotter interface {
	Snapshot() ([]byte, error)
	Restore([]byte) error
}

// startPersistence wires snapshotter persistence to a state directory.
// On startup, each named file is loaded into its store (missing files are
// ignored). Every `interval` a fresh snapshot is written. On SIGINT/SIGTERM
// one final snapshot is written and the process exits cleanly.
//
// The mapping is keyed by filename: state-dir/block.json, state-dir/md.json.
func startPersistence(stateDir string, interval time.Duration, sources map[string]snapshotter) {
	if stateDir == "" {
		return
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		log.Fatalf("persist: cannot create %s: %v", stateDir, err)
	}

	for name, src := range sources {
		path := filepath.Join(stateDir, name)
		b, err := os.ReadFile(path)
		switch {
		case os.IsNotExist(err):
			log.Printf("persist: no %s found, starting empty", path)
		case err != nil:
			log.Printf("persist: read %s: %v (starting empty)", path, err)
		default:
			if err := src.Restore(b); err != nil {
				// Starting empty would overwrite the file at the next snapshot.
				log.Fatalf("persist: restore %s: %v (fix or move the file away to start empty)", path, err)
			} else {
				log.Printf("persist: restored %s (%d bytes)", path, len(b))
			}
		}
	}

	snapshot := func(reason string) {
		for name, src := range sources {
			path := filepath.Join(stateDir, name)
			b, err := src.Snapshot()
			if err != nil {
				log.Printf("persist: snapshot %s: %v", path, err)
				continue
			}
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, b, 0o600); err != nil {
				log.Printf("persist: write %s: %v", tmp, err)
				continue
			}
			if err := os.Rename(tmp, path); err != nil {
				log.Printf("persist: rename %s: %v", tmp, err)
				continue
			}
			log.Printf("persist (%s): wrote %s (%d bytes)", reason, path, len(b))
		}
	}

	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			snapshot("periodic")
		}
	}()

	go func() {
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		<-sigs
		snapshot("shutdown")
		log.Print("persist: snapshot complete, exiting")
		os.Exit(0)
	}()
}
