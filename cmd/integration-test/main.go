// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Command integration-test drives an unmodified Keybase daemon through a
// login → KBFS write → chat send → push-received scenario against the four
// emulators in this repo.
//
// Architecture:
//
//   - emulators are spawned as subprocesses with -no-tls so the daemon's
//     devel-mode fmprpc:// + http:// URIs find them at the well-known ports
//   - the daemon's user-facing verbs (login, simplefs write, chat send) run
//     through the `keybase` CLI — these are the contract being demonstrated
//   - assertions and waits poll the daemon's RPC clients on its Unix socket
//     so we get typed responses instead of CLI text scraping
//   - push delivery is verified both ways: chat api-listen on a second daemon
//     (true end-to-end) AND the chat server's /__emulator/broker_state
//     admin endpoint (fast oracle; works even if the receiver daemon hangs)
//
// Invoke via `make test-integration` from the repo root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

type cliFlags struct {
	repoRoot      string
	upstreamRoot  string
	keybaseBin    string
	keepArtifacts bool
	pinCheck      bool
	timeout       time.Duration
}

func parseFlags() cliFlags {
	var f cliFlags
	flag.StringVar(&f.repoRoot, "repo-root", "",
		"path to the pgpbase server repo (default: cwd)")
	flag.StringVar(&f.upstreamRoot, "upstream-root", "../client",
		"path to the upstream github.com/keybase/client checkout (default: sibling ../client)")
	flag.StringVar(&f.keybaseBin, "keybase-bin", "",
		"path to the compiled keybase binary (default: $repo-root/bin/keybase, built by `make test-integration`)")
	flag.BoolVar(&f.keepArtifacts, "keep", false,
		"keep ./logs/, ./state/, and the per-test home dirs on success (always kept on failure)")
	flag.BoolVar(&f.pinCheck, "pin-check", true,
		"refuse to run if the upstream worktree HEAD does not match upstream_pin.txt")
	flag.DurationVar(&f.timeout, "timeout", 90*time.Second,
		"overall scenario timeout")
	flag.Parse()
	return f
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	f := parseFlags()
	if f.repoRoot == "" {
		wd, err := os.Getwd()
		if err != nil {
			log.Fatalf("cwd: %v", err)
		}
		f.repoRoot = wd
	}
	if f.keybaseBin == "" {
		f.keybaseBin = filepath.Join(f.repoRoot, "bin", "keybase")
	}

	ctx, cancel := context.WithTimeout(context.Background(), f.timeout)
	defer cancel()

	// Forward Ctrl-C to the context so teardown still runs.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		s := <-sigs
		log.Printf("integration-test: received %s, cancelling", s)
		cancel()
	}()

	if err := run(ctx, f); err != nil {
		log.Printf("integration-test: FAIL — %v", err)
		os.Exit(1)
	}
	log.Print("integration-test: PASS")
}

func run(ctx context.Context, f cliFlags) (err error) {
	// Preflight: pin check.
	if f.pinCheck {
		if err := checkUpstreamPin(f.repoRoot, f.upstreamRoot); err != nil {
			return fmt.Errorf("preflight pin check: %w (re-run with -pin-check=false to override)", err)
		}
	}
	// Preflight: keybase binary exists.
	if _, err := os.Stat(f.keybaseBin); err != nil {
		return fmt.Errorf("keybase binary not found at %s: %w (build with `go build -o %s %s/go/keybase` or run via `make test-integration`)",
			f.keybaseBin, err, f.keybaseBin, f.upstreamRoot)
	}

	h := newHarness(f)
	defer func() {
		// Keep the daemon homes for forensics when the run failed or timed out.
		passed := err == nil && !errors.Is(ctx.Err(), context.DeadlineExceeded)
		h.shutdown(passed && !f.keepArtifacts)
	}()

	if err := h.startEmulators(ctx); err != nil {
		return fmt.Errorf("start emulators: %w", err)
	}
	if err := h.waitForEmulators(ctx); err != nil {
		return fmt.Errorf("wait for emulators: %w", err)
	}
	log.Print("integration-test: all emulators ready")

	if err := scenarioLoginChatPush(ctx, h); err != nil {
		return fmt.Errorf("scenario: %w", err)
	}
	return nil
}
