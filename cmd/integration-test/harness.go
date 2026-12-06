// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// emulatorMerkleKID is the KID the api server signs merkle roots with.
// Derived deterministically from the seed in cmd/api/merkle.go;
// hardcoded here so the harness can populate KEYBASE_MERKLE_KIDS for the
// daemon without an inter-process query. If the emulator's seed changes,
// rerun `cmd/integration-test/tools/print_merkle_kid.go` (added as a
// follow-up if this churns) and update this constant.
const emulatorMerkleKID = "012026d48f3c21661722df186218875782b79f83951814f68866f514d4d6fb42aaba0a"

// ports owned by the harness. Devel-mode upstream constants are :3000/:9911,
// but those routinely collide with other dev tools on contributors' machines.
// We use a unique high range and override the daemon's URIs explicitly via
// KEYBASE_SERVER_URI + KEYBASE_PUSH_SERVER_URI + --server / --bserver /
// --mdserver. Run only one integration test at a time (no per-run
// randomization yet — could be added if it becomes a friction point).
const (
	portAPI       = "13000"
	portGregor    = "19911"
	portChat      = "19912" // standalone chat-remote (mostly vestigial; daemon uses :19911)
	portKBFSBlock = "17443"
	portKBFSMD    = "17444"
	portKBFSAdmin = "17445" // plain-HTTP /__emulator/public/* surface for kbfs-public
	portAttach    = "19913"
)

// proc wraps a spawned subprocess.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  *os.File
	// bin + args are retained so an emulator can be killed and re-spawned
	// with identical arguments (notably the same -state-dir) by the
	// persistence/restart test. Empty for daemons, which aren't restarted.
	bin  string
	args []string
}

// harness owns the lifetime of all emulators + daemons spawned for one
// scenario run. Cleanup is invoked via deferred shutdown(); the boolean
// controls whether logs/state/home dirs are also removed.
type harness struct {
	f        cliFlags
	workDir  string // ./logs/integration-test/
	stateDir string // ./state/integration-test/
	procs    []*proc

	// Daemon-specific paths, populated when spawnDaemon is called.
	aliceHome string
	bobHome   string
	aliceSock string
	bobSock   string
	aliceProc *proc
	bobProc   *proc

	// kbfsCAPEM is the self-signed certificate the kbfs server's block and
	// md listeners present; kbfsfuse and the harness's own md RPCs trust it.
	kbfsCAPEM []byte
	// extraHomes is every KEYBASE_HOME startDaemon made, removed on a
	// clean shutdown.
	extraHomes []string
}

func newHarness(f cliFlags) *harness {
	return &harness{
		f:        f,
		workDir:  filepath.Join(f.repoRoot, "logs", "integration-test"),
		stateDir: filepath.Join(f.repoRoot, "state", "integration-test"),
	}
}

// startEmulators spawns the three emulator binaries (api, kbfs, chat) as
// subprocesses: api and chat with -no-tls so the daemon's devel-mode URIs
// match, kbfs with TLS because libkbfs only dials TLS. State goes to a
// per-test subdirectory under ./state/ so a wipe doesn't disturb the default
// `make run` flow's state dirs.
func (h *harness) startEmulators(ctx context.Context) error {
	if err := os.MkdirAll(h.workDir, 0o755); err != nil {
		return fmt.Errorf("mkdir logs: %w", err)
	}
	if err := os.RemoveAll(h.stateDir); err != nil {
		return fmt.Errorf("wipe state dir %s: %w", h.stateDir, err)
	}
	if err := os.MkdirAll(h.stateDir, 0o700); err != nil {
		return fmt.Errorf("mkdir state: %w", err)
	}

	bin := filepath.Join(h.f.repoRoot, "bin")
	for _, p := range []string{"api", "kbfs", "chat"} {
		if _, err := os.Stat(filepath.Join(bin, p)); err != nil {
			return fmt.Errorf("%s not built at %s/%s: %w (run `make build`)", p, bin, p, err)
		}
	}

	apiState := filepath.Join(h.stateDir, "api")
	kbfsState := filepath.Join(h.stateDir, "kbfs")
	chatState := filepath.Join(h.stateDir, "chat")
	for _, d := range []string{apiState, kbfsState, chatState} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	if err := h.spawn(ctx, "api", filepath.Join(bin, "api"),
		"-addr", ":"+portAPI,
		"-state-dir", apiState,
		// Forward explicit-team memberships to chat server so that
		// TEAM-typed convs over an explicit team (TlfName="<teamname>")
		// reach every member, not just the sender. Mirrors what real
		// keybase does between its sigchain + chat services.
		"-chat-admin-url", "http://localhost:"+portAttach+"/__emulator",
	); err != nil {
		return err
	}
	// BLOB_STORE (fs, fs:<dir>, s3://bucket/prefix) runs the scenario with
	// block and attachment contents outside the snapshots.
	var blobArgs []string
	if bs := os.Getenv("BLOB_STORE"); bs != "" {
		blobArgs = []string{"-blob-store", bs}
	}
	// libkbfs dials the block and md servers only over TLS
	// (bserver_remote.go / mdserver_remote.go NewTLSConnectionWithDialable),
	// so unlike api and chat the kbfs server listens with TLS here, on a
	// certificate the harness makes and hands to each kbfsfuse.
	certPath, keyPath := filepath.Join(kbfsState, "tls.crt"), filepath.Join(kbfsState, "tls.key")
	caPEM, err := writeKBFSCert(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("kbfs TLS cert: %w", err)
	}
	h.kbfsCAPEM = caPEM
	if _, err := os.Stat(filepath.Join(bin, "kbfsfuse")); err != nil {
		return fmt.Errorf("kbfsfuse not built at %s/kbfsfuse: %w (run `make bin/kbfsfuse`)", bin, err)
	}
	if err := h.spawn(ctx, "kbfs", filepath.Join(bin, "kbfs"), append([]string{
		"-block-addr", ":" + portKBFSBlock,
		"-md-addr", ":" + portKBFSMD,
		// Plain-HTTP admin surface that kbfs-public resolves public folders
		// against (username -> tree -> file bytes). Off by default in the
		// binary; the harness opts in so the scenario can drive it.
		"-admin-addr", ":" + portKBFSAdmin,
		"-cert", certPath,
		"-key", keyPath,
		"-state-dir", kbfsState,
		// Session auth also checks the signing key belongs to the user.
		"-api-url", "http://localhost:" + portAPI,
		// Commit KBFS merkle roots quickly so Step 4a need not wait.
		"-merkle-interval", "1s",
	}, blobArgs...)...); err != nil {
		return err
	}
	if err := h.spawn(ctx, "chat", filepath.Join(bin, "chat"), append([]string{
		"-gregor-addr", ":" + portGregor,
		"-chat-addr", ":" + portChat,
		"-attachments-addr", ":" + portAttach,
		"-no-tls",
		"-state-dir", chatState,
		// Gregor sessions (syncAll's NIST) must verify against the user's keys.
		"-api-url", "http://localhost:" + portAPI,
	}, blobArgs...)...); err != nil {
		return err
	}
	return nil
}

// waitForEmulators blocks until every listener accepts a TCP dial AND the
// api server returns 200 on a known endpoint. 15s ceiling.
func (h *harness) waitForEmulators(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	for _, p := range []string{portAPI, portGregor, portChat, portKBFSBlock, portKBFSMD, portKBFSAdmin, portAttach} {
		if err := waitTCP(ctx, "localhost:"+p); err != nil {
			return fmt.Errorf("emulator on :%s: %w", p, err)
		}
	}
	// Functional probe: the api server serves getsalt for alice.
	url := h.apiURL() + "/_/api/1.0/getsalt.json?email_or_username=alice"
	return waitHTTP200(ctx, url)
}

// apiURL returns the api server base URL (always plain HTTP in this harness).
func (h *harness) apiURL() string { return "http://localhost:" + portAPI }

// attachURL returns the chat server attachments-and-admin URL.
func (h *harness) attachURL() string { return "http://localhost:" + portAttach }

// kbfsAdminURL returns the kbfs server's plain-HTTP /__emulator/* admin base
// URL — the public-folder resolution surface kbfs-public consumes.
func (h *harness) kbfsAdminURL() string { return "http://localhost:" + portKBFSAdmin }

// spawn starts one binary, redirecting stdout+stderr to logs/integration-test/<name>.log.
// The process is added to h.procs for cleanup.
func (h *harness) spawn(ctx context.Context, name, bin string, args ...string) error {
	logPath := filepath.Join(h.workDir, name+".log")
	f, err := os.Create(logPath)
	if err != nil {
		return fmt.Errorf("open log %s: %w", logPath, err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = procAttr() // platform-specific: detach process group on Linux
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return fmt.Errorf("start %s: %w", name, err)
	}
	log.Printf("integration-test: spawned %s pid=%d args=%v", name, cmd.Process.Pid, args)
	h.procs = append(h.procs, &proc{name: name, cmd: cmd, log: f, bin: bin, args: args})
	return nil
}

// killEmulator gracefully stops the named emulator and removes it from
// h.procs, returning its bin+args so the caller can restart it. SIGTERM (not
// SIGKILL) is sent to the process group so the emulator's persistence layer
// writes its final "shutdown" snapshot before exiting (cmd/api/persist.go:79).
// Falls back to SIGKILL only if the process doesn't exit within the grace
// window — in which case the last periodic snapshot is the most recent state.
// Used by the persistence/restart test.
func (h *harness) killEmulator(name string) (bin string, args []string, err error) {
	idx := -1
	for i, p := range h.procs {
		if p.name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", nil, fmt.Errorf("killEmulator: no proc named %q", name)
	}
	p := h.procs[idx]
	bin, args = p.bin, p.args
	if bin == "" {
		return "", nil, fmt.Errorf("killEmulator: proc %q has no saved bin/args (not a restartable emulator)", name)
	}
	if p.cmd.Process != nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = p.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			log.Printf("killEmulator: %s did not exit 8s after SIGTERM — escalating to SIGKILL", name)
			_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
			_ = p.cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				log.Printf("killEmulator: %s Wait did not return after SIGKILL — moving on", name)
			}
		}
	}
	if p.log != nil {
		_ = p.log.Close()
	}
	h.procs = append(h.procs[:idx], h.procs[idx+1:]...)
	return bin, args, nil
}

// restartEmulator re-spawns a previously-killed emulator from its saved
// bin+args (the same -state-dir, so it Restores its snapshot on boot). Log
// output appends to the existing <name>.log to preserve the pre-restart logs
// for post-mortem. NOT routed through startEmulators, which would wipe the
// state dir — restart must only re-spawn.
func (h *harness) restartEmulator(ctx context.Context, name, bin string, args []string) error {
	logPath := filepath.Join(h.workDir, name+".log")
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("reopen log %s: %w", logPath, err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = procAttr()
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return fmt.Errorf("restart %s: %w", name, err)
	}
	log.Printf("integration-test: restarted %s pid=%d args=%v", name, cmd.Process.Pid, args)
	h.procs = append(h.procs, &proc{name: name, cmd: cmd, log: f, bin: bin, args: args})
	return nil
}

// shutdown SIGTERMs everything (5s grace, then SIGKILL), waits, and optionally
// removes the logs/state/home dirs. Idempotent.
//
// Each tracked proc gets its OWN 5s grace window in its OWN goroutine, so a
// single slow daemon (notably bob's gregor reconnect loop after the chat
// emulator has shut down) can't starve another proc's SIGKILL window. After
// SIGKILL, a secondary 3s wait guards against a Wait() that hangs on D-state
// children — we log and move on rather than block integration-test forever.
//
// After waiting on the tracked procs, drains any zombie children that may
// have been reparented to integration-test by a setsid-detached offshoot
// (e.g. an auto-forked `keybase service`). Without this drain, a zombie
// left behind by a misbehaving CLI verb survives until integration-test
// itself exits; with no further work to do, the Go runtime can park
// waiting on it. The reaper is non-blocking — Wait4 with WNOHANG so a
// truly absent zombie returns immediately — and capped at 500 iterations
// so a runaway never blocks shutdown indefinitely.
func (h *harness) shutdown(removeArtifacts bool) {
	for _, p := range h.procs {
		if p.cmd.Process == nil {
			continue
		}
		// Signal the whole process group so any same-pgid offshoots also
		// get the TERM. Each tracked proc was Setpgid'd at Start().
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	}
	var wg sync.WaitGroup
	for _, p := range h.procs {
		if p.cmd.Process == nil {
			continue
		}
		wg.Add(1)
		go func(p *proc) {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				_ = p.cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
				return
			case <-time.After(5 * time.Second):
			}
			// Grace window blown — escalate to SIGKILL on the pgid AND the
			// leader pid (both are no-ops if already dead).
			_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
			_ = p.cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				log.Printf("integration-test: %s cmd.Wait did not return 3s after SIGKILL — moving on", p.name)
			}
		}(p)
	}
	wg.Wait()
	drainZombies()
	for _, p := range h.procs {
		if p.log != nil {
			_ = p.log.Close()
		}
	}
	if removeArtifacts {
		if h.aliceHome != "" {
			_ = os.RemoveAll(h.aliceHome)
		}
		if h.bobHome != "" {
			_ = os.RemoveAll(h.bobHome)
		}
		for _, d := range h.extraHomes {
			_ = os.RemoveAll(d)
		}
		// Logs and state dirs are intentionally kept even on success for
		// post-mortem; the caller can `make clean-integration` to wipe them.
	}
}

// drainZombies reaps any direct-child zombies of integration-test with
// non-blocking Wait4(-1). Returns once a pass yields ECHILD (no more
// children) or 500 reaps have happened, whichever comes first. The cap
// guards against a runaway loop in pathological cases — under normal
// shutdown there are at most a handful of zombies.
func drainZombies() {
	for i := 0; i < 500; i++ {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 {
			// 0 = nothing exited yet; <0 = no children left (ECHILD).
			return
		}
		log.Printf("integration-test: reaped zombie pid=%d (status=%d)", pid, ws)
		_ = err
	}
}

// spawnDaemons starts two `keybase service` instances (alice's "sender" and
// bob's "receiver") under per-test KEYBASE_HOME directories, each with its
// own KBFS process (see startDaemon). Sockets land under
// $XDG_RUNTIME_DIR/keybase.devel/keybased.sock — XDG_RUNTIME_DIR is set
// under the same home dir so cleanup is one rm -rf.
func (h *harness) spawnDaemons(ctx context.Context) error {
	var err error
	if h.aliceHome, h.aliceSock, h.aliceProc, err = h.startDaemon(ctx, "alice"); err != nil {
		return err
	}
	if h.bobHome, h.bobSock, h.bobProc, err = h.startDaemon(ctx, "bob"); err != nil {
		return err
	}
	// Wait for both sockets to appear.
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for _, sock := range []string{h.aliceSock, h.bobSock} {
		if err := waitSocket(waitCtx, sock); err != nil {
			return fmt.Errorf("daemon socket %s: %w", sock, err)
		}
	}
	return nil
}

// daemonEnv is the environment one user's `keybase service` and kbfsfuse
// share: a private KEYBASE_HOME and XDG dirs under dir, and the harness's
// api / gregor endpoints.
func (h *harness) daemonEnv(dir string) []string {
	return append(os.Environ(),
		"KEYBASE_HOME="+dir,
		"KEYBASE_RUN_MODE=devel",
		// Override devel-mode defaults to the harness's high-port range.
		"KEYBASE_SERVER_URI="+h.apiURL(),
		"KEYBASE_PUSH_SERVER_URI=fmprpc://localhost:"+portGregor,
		// Add the api server's deterministic merkle-signing KID to the
		// daemon's trust list (per libkb/env.go:1480 — overrides the
		// hardcoded MerkleProdKIDs/MerkleTestKIDs). Computed in
		// cmd/api/merkle.go::MerkleKIDHex.
		"KEYBASE_MERKLE_KIDS="+emulatorMerkleKID,
		"XDG_CONFIG_HOME="+filepath.Join(dir, "config"),
		"XDG_CACHE_HOME="+filepath.Join(dir, "cache"),
		"XDG_DATA_HOME="+filepath.Join(dir, "data"),
		"XDG_RUNTIME_DIR="+filepath.Join(dir, "run"),
	)
}

// startDaemon starts one user's `keybase service` under a fresh
// KEYBASE_HOME, plus the KBFS process that serves its `keybase fs`
// (SimpleFS) calls. The service itself has no KBFS: it forwards SimpleFS
// RPCs to a connected KBFS client (go/service/simplefs.go), which is
// kbfsfuse, here run with -mount-type=none (no FUSE needed) against the
// kbfs server's block and md listeners. libkbfs always dials those over
// TLS, so it is handed the harness CA (KEYBASE_TEST_ROOT_CERT_PEM,
// kbfscrypto.GetRootCerts). The caller waits for the returned socket.
func (h *harness) startDaemon(ctx context.Context, name string) (home, sock string, p *proc, err error) {
	dir, err := os.MkdirTemp("", "keybase-integ-"+name+"-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("tmpdir for %s: %w", name, err)
	}
	h.extraHomes = append(h.extraHomes, dir)
	// In devel mode the daemon binds its socket to
	// $XDG_RUNTIME_DIR/keybase.devel/keybased.sock (the ".devel" suffix
	// comes from the run-mode constant — see go/libkb/socket_nix.go).
	sock = filepath.Join(dir, "run", "keybase.devel", "keybased.sock")
	for _, sub := range []string{"config", "cache/keybase", "data", "run/keybase.devel", "mnt"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return "", "", nil, fmt.Errorf("mkdir %s: %w", filepath.Join(dir, sub), err)
		}
	}
	env := h.daemonEnv(dir)

	logPath := filepath.Join(h.workDir, "daemon-"+name+".log")
	f, err := os.Create(logPath)
	if err != nil {
		return "", "", nil, fmt.Errorf("daemon log %s: %w", logPath, err)
	}
	cmd := exec.CommandContext(ctx, h.f.keybaseBin,
		"--debug",
		"--run-mode=devel",
		"--server="+h.apiURL(),
		"service",
	)
	cmd.Env = env
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = procAttr()
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return "", "", nil, fmt.Errorf("start daemon %s: %w", name, err)
	}
	log.Printf("integration-test: spawned daemon-%s pid=%d home=%s sock=%s",
		name, cmd.Process.Pid, dir, sock)
	p = &proc{name: "daemon-" + name, cmd: cmd, log: f}
	h.procs = append(h.procs, p)

	// KBFS for this user. 127.0.0.1 rather than localhost, matching
	// scripts/kb-client.sh.
	kbfsLog := filepath.Join(h.workDir, "kbfsfuse-"+name+".log")
	kf, err := os.Create(kbfsLog)
	if err != nil {
		return "", "", nil, fmt.Errorf("kbfsfuse log %s: %w", kbfsLog, err)
	}
	kcmd := exec.CommandContext(ctx, filepath.Join(h.f.repoRoot, "bin", "kbfsfuse"),
		"-debug",
		"-mount-type=none",
		"-bserver=127.0.0.1:"+portKBFSBlock,
		"-mdserver=127.0.0.1:"+portKBFSMD,
		filepath.Join(dir, "mnt"),
	)
	kcmd.Env = append(env, "KEYBASE_TEST_ROOT_CERT_PEM="+string(h.kbfsCAPEM))
	kcmd.Stdout = kf
	kcmd.Stderr = kf
	kcmd.SysProcAttr = procAttr()
	if err := kcmd.Start(); err != nil {
		_ = kf.Close()
		return "", "", nil, fmt.Errorf("start kbfsfuse %s: %w", name, err)
	}
	log.Printf("integration-test: spawned kbfsfuse-%s pid=%d", name, kcmd.Process.Pid)
	h.procs = append(h.procs, &proc{name: "kbfsfuse-" + name, cmd: kcmd, log: kf})
	return dir, sock, p, nil
}

// waitSocket polls until the given Unix socket file exists and a connection
// dial succeeds, or ctx fires.
func waitSocket(ctx context.Context, sockPath string) error {
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("timed out waiting for %s", sockPath)
		}
		if _, err := os.Stat(sockPath); err == nil {
			conn, err := net.DialTimeout("unix", sockPath, 1*time.Second)
			if err == nil {
				_ = conn.Close()
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// waitTCP polls a TCP address every 100ms until it accepts a connection or
// ctx is cancelled.
func waitTCP(ctx context.Context, addr string) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", addr)
		}
		d := net.Dialer{Timeout: 1 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitHTTP200 polls an HTTP URL every 200ms until it returns 200 or ctx fires.
func waitHTTP200(ctx context.Context, url string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("wait HTTP200 %s: %w", url, ctx.Err())
		}
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// checkUpstreamPin reads cmd/integration-test/upstream_pin.txt and compares
// against `git -C upstreamRoot rev-parse HEAD`. Fails fast if the upstream
// worktree drifted, so a green/red signal is unambiguous.
func checkUpstreamPin(repoRoot, upstreamRoot string) error {
	want, err := os.ReadFile(filepath.Join(repoRoot, "cmd", "integration-test", "upstream_pin.txt"))
	if err != nil {
		return fmt.Errorf("read upstream_pin.txt: %w", err)
	}
	wantSHA := strings.TrimSpace(string(want))

	cmd := exec.Command("git", "-C", upstreamRoot, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git rev-parse %s: %w", upstreamRoot, err)
	}
	got := strings.TrimSpace(string(out))
	// Match either short (10-char) or full SHAs.
	if !strings.HasPrefix(got, wantSHA) && !strings.HasPrefix(wantSHA, got) {
		return fmt.Errorf("upstream pin mismatch: want=%s, got=%s (worktree=%s)", wantSHA, got, upstreamRoot)
	}
	return nil
}
