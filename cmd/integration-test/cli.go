// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// runCLI executes one `keybase` CLI invocation against a specific daemon home.
// stdin (if not nil) is piped in. Returns (stdout, stderr, err). All output is
// also tee'd to the daemon's log file via the caller so failures are debuggable.
//
// The CLI is launched in its own process group (Setpgid). After Run() returns,
// any process still alive in that group gets SIGKILLed via the
// kill-process-group syscall (`syscall.Kill(-pgid, SIGKILL)`). That defangs
// the "harness zombie wall": some CLI verbs (notably `keybase team create`)
// historically left behind background `keybase service` children that the
// harness didn't track, leaving the integration-test process attempting to
// reap unknown children at shutdown. With this in place every same-pgid
// straggler is reaped synchronously inside runCLI — anything fork-detached
// via setsid (the autofork path) is reparented to init and won't keep
// integration-test waiting.
func runCLI(ctx context.Context, keybaseBin, home string, stdin io.Reader, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, keybaseBin, args...)
	cmd.Env = append(os.Environ(),
		"KEYBASE_HOME="+home,
		"KEYBASE_RUN_MODE=devel",
		// Most CLI verbs go through the daemon's socket, but a handful
		// (e.g. `keybase ping`) call `v.G().API.Post` directly from the
		// CLI process. Without KEYBASE_SERVER_URI those direct calls
		// hit the devel default (http://localhost:3000) instead of the
		// harness's :13000 and get a 404. Inheriting the URI here is
		// harmless to socket-routed verbs (the daemon already has its
		// own copy) and unblocks the direct-API ones.
		"KEYBASE_SERVER_URI=http://localhost:"+portAPI,
		// Force config + cache dirs under HOME so a per-test home is fully
		// isolated from any developer keybase install.
		"XDG_CONFIG_HOME="+home+"/config",
		"XDG_CACHE_HOME="+home+"/cache",
		"XDG_DATA_HOME="+home+"/data",
		"XDG_RUNTIME_DIR="+home+"/run",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.SysProcAttr = procAttr() // detach into own process group
	err := cmd.Run()
	// Reap any same-pgid stragglers. The CLI's pid IS its pgid (since
	// Setpgid was set at Start). Kill the negative pgid to broadcast to
	// every process in the group; the leader (already exited via Run()'s
	// internal Wait()) is harmless to re-signal.
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return stdout.String(), stderr.String(), err
}

// runCLIInPTY is runCLI's PTY-allocating sibling. Some `keybase` CLI verbs
// (notably `team delete`) prompt the user for a literal confirmation
// string via TeamsUI.ConfirmSubteamDelete → MinTerm.Prompt → open("/dev/tty"),
// not via stdin. In the integration-test harness there is no /dev/tty
// because the parent process inherits pipes, so the open fails with
// "no such device or address" and the command bails before even
// dispatching the underlying RPC.
//
// We wrap the call in util-linux's script(1) — `script -q -e -c CMD
// /dev/null` runs CMD inside a fresh pseudo-tty and copies our stdin
// through to the child's pty input. When the CLI opens /dev/tty it
// reaches the pty allocated by script, which yields the confirmation
// string we pre-piped. The -e flag propagates the child's exit code so
// runCLIInPTY's caller observes the same success/failure shape as
// runCLI. Output and signal/process-group handling mirror runCLI:
// the script process leads its own pgid; SIGKILL of the negative pgid
// after exit reaps any straggling children.
func runCLIInPTY(ctx context.Context, keybaseBin, home string, stdin io.Reader, args ...string) (string, string, error) {
	parts := []string{shellQuote(keybaseBin)}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	shellCmd := strings.Join(parts, " ")
	cmd := exec.CommandContext(ctx, "script", "-q", "-e", "-c", shellCmd, "/dev/null")
	cmd.Env = append(os.Environ(),
		"KEYBASE_HOME="+home,
		"KEYBASE_RUN_MODE=devel",
		"XDG_CONFIG_HOME="+home+"/config",
		"XDG_CACHE_HOME="+home+"/cache",
		"XDG_DATA_HOME="+home+"/data",
		"XDG_RUNTIME_DIR="+home+"/run",
		// `script` exec's a shell to interpret the -c arg; ensure the
		// shell honors the same env we pass.
		"SHELL=/bin/sh",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// Bridge the caller's stdin onto a private pipe whose write end the
	// goroutine below keeps open until cmd exits. Closing stdin too soon
	// causes script(1) to drop the child's pty input, which surfaces as
	// `read /dev/tty: input/output error` for any subsequent CLI prompt
	// (e.g. when the daemon's TeamDelete UI prompt fires after our pre-
	// piped confirmation has already been consumed).
	//
	// The goroutine also DELAYS the proxied write by 1.5s. Without the
	// delay our payload races the CLI's pty setup: the kernel buffers
	// the bytes in canonical mode with icrnl on, so a trailing '\r'
	// gets translated to '\n' before the CLI's libkb MinTerm flips the
	// pty into raw mode. ssh/terminal.Terminal.ReadLine only treats
	// 0x0d as the line terminator; a leftover 0x0a sits in the buffer
	// as a regular character and ReadLine never returns. Delaying the
	// write past the CLI's MakeRaw call sidesteps the translation —
	// raw-mode reception passes our '\r' through verbatim. 1.5s is
	// well past the daemon's GetForTeamManagementByTeamID load + the
	// TeamsUiInterface.ConfirmSubteamDelete RPC dispatch (~200-300ms
	// in practice), short enough that the test still completes inside
	// the 35s context deadline.
	stdinR, stdinW, perr := os.Pipe()
	if perr != nil {
		return "", "", perr
	}
	cmd.Stdin = stdinR
	keepOpen := make(chan struct{})
	go func() {
		if stdin != nil {
			time.Sleep(1500 * time.Millisecond)
			_, _ = io.Copy(stdinW, stdin)
		}
		<-keepOpen
		_ = stdinW.Close()
	}()
	cmd.SysProcAttr = procAttr()
	err := cmd.Run()
	close(keepOpen)
	_ = stdinR.Close()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return stdout.String(), stderr.String(), err
}

// shellQuote returns a /bin/sh-safe single-quoted form of s. Used to
// build the shell command that `script -c` interprets; without this
// any arg containing whitespace or shell metacharacters would split
// or expand inside the shell.
func shellQuote(s string) string {
	// Replace every embedded single-quote with the standard
	// `'\''` sequence: close current quotes, escape the literal
	// quote, reopen quotes.
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// callAdminPOST posts a JSON body to one of the api server's /__emulator/*
// admin endpoints. Convenience wrapper used by the scenario.
func callAdminPOST(baseURL, path string, body interface{}) (map[string]interface{}, error) {
	buf, _ := json.Marshal(body)
	resp, err := http.Post(baseURL+path, "application/json", bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("POST %s: HTTP %d: %s", path, resp.StatusCode, string(raw))
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("POST %s: decode: %w (body=%s)", path, err, string(raw))
	}
	return out, nil
}

// cliStream owns a long-running `keybase` CLI subprocess and exposes its
// stdout as a channel of lines. Used for `chat api-listen`, which streams
// JSON events one per line. Stop() SIGTERMs the process group; if the child
// hasn't exited 2s later, SIGKILL follows.
type cliStream struct {
	cmd        *exec.Cmd
	args       []string
	lines      chan string
	stderr     bytes.Buffer
	errMu      sync.Mutex
	err        error
	stopping   chan struct{} // closed by Stop() to tell the reader to stop trying to send
	readerDone chan struct{} // closed by the reader goroutine when it exits
	stopOnce   sync.Once
}

// streamCLI spawns a `keybase` CLI in the same env block as runCLI, but
// hands stdout off to a scanner goroutine so the caller can consume lines
// concurrently. The caller MUST call Stop() (typically via defer) — otherwise
// the subprocess outlives the test.
func streamCLI(ctx context.Context, keybaseBin, home string, args ...string) (*cliStream, error) {
	cmd := exec.CommandContext(ctx, keybaseBin, args...)
	cmd.Env = append(os.Environ(),
		"KEYBASE_HOME="+home,
		"KEYBASE_RUN_MODE=devel",
		"XDG_CONFIG_HOME="+home+"/config",
		"XDG_CACHE_HOME="+home+"/cache",
		"XDG_DATA_HOME="+home+"/data",
		"XDG_RUNTIME_DIR="+home+"/run",
	)
	cmd.SysProcAttr = procAttr()
	s := &cliStream{
		cmd:        cmd,
		args:       args,
		lines:      make(chan string, 256),
		stopping:   make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	cmd.Stderr = &s.stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("streamCLI stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("streamCLI start %v: %w", args, err)
	}
	go func() {
		defer close(s.readerDone)
		defer close(s.lines)
		scanner := bufio.NewScanner(stdout)
		// Chat events with rich content can exceed the default 64 KiB scan
		// buffer; raise to 1 MiB.
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			// Cooperative: if Stop() has been called and nobody is consuming
			// Lines() any more, drop the line rather than blocking forever on
			// the channel send. Without this, the reader deadlocks (channel
			// full) and cmd.Wait() in Stop() never completes because it's
			// waiting on stdout drain.
			select {
			case s.lines <- scanner.Text():
			case <-s.stopping:
				// drain remaining stdout into the void so the pipe drains
				// and the subprocess can exit cleanly
				for scanner.Scan() {
				}
				return
			}
		}
		if err := scanner.Err(); err != nil {
			s.setErr(fmt.Errorf("streamCLI scan %v: %w", s.args, err))
		}
	}()
	return s, nil
}

// Lines returns the receive-only channel of stdout lines. The channel closes
// when the subprocess's stdout reaches EOF (either natural exit or Stop()).
func (s *cliStream) Lines() <-chan string { return s.lines }

// Err returns the first scanner / exec error observed, or nil. Safe to call
// after the Lines() channel has closed.
func (s *cliStream) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

// Stderr returns the buffered stderr captured so far. Useful for diagnostics
// after Stop() when the test is reporting a listener failure.
func (s *cliStream) Stderr() string { return s.stderr.String() }

// Stop SIGTERMs the subprocess group and waits up to 2s before SIGKILLing.
// Idempotent. Signals the reader goroutine first via s.stopping so it stops
// blocking on channel sends; otherwise cmd.Wait() deadlocks against the
// reader for an unconsumed Lines() channel.
func (s *cliStream) Stop() {
	s.stopOnce.Do(func() {
		// Unblock the reader goroutine if it's stuck sending into a full
		// Lines() channel.
		close(s.stopping)

		if s.cmd.Process == nil {
			return
		}
		// Signal the whole process group (Setpgid was set in procAttr).
		pgid, err := syscall.Getpgid(s.cmd.Process.Pid)
		if err == nil {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		} else {
			_ = s.cmd.Process.Signal(syscall.SIGTERM)
		}
		done := make(chan error, 1)
		go func() { done <- s.cmd.Wait() }()
		select {
		case werr := <-done:
			if werr != nil {
				s.setErr(fmt.Errorf("streamCLI wait %v: %w (stderr=%q)", s.args, werr, s.stderr.String()))
			}
		case <-time.After(2 * time.Second):
			if pgid, err := syscall.Getpgid(s.cmd.Process.Pid); err == nil {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			} else {
				_ = s.cmd.Process.Kill()
			}
			<-done
		}
		// Make sure the reader goroutine has exited so its scanner buffer is
		// released before we return.
		<-s.readerDone
	})
}

func (s *cliStream) setErr(err error) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if s.err == nil {
		s.err = err
	}
}

// fetchAdminGET issues a GET to one of the emulator admin endpoints and
// returns the decoded JSON.
func fetchAdminGET(url string) (map[string]interface{}, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: HTTP %d: %s", url, resp.StatusCode, string(raw))
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("GET %s decode: %w", url, err)
	}
	return out, nil
}
