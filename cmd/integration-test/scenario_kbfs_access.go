// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
	merkle "github.com/keybase/go-merkle-tree"
)

// writeKBFSCert writes a self-signed CA certificate (and its key) valid for
// localhost and 127.0.0.1, for the kbfs server's TLS listeners, and returns
// the certificate PEM for the clients to trust.
func writeKBFSCert(certPath, keyPath string) ([]byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "kbfs", Organization: []string{"pgpbase integration-test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	return certPEM, nil
}

// kbfsMDClient dials the kbfs md server over TLS (trusting the harness CA)
// and returns an unauthenticated metadata client; the merkle-root methods
// need no session.
func (h *harness) kbfsMDClient(ctx context.Context) (keybase1.MetadataClient, func(), error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(h.kbfsCAPEM) {
		return keybase1.MetadataClient{}, nil, errors.New("harness kbfs CA does not parse")
	}
	d := tls.Dialer{Config: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+portKBFSMD)
	if err != nil {
		return keybase1.MetadataClient{}, nil, err
	}
	xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
	return keybase1.MetadataClient{Cli: rpc.NewClient(xp, nil, nil)}, func() { _ = conn.Close() }, nil
}

// emptyKBFSTreeHash is the root hash of a KBFS merkle tree with no folder
// leaves (same tree shape as cmd/kbfs merkleConfig).
func emptyKBFSTreeHash(ctx context.Context) ([]byte, error) {
	eng := merkle.NewMemEngine()
	cfg := merkle.NewConfig(merkle.SHA512Hasher{}, 256, 512, kbfsmd.MerkleLeaf{})
	if err := merkle.NewTree(eng, cfg).Build(ctx, merkle.NewSortedMapFromList(nil), nil); err != nil {
		return nil, err
	}
	return eng.LookupRoot(ctx)
}

// waitKBFSTreeNonEmpty polls the kbfs server's latest root of tree until it
// has at least one folder leaf, i.e. some folder's MD of that type reached
// the md server.
func waitKBFSTreeNonEmpty(ctx context.Context, h *harness, tree keybase1.MerkleTreeID, within time.Duration) (kbfsmd.MerkleRoot, error) {
	empty, err := emptyKBFSTreeHash(ctx)
	if err != nil {
		return kbfsmd.MerkleRoot{}, err
	}
	codec := kbfscodec.NewMsgpack()
	deadline := time.Now().Add(within)
	var last error
	for {
		if ctx.Err() != nil {
			return kbfsmd.MerkleRoot{}, ctx.Err()
		}
		cli, done, err := h.kbfsMDClient(ctx)
		if err == nil {
			var resp keybase1.MerkleRoot
			resp, err = cli.GetMerkleRootLatest(ctx, tree)
			done()
			if err == nil {
				var r kbfsmd.MerkleRoot
				if err = codec.Decode(resp.Root, &r); err == nil {
					if len(r.Hash) > 0 && !bytes.Equal(r.Hash, empty) {
						return r, nil
					}
					err = fmt.Errorf("%s tree root %d is still the empty tree", tree, r.SeqNo)
				}
			}
		}
		last = err
		if time.Now().After(deadline) {
			return kbfsmd.MerkleRoot{}, fmt.Errorf("no folder in the kbfs %s tree after %s: %v", tree, within, last)
		}
		time.Sleep(time.Second)
	}
}

// fsWrite writes content to a KBFS path through `keybase fs write`.
func fsWrite(ctx context.Context, h *harness, home, path, content string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, errOut, err := runCLI(ctx, h.f.keybaseBin, home, strings.NewReader(content), "fs", "write", path)
	if err != nil {
		return fmt.Errorf("fs write %s: %w (stdout=%q stderr=%q)", path, err, out, errOut)
	}
	return nil
}

// fsRead reads a KBFS path through `keybase fs read`; on failure the error
// carries the CLI's stderr.
func fsRead(ctx context.Context, h *harness, home, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, errOut, err := runCLI(ctx, h.f.keybaseBin, home, nil, "fs", "read", path)
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("fs read %s: timed out (stderr=%q)", path, errOut)
		}
		return "", fmt.Errorf("fs read %s: %w (stdout=%q stderr=%q)", path, err, out, errOut)
	}
	return out, nil
}

// waitFSRead retries `fs read` until it returns want: another daemon's
// write reaches the md server only when its KBFS journal flushes.
func waitFSRead(ctx context.Context, h *harness, home, path, want string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		got, err := fsRead(ctx, h, home, path)
		if err == nil && got == want {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("fs read %s returned %q, want %q", path, got, want)
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		time.Sleep(2 * time.Second)
	}
}

// accessDenied reports whether err is KBFS refusing access (as opposed to a
// timeout or a missing file).
func accessDenied(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "timed out") {
		return false
	}
	for _, needle := range []string{"access", "permission", "not a reader", "not a writer", "not a member", "unauthorized", "not allowed"} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// expectNoRead requires `fs read` of path to be refused with an access
// error, retrying for a while: a membership change reaches the reader's
// KBFS asynchronously.
func expectNoRead(ctx context.Context, h *harness, home, path, content string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		got, err := fsRead(ctx, h, home, path)
		if accessDenied(err) {
			log.Printf("scenario: kbfs: read of %s refused as expected: %v", path, err)
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if err == nil {
				return fmt.Errorf("fs read %s should have been refused, returned %q", path, got)
			}
			return fmt.Errorf("fs read %s failed, but not with an access error: %w", path, err)
		}
		time.Sleep(2 * time.Second)
	}
}

// probeKBFSAccess drives real daemons (alice, bob and a third, carol) through
// KBFS folders of every kind and checks who can read and write what:
// private, shared private, reader (#) folders, public, and a team folder
// across a member removal. Each check is independent; all run, and the
// failures are returned together.
func probeKBFSAccess(ctx context.Context, h *harness) error {
	var failures []string
	check := func(name string, err error) {
		if err != nil {
			log.Printf("scenario: kbfs check FAIL %s: %v", name, err)
			failures = append(failures, name+": "+err.Error())
			return
		}
		log.Printf("scenario: kbfs check ok: %s", name)
	}
	rnd := make([]byte, 3)
	_, _ = rand.Read(rnd)
	tag := hex.EncodeToString(rnd)
	const flush = 60 * time.Second

	// 1. alice's private folder: alice reads her own file back; bob is refused.
	{
		p, body := "/keybase/private/alice/x-"+tag+".txt", "alice private "+tag
		err := fsWrite(ctx, h, h.aliceHome, p, body)
		if err == nil {
			err = waitFSRead(ctx, h, h.aliceHome, p, body, flush)
		}
		check("alice reads /keybase/private/alice", err)
		if err == nil {
			check("bob is refused /keybase/private/alice", expectNoRead(ctx, h, h.bobHome, p, body, 10*time.Second))
			check("alice reads /keybase/private/alice again", waitFSRead(ctx, h, h.aliceHome, p, body, 10*time.Second))
		}
	}

	// 2. shared private folder alice,bob: bob reads alice's file; carol is refused.
	shared, sharedBody := "/keybase/private/alice,bob/y-"+tag+".txt", "alice and bob "+tag
	{
		err := fsWrite(ctx, h, h.aliceHome, shared, sharedBody)
		if err == nil {
			err = waitFSRead(ctx, h, h.bobHome, shared, sharedBody, flush)
		}
		check("bob reads /keybase/private/alice,bob", err)
	}

	// 3. reader folder alice#bob: bob reads, bob's write is refused.
	{
		p, body := "/keybase/private/alice#bob/w-"+tag+".txt", "bob may only read "+tag
		err := fsWrite(ctx, h, h.aliceHome, p, body)
		if err == nil {
			err = waitFSRead(ctx, h, h.bobHome, p, body, flush)
		}
		check("bob (reader) reads /keybase/private/alice#bob", err)
		if err == nil {
			werr := fsWrite(ctx, h, h.bobHome, "/keybase/private/alice#bob/by-bob-"+tag+".txt", "bob writes "+tag)
			switch {
			case werr == nil:
				check("bob's write to /keybase/private/alice#bob is refused", errors.New("fs write succeeded"))
			case !accessDenied(werr):
				check("bob's write to /keybase/private/alice#bob is refused", fmt.Errorf("failed, but not with an access error: %w", werr))
			default:
				log.Printf("scenario: kbfs: bob's write to alice#bob refused as expected: %v", werr)
				check("bob's write to /keybase/private/alice#bob is refused", nil)
			}
		}
	}

	// 4. public folder: bob reads alice's public file.
	{
		p, body := "/keybase/public/alice/z-"+tag+".txt", "alice public "+tag
		err := fsWrite(ctx, h, h.aliceHome, p, body)
		if err == nil {
			err = waitFSRead(ctx, h, h.bobHome, p, body, flush)
		}
		check("bob reads /keybase/public/alice", err)
		if err == nil {
			_, err = waitKBFSTreeNonEmpty(ctx, h, keybase1.MerkleTreeID_KBFS_PUBLIC, 30*time.Second)
			check("public folder leaf in the kbfs public merkle tree", err)
		}
	}

	// 5. team folder: a writer reads and writes; once removed, can't read.
	check("team folder membership", probeKBFSTeamFolder(ctx, h, "kbfs"+tag))

	// 6. carol (a third daemon, not a member of alice,bob) is refused the
	// shared folder.
	check("carol is refused /keybase/private/alice,bob", func() error {
		carolHome, carolSock, _, err := h.startDaemon(ctx, "carol")
		if err != nil {
			return err
		}
		waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := waitSocket(waitCtx, carolSock); err != nil {
			return fmt.Errorf("carol daemon socket: %w", err)
		}
		devID, sigKID, encKID := newDevTriple("ca01")
		if _, err := callAdminPOST(h.apiURL(), "/__emulator/seed_device", map[string]interface{}{
			"username": "carol", "device_id": devID, "name": "integ-carol", "type": "desktop",
			"signing_kid": sigKID, "encrypt_kid": encKID,
		}); err != nil {
			return fmt.Errorf("seed_device carol: %w", err)
		}
		if err := tryUserLogin(ctx, h, "carol", carolHome); err != nil {
			return fmt.Errorf("carol login: %w", err)
		}
		return expectNoRead(ctx, h, carolHome, shared, sharedBody, 10*time.Second)
	}())

	if len(failures) > 0 {
		return fmt.Errorf("%d KBFS check(s) failed:\n  %s", len(failures), strings.Join(failures, "\n  "))
	}
	return nil
}

// probeKBFSTeamFolder: alice makes team, adds bob as a writer; alice
// writes, bob reads and writes back, alice reads bob's file; the folder
// shows up in the kbfs team merkle tree; alice removes bob, bob's daemon and
// KBFS are notified, alice writes again, and bob is refused both files.
func probeKBFSTeamFolder(ctx context.Context, h *harness, team string) error {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, errOut, err := runCLI(cctx, h.f.keybaseBin, h.aliceHome, nil, "team", "create", team); err != nil {
		return fmt.Errorf("team create %s: %w (stdout=%q stderr=%q)", team, err, out, errOut)
	}
	if out, errOut, err := runCLI(cctx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", team, "--user", "bob", "--role", "writer"); err != nil {
		return fmt.Errorf("team add-member bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	dir := "/keybase/team/" + team
	aliceFile, aliceBody := dir+"/from-alice.txt", "team file by alice "+team
	if err := fsWrite(ctx, h, h.aliceHome, aliceFile, aliceBody); err != nil {
		return err
	}
	if err := waitFSRead(ctx, h, h.bobHome, aliceFile, aliceBody, 60*time.Second); err != nil {
		return fmt.Errorf("bob (writer) reading alice's team file: %w", err)
	}
	bobFile, bobBody := dir+"/from-bob.txt", "team file by bob "+team
	if err := fsWrite(ctx, h, h.bobHome, bobFile, bobBody); err != nil {
		return fmt.Errorf("bob (writer) writing: %w", err)
	}
	if err := waitFSRead(ctx, h, h.aliceHome, bobFile, bobBody, 60*time.Second); err != nil {
		return fmt.Errorf("alice reading bob's team file: %w", err)
	}
	if _, err := waitKBFSTreeNonEmpty(ctx, h, keybase1.MerkleTreeID_KBFS_PRIVATETEAM, 30*time.Second); err != nil {
		return fmt.Errorf("team folder leaf in the kbfs team merkle tree: %w", err)
	}
	log.Printf("scenario: kbfs: team %s writer bob read and wrote the team folder", team)

	// The removal reaches bob's daemon as gregor team.change + team.exit
	// (team_notify.go): the service hints/freezes the team and KBFS drops
	// its cached team info, so his next access reloads the team and the
	// server refuses him.
	bobDaemonLog := filepath.Join(h.workDir, "daemon-bob.log")
	bobKBFSLog := filepath.Join(h.workDir, "kbfsfuse-bob.log")
	daemonOff, kbfsOff := fileSize(bobDaemonLog), fileSize(bobKBFSLog)
	rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
	defer rcancel()
	if out, errOut, err := runCLI(rctx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "remove-member", team, "--user", "bob", "-f"); err != nil {
		return fmt.Errorf("team remove-member bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if err := waitLogLine(ctx, bobDaemonLog, daemonOff, "team.exit unmarshaled", 20*time.Second); err != nil {
		return fmt.Errorf("bob's daemon was not told of his removal (gregor team.exit): %w", err)
	}
	if err := waitLogLine(ctx, bobKBFSLog, kbfsOff, "Flushing cache for team", 20*time.Second); err != nil {
		return fmt.Errorf("bob's KBFS did not drop its team cache after the removal: %w", err)
	}
	log.Printf("scenario: kbfs: bob's daemon got team.exit and his KBFS flushed its team cache")
	afterFile, afterBody := dir+"/after-removal.txt", "bob must not read this "+team
	if err := fsWrite(ctx, h, h.aliceHome, afterFile, afterBody); err != nil {
		return fmt.Errorf("alice writing after removing bob: %w", err)
	}
	if err := waitFSRead(ctx, h, h.aliceHome, afterFile, afterBody, 30*time.Second); err != nil {
		return fmt.Errorf("alice reading after removing bob: %w", err)
	}
	// Notified of the removal, bob's KBFS reloads the team and is refused:
	// both the new file and the one from before the removal fail with a
	// membership error, not "file does not exist" and not cached content.
	if err := expectNoRead(ctx, h, h.bobHome, afterFile, afterBody, 20*time.Second); err != nil {
		return fmt.Errorf("removed bob, file written after removal: %w", err)
	}
	if err := expectNoRead(ctx, h, h.bobHome, aliceFile, aliceBody, 20*time.Second); err != nil {
		return fmt.Errorf("removed bob, file written before removal: %w", err)
	}
	return nil
}

// fileSize is the size of path, 0 if it can't be read.
func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// waitLogLine waits until the log at path contains needle past offset.
func waitLogLine(ctx context.Context, path string, offset int64, needle string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		if b, err := os.ReadFile(path); err == nil && int64(len(b)) > offset && bytes.Contains(b[offset:], []byte(needle)) {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("%q not in %s after %s", needle, path, within)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
