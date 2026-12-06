// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

// startTestServer is a helper: spins up one TLS+msgpack-RPC listener for the
// given protocol on a random local port and returns the address. Caller is
// responsible for closing nothing — the listener leaks on test exit, which is
// fine for unit tests.
func startTestServer(t *testing.T, proto rpc.Protocol) string {
	t.Helper()
	cert, err := loadOrGenerateCert("", "", "kbfs-test")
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
				_ = srv.Register(proto)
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

// TestEmulatorRoundTrip starts the server on a random local port, connects via
// a real go-framed-msgpack-rpc client, exercises a put/get/ping cycle, and
// asserts the data round-trips. This verifies the wire format matches what an
// unmodified Keybase client expects.
func TestEmulatorRoundTrip(t *testing.T) {
	store := NewStore()
	addr := startTestServer(t, keybase1.BlockProtocol(newBlockServer(store)))
	cli, closer := dialTestClient(t, addr)
	defer closer()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Ping
	var pingRes keybase1.BlockPingResponse
	if err := cli.Call(ctx, "keybase.1.block.blockPing", nil, &pingRes, 0); err != nil {
		t.Fatalf("blockPing: %v", err)
	}

	// 2. Put a block
	bid := keybase1.BlockIdCombo{BlockHash: "deadbeef00000000000000000000000000000000000000000000000000000000"}
	putArg := [1]keybase1.PutBlockArg{{
		Bid:      bid,
		Folder:   "test-folder",
		BlockKey: "test-key",
		Buf:      []byte("hello kbfs emulator"),
	}}
	if err := cli.Call(ctx, "keybase.1.block.putBlock", &putArg, nil, 0); err != nil {
		t.Fatalf("putBlock: %v", err)
	}
	if got := store.Count(); got != 1 {
		t.Fatalf("store.Count = %d, want 1", got)
	}

	// 3. Get the block back
	getArg := [1]keybase1.GetBlockArg{{Bid: bid, Folder: "test-folder", SizeOnly: false}}
	var getRes keybase1.GetBlockRes
	if err := cli.Call(ctx, "keybase.1.block.getBlock", &getArg, &getRes, 0); err != nil {
		t.Fatalf("getBlock: %v", err)
	}
	if string(getRes.Buf) != "hello kbfs emulator" {
		t.Fatalf("getBlock returned %q, want %q", string(getRes.Buf), "hello kbfs emulator")
	}
	if getRes.Status != keybase1.BlockStatus_LIVE {
		t.Fatalf("getBlock status = %v, want LIVE", getRes.Status)
	}
}

// TestMDServerRoundTrip exercises a put/get cycle on the metadata service over
// the same wire format the upstream client uses (keybase.1.metadata).
func TestMDServerRoundTrip(t *testing.T) {
	store := NewMDStore()
	addr := startTestServer(t, keybase1.MetadataProtocol(newMDServer(store, NewKeyHalfStore())))
	cli, closer := dialTestClient(t, addr)
	defer closer()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Ping2 — returns timestamp
	var pingRes keybase1.PingResponse
	if err := cli.Call(ctx, "keybase.1.metadata.ping2", nil, &pingRes, 0); err != nil {
		t.Fatalf("ping2: %v", err)
	}
	if pingRes.Timestamp == 0 {
		t.Fatalf("ping2 returned zero timestamp")
	}

	// 2. PutMetadata
	mdBlock := keybase1.MDBlock{Version: 1, Timestamp: 1000, Block: []byte("emulator-md-payload-v1")}
	folderID := folderIDFromArg(keybase1.PutMetadataArg{MdBlock: mdBlock})
	putArg := [1]keybase1.PutMetadataArg{{
		MdBlock:         mdBlock,
		WriterKeyBundle: keybase1.KeyBundle{Version: 1, Bundle: []byte("writer-bundle")},
		ReaderKeyBundle: keybase1.KeyBundle{Version: 1, Bundle: []byte("reader-bundle")},
	}}
	if err := cli.Call(ctx, "keybase.1.metadata.putMetadata", &putArg, nil, 0); err != nil {
		t.Fatalf("putMetadata: %v", err)
	}
	if store.FolderCount() != 1 {
		t.Fatalf("folder count = %d, want 1", store.FolderCount())
	}

	// 3. GetMetadata for that folder — startRev=0, stopRev=0 returns latest only
	getArg := [1]keybase1.GetMetadataArg{{FolderID: folderID}}
	var getRes keybase1.MetadataResponse
	if err := cli.Call(ctx, "keybase.1.metadata.getMetadata", &getArg, &getRes, 0); err != nil {
		t.Fatalf("getMetadata: %v", err)
	}
	if getRes.FolderID != folderID {
		t.Fatalf("folder mismatch: got %q want %q", getRes.FolderID, folderID)
	}
	if len(getRes.MdBlocks) != 1 {
		t.Fatalf("got %d blocks, want 1", len(getRes.MdBlocks))
	}
	if string(getRes.MdBlocks[0].Block) != "emulator-md-payload-v1" {
		t.Fatalf("payload mismatch: %q", string(getRes.MdBlocks[0].Block))
	}

	// 4. GetKeyBundles — should return what we PutMetadata'd
	kbArg := [1]keybase1.GetKeyBundlesArg{{FolderID: folderID}}
	var kbRes keybase1.KeyBundleResponse
	if err := cli.Call(ctx, "keybase.1.metadata.getKeyBundles", &kbArg, &kbRes, 0); err != nil {
		t.Fatalf("getKeyBundles: %v", err)
	}
	if string(kbRes.WriterBundle.Bundle) != "writer-bundle" {
		t.Fatalf("writer bundle: %q", string(kbRes.WriterBundle.Bundle))
	}
	if string(kbRes.ReaderBundle.Bundle) != "reader-bundle" {
		t.Fatalf("reader bundle: %q", string(kbRes.ReaderBundle.Bundle))
	}

	// 5. Lock / ReleaseLock
	lockArg := [1]keybase1.LockArg{{FolderID: folderID, LockID: 42}}
	if err := cli.Call(ctx, "keybase.1.metadata.lock", &lockArg, nil, 0); err != nil {
		t.Fatalf("lock: %v", err)
	}
	releaseArg := [1]keybase1.ReleaseLockArg{{FolderID: folderID, LockID: 42}}
	if err := cli.Call(ctx, "keybase.1.metadata.releaseLock", &releaseArg, nil, 0); err != nil {
		t.Fatalf("releaseLock: %v", err)
	}
}
