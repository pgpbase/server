// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

// probeKBFSMerkleRoot (Step 4a): the kbfs server builds its KBFS merkle
// roots and commits them into the api's signed main merkle root
// (body.kbfs.private, base64 of the msgpack kbfsmd.MerkleRoot), the bytes
// the daemon's VerifyMerkleRootAndKBFS compares with what findNextMD
// serves. The probe waits for the private root, checks it decodes as the
// daemon decodes it and is the root kbfs serves from getMerkleRootLatest,
// then has alice's daemon load a user (`keybase id alice`), which fetches
// and verifies a signed main root carrying it. (The harness daemons'
// `simplefs write` does not reach the md server within the scenario, so
// the tree may still be the empty one kbfs builds at start; folder leaves
// and findNextMD paths are covered by cmd/kbfs/merkle_test.go.)
func probeKBFSMerkleRoot(ctx context.Context, h *harness) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	codec := kbfscodec.NewMsgpack()
	var root kbfsmd.MerkleRoot
	var rootBytes []byte
	deadline := time.Now().Add(30 * time.Second)
	for {
		raw, err := mainRootKBFSPrivate(ctx, h)
		if err == nil && len(raw) > 0 {
			var r kbfsmd.MerkleRoot
			if err := codec.Decode(raw, &r); err != nil {
				return fmt.Errorf("body.kbfs.private does not decode as a kbfsmd.MerkleRoot: %w", err)
			}
			if r.SeqNo >= 1 {
				root, rootBytes = r, raw
				break
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no KBFS private root in the main merkle root after 30s (last error %v)", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if root.Version != kbfsmd.MerkleRootVersion || root.TreeID != keybase1.MerkleTreeID_KBFS_PRIVATE || root.EPubKey == nil || root.Nonce == nil || len(root.Hash) != 64 {
		return fmt.Errorf("KBFS private root malformed: %+v", root)
	}

	// The kbfs server's own latest private root (anonymous call; the
	// merkle roots need no session) must be what the main root carries,
	// or a later one.
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", "localhost:"+portKBFSMD)
	if err != nil {
		return err
	}
	defer conn.Close()
	xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
	md := keybase1.MetadataClient{Cli: rpc.NewClient(xp, nil, nil)}
	latest, err := md.GetMerkleRootLatest(ctx, keybase1.MerkleTreeID_KBFS_PRIVATE)
	if err != nil {
		return fmt.Errorf("kbfs getMerkleRootLatest: %w", err)
	}
	var kr kbfsmd.MerkleRoot
	if err := codec.Decode(latest.Root, &kr); err != nil {
		return err
	}
	if kr.SeqNo < root.SeqNo || (kr.SeqNo == root.SeqNo && !bytes.Equal(latest.Root, rootBytes)) {
		return fmt.Errorf("kbfs serves private root %d, main merkle root carries %d (or different bytes)", kr.SeqNo, root.SeqNo)
	}

	out, errOut, err := runCLI(ctx, h.f.keybaseBin, h.aliceHome, nil, "id", "alice")
	if err != nil {
		return fmt.Errorf("keybase id alice after the KBFS root: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: KBFS private merkle root %d (%x...) committed in the signed main merkle root and served by kbfs; daemon accepts the root", root.SeqNo, root.Hash[:8])
	return nil
}

// mainRootKBFSPrivate is body.kbfs.private.root of the api's current main
// merkle root, decoded.
func mainRootKBFSPrivate(ctx context.Context, h *harness) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.apiURL()+"/_/api/1.0/merkle/root.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var env struct {
		PayloadJSON string `json:"payload_json"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	var p struct {
		Body struct {
			Kbfs struct {
				Private struct {
					Root string `json:"root"`
				} `json:"private"`
			} `json:"kbfs"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(env.PayloadJSON), &p); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(p.Body.Kbfs.Private.Root)
}
