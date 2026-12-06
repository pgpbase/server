// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/keybase/client/go/kbfs/kbfsblock"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

// TestServerErrorsReachDaemonAsStatus: an md server error must arrive over
// the wire as a keybase1.Status the daemon's kbfsmd.ServerErrorUnwrapper
// decodes, and leave the connection usable. rpc.Server.Register drops the
// protocol's own WrapError, so with rpc.NewServer(xp, nil) the error went
// out as a string, the daemon failed to decode the response and dropped the
// connection, and libkbfs retried the refused putMetadata forever (a real
// daemon's `keybase fs write` to a team folder hung).
func TestServerErrorsReachDaemonAsStatus(t *testing.T) {
	calls := 0
	p := rpc.Protocol{Name: "keybase.1.metadata", Methods: map[string]rpc.ServeHandlerDescription{
		"putMetadata": {
			MakeArg: func() any { return new([1]keybase1.PutMetadataArg) },
			Handler: func(context.Context, any) (any, error) {
				calls++
				return nil, kbfsmd.ServerErrorBadRequest{Reason: "nope"}
			},
		},
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
		srv := newRPCServer(xp, wrapMDError)
		_ = srv.Register(requireAuth(p, newAuthSession(kbfsmd.ServerTokenServer, kbfsmd.ServerTokenExpireIn, ""), map[string]bool{"putMetadata": true}))
		<-srv.Run()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	xp := rpc.NewTransport(conn, rpc.NewSimpleLogFactory(nil, nil), nil, nil, rpc.DefaultMaxFrameLength)
	md := keybase1.MetadataClient{Cli: rpc.NewClient(xp, kbfsmd.ServerErrorUnwrapper{}, nil)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ { // the second call proves the connection survived
		err := md.PutMetadata(ctx, keybase1.PutMetadataArg{})
		var bad kbfsmd.ServerErrorBadRequest
		if !errors.As(err, &bad) || bad.Reason != "nope" {
			t.Fatalf("call %d: got %v (%T), want the server's bad-request error", i, err, err)
		}
	}
	if calls != 2 {
		t.Fatalf("handler ran %d times, want 2", calls)
	}
}

// TestPlainErrorsReachDaemonAsStatus: an error without a ToStatus method
// still goes out as each service's generic server error, which the
// daemon's unwrapper decodes, rather than a string it can't.
func TestPlainErrorsReachDaemonAsStatus(t *testing.T) {
	plain := errors.New("not authenticated")
	st, ok := wrapMDError(plain).(*keybase1.Status)
	if !ok || st.Code != kbfsmd.StatusCodeServerError {
		t.Fatalf("md: %#v", wrapMDError(plain))
	}
	var mdErr kbfsmd.ServerError
	if err, _ := (kbfsmd.ServerErrorUnwrapper{}).UnwrapError(st); !errors.As(err, &mdErr) || mdErr.Error() == "" {
		t.Fatalf("md status decodes to %v (%T)", err, err)
	}
	bst, ok := wrapBlockError(plain).(*keybase1.Status)
	if !ok || bst.Code != kbfsblock.StatusCodeServerError {
		t.Fatalf("block: %#v", wrapBlockError(plain))
	}
	var blockErr kbfsblock.ServerError
	if err, _ := (kbfsblock.ServerErrorUnwrapper{}).UnwrapError(bst); !errors.As(err, &blockErr) || blockErr.Msg != "not authenticated" {
		t.Fatalf("block status decodes to %v (%T)", err, err)
	}
	// Errors that already carry a status keep it.
	if st, ok := wrapMDError(kbfsmd.ServerErrorBadRequest{Reason: "x"}).(*keybase1.Status); !ok || st.Code != kbfsmd.StatusCodeServerErrorBadRequest {
		t.Fatalf("typed md error lost its status: %#v", st)
	}
}
