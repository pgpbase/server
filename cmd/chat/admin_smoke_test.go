// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	chat1 "github.com/keybase/client/go/protocol/chat1"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
	"github.com/keybase/go-framed-msgpack-rpc/rpc"
)

// TestBrokerStateAdminEndpoint round-trips the new /__emulator/broker_state
// admin endpoint: after a BroadcastChatActivity, GET broker_state?uid=<member>
// returns one delivery record describing it.
func TestBrokerStateAdminEndpoint(t *testing.T) {
	broker := NewBroker()
	store := NewStore()
	srv := httptest.NewServer(http.StripPrefix("/__emulator", emulatorAdminHandler(broker, store, NewGregorStore())))
	defer srv.Close()

	const aliceUID = "2bd806c97f0e00af1a1fc3328fa76319"

	// Empty UID baseline.
	got := fetchBrokerState(t, srv.URL+"/__emulator/broker_state?uid="+aliceUID)
	if got["count"].(float64) != 0 {
		t.Fatalf("expected 0 deliveries on a fresh broker, got %v", got["count"])
	}

	// Trigger a broadcast with alice as a member. The MessageBoxed + InboxVers
	// values feed the OOBM body payload; the admin endpoint only cares about
	// the delivery record (conv_id, msg_id, ctime), so zero values are fine.
	convID := chat1.ConversationID([]byte{0xaa, 0xbb, 0xcc, 0xdd})
	broker.BroadcastChatActivity(convID, chat1.MessageID(42), chat1.MessageBoxed{}, func(string) chat1.InboxVers { return 0 }, []string{aliceUID}, nil)

	got = fetchBrokerState(t, srv.URL+"/__emulator/broker_state?uid="+aliceUID)
	if got["count"].(float64) != 1 {
		t.Fatalf("expected 1 delivery after broadcast, got %v", got["count"])
	}
	delivs := got["deliveries"].([]interface{})
	first := delivs[0].(map[string]interface{})
	if first["msg_id"].(float64) != 42 {
		t.Fatalf("expected msg_id=42, got %v", first["msg_id"])
	}
	if first["conv_id"] != convID.String() {
		t.Fatalf("expected conv_id=%s, got %v", convID.String(), first["conv_id"])
	}

	// A non-member UID still has zero deliveries.
	got = fetchBrokerState(t, srv.URL+"/__emulator/broker_state?uid=81b637d8fcd2c6da6359e6963113a119")
	if got["count"].(float64) != 0 {
		t.Fatalf("non-member should have 0 deliveries, got %v", got["count"])
	}

	// Missing uid query param → 400.
	resp, _ := http.Get(srv.URL + "/__emulator/broker_state")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing uid: want 400, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func fetchBrokerState(t *testing.T, url string) map[string]interface{} {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d: %s", url, resp.StatusCode, string(b))
	}
	var out map[string]interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("decode %s: %v (body=%s)", url, err, string(b))
	}
	return out
}

// fakeOutgoing collects the messages a connection was sent.
type fakeOutgoing struct{ got chan gregor1.Message }

// rpcRecorder is the client side of a fake connection: it hands every
// gregor.1.outgoing.broadcastMessage argument to its fakeOutgoing.
type rpcRecorder struct{ f fakeOutgoing }

func (r rpcRecorder) Call(_ context.Context, _ string, arg any, _ any, _ time.Duration) error {
	if a, ok := arg.([]any); ok && len(a) == 1 {
		arg = a[0]
	}
	if a, ok := arg.(gregor1.BroadcastMessageArg); ok {
		r.f.got <- a.M
	}
	return nil
}

func (r rpcRecorder) CallCompressed(ctx context.Context, m string, arg any, res any, _ rpc.CompressionType, t time.Duration) error {
	return r.Call(ctx, m, arg, res, t)
}

func (r rpcRecorder) Notify(context.Context, string, any, time.Duration) error { return nil }

// TestGregorItemAdminEndpoint: POST /gregor_item stores the item for Sync
// and pushes it in-band only to connections authenticated as that uid.
func TestGregorItemAdminEndpoint(t *testing.T) {
	broker := NewBroker()
	broker.authRequired = true
	gs := NewGregorStore()
	srv := httptest.NewServer(http.StripPrefix("/__emulator", emulatorAdminHandler(broker, NewStore(), gs)))
	defer srv.Close()

	const uid, other = "2bd806c97f0e00af1a1fc3328fa76319", "3bd806c97f0e00af1a1fc3328fa76319"
	mine, theirs, anon := fakeOutgoing{make(chan gregor1.Message, 1)}, fakeOutgoing{make(chan gregor1.Message, 1)}, fakeOutgoing{make(chan gregor1.Message, 1)}
	broker.SetUID(broker.Register(gregor1.OutgoingClient{Cli: rpcRecorder{mine}}), uid)
	broker.SetUID(broker.Register(gregor1.OutgoingClient{Cli: rpcRecorder{theirs}}), other)
	broker.Register(gregor1.OutgoingClient{Cli: rpcRecorder{anon}})

	resp, err := http.Post(srv.URL+"/__emulator/gregor_item", "application/json",
		strings.NewReader(`{"uid":"`+uid+`","category":"kbfs.favorites","body":"{}"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	select {
	case m := <-mine.got:
		if c := m.Ibm_.StateUpdate_.Creation_.Category_; c != "kbfs.favorites" {
			t.Fatalf("category %q", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no in-band message for the uid's connection")
	}
	select {
	case <-theirs.got:
		t.Fatal("another user's connection got the item")
	case <-anon.got:
		t.Fatal("an unauthenticated connection got the item")
	case <-time.After(200 * time.Millisecond):
	}
	if msgs := gs.SyncSince(uid, 0); len(msgs) != 1 {
		t.Fatalf("Sync returned %d messages, want 1", len(msgs))
	}
}

// TestGregorItemAdminEndpointKeyed: a keyed item (a team.change for one
// team) replaces only the earlier item with the same category and key; an
// unkeyed item replaces the whole category.
func TestGregorItemAdminEndpointKeyed(t *testing.T) {
	gs := NewGregorStore()
	srv := httptest.NewServer(http.StripPrefix("/__emulator", emulatorAdminHandler(NewBroker(), NewStore(), gs)))
	defer srv.Close()
	const uid = "2bd806c97f0e00af1a1fc3328fa76319"
	post := func(category, body, key string) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"uid": uid, "category": category, "body": body, "key": key})
		resp, err := http.Post(srv.URL+"/__emulator/gregor_item", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	bodies := func() map[string]bool {
		out := map[string]bool{}
		for _, m := range gs.SyncSince(uid, 0) {
			c := m.StateUpdate_.Creation_
			out[string(c.Category_)+" "+string(c.Body_)] = true
		}
		return out
	}
	post("team.change", "a1", "teamA")
	post("team.change", "b1", "teamB")
	post("team.change", "a2", "teamA")
	post("team.exit", "a", "teamA")
	got := bodies()
	want := map[string]bool{"team.change a2": true, "team.change b1": true, "team.exit a": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("items %v, want %v", got, want)
	}
	post("team.change", "c", "")
	got = bodies()
	want = map[string]bool{"team.change c": true, "team.exit a": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after unkeyed item: %v, want %v", got, want)
	}
}
