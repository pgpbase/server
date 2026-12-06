// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"testing"

	chat1 "github.com/keybase/client/go/protocol/chat1"
)

func TestChatStorePersistence(t *testing.T) {
	src := NewStore()
	triple := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID([]byte("persist-tlfid")),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte("persist-topic")),
	}
	_, convID := src.NewConversation(triple, chat1.ConversationMembersType_IMPTEAMNATIVE)
	for i, body := range []string{"first", "second", "third"} {
		if _, err := src.Post(convID, chat1.MessageBoxed{
			Version:        chat1.MessageBoxedVersion_V1,
			ClientHeader:   chat1.MessageClientHeader{Conv: triple, MessageType: chat1.MessageType_TEXT, TlfName: "persist"},
			BodyCiphertext: chat1.EncryptedData{V: 1, E: []byte(body)},
		}); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snap) < 100 {
		t.Fatalf("snapshot suspiciously small: %d bytes", len(snap))
	}

	dst := NewStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if dst.Count() != 1 {
		t.Fatalf("restored conv count = %d, want 1", dst.Count())
	}
	got, err := dst.Thread(convID, 0)
	if err != nil {
		t.Fatalf("thread: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("restored messages = %d, want 3", len(got))
	}
	// Newest-first ordering.
	wantBodies := []string{"third", "second", "first"}
	for i, m := range got {
		if string(m.BodyCiphertext.E) != wantBodies[i] {
			t.Fatalf("msg %d body = %q, want %q", i, string(m.BodyCiphertext.E), wantBodies[i])
		}
	}

	// Next post should resume at MsgID #4, proving nextMsgID survived.
	hdr, err := dst.Post(convID, chat1.MessageBoxed{
		Version:        chat1.MessageBoxedVersion_V1,
		ClientHeader:   chat1.MessageClientHeader{Conv: triple},
		BodyCiphertext: chat1.EncryptedData{V: 1, E: []byte("fourth")},
	})
	if err != nil {
		t.Fatalf("post after restore: %v", err)
	}
	if hdr.MessageID != 4 {
		t.Fatalf("nextMsgID after restore = %d, want 4", hdr.MessageID)
	}
}

func TestAttachmentStorePersistence(t *testing.T) {
	src := NewAttachmentStore()
	src.Put("emulator", "cat.jpg", []byte("\xff\xd8\xff\xe0 fake jpeg bytes"))
	src.Put("emulator", "doc.pdf", []byte("%PDF-1.4 fake"))
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	dst := NewAttachmentStore()
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if dst.Count() != 2 {
		t.Fatalf("count = %d, want 2", dst.Count())
	}
	got, ok := dst.Get("emulator", "cat.jpg")
	if !ok || string(got) != "\xff\xd8\xff\xe0 fake jpeg bytes" {
		t.Fatalf("cat.jpg round-trip: ok=%v len=%d", ok, len(got))
	}
}
