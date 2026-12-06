// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"testing"

	chat1 "github.com/keybase/client/go/protocol/chat1"
)

// TestGetUnreadlineRemoteReal verifies GetUnreadlineRemote reports the first
// message after the caller's read pointer (was a stub that always returned an
// empty result / "nothing unread").
func TestGetUnreadlineRemoteReal(t *testing.T) {
	store := NewStore()
	remote := newChatRemote(store)
	ctx := asUser(aliceUIDHex)

	triple := chat1.ConversationIDTriple{
		Tlfid:     chat1.TLFID([]byte("unreadline-tlf")),
		TopicType: chat1.TopicType_CHAT,
		TopicID:   chat1.TopicID([]byte("unreadline-topic")),
	}
	_, convID := store.NewConversation(triple, chat1.ConversationMembersType_IMPTEAMNATIVE)

	post := func() {
		t.Helper()
		if _, err := store.Post(convID, chat1.MessageBoxed{
			ClientHeader: chat1.MessageClientHeader{Conv: triple, MessageType: chat1.MessageType_TEXT, Sender: mustHex(aliceUIDHex)},
		}); err != nil {
			t.Fatalf("Post: %v", err)
		}
	}

	unreadline := func(readMsgID chat1.MessageID) *chat1.MessageID {
		t.Helper()
		res, err := remote.GetUnreadlineRemote(ctx, chat1.GetUnreadlineRemoteArg{
			ConvID: convID, ReadMsgID: readMsgID,
		})
		if err != nil {
			t.Fatalf("GetUnreadlineRemote: %v", err)
		}
		return res.UnreadlineID
	}

	// Empty conversation → nothing unread.
	if got := unreadline(0); got != nil {
		t.Fatalf("empty conv: unreadline = %v, want nil", got)
	}

	// Post 3 messages (IDs 1,2,3).
	post()
	post()
	post()

	// Read pointer at 0 → first unread is message 1.
	if got := unreadline(0); got == nil || *got != 1 {
		t.Fatalf("readMsgID=0: unreadline = %v, want 1", got)
	}
	// Read pointer at 1 → first unread is message 2.
	if got := unreadline(1); got == nil || *got != 2 {
		t.Fatalf("readMsgID=1: unreadline = %v, want 2", got)
	}
	// Caught up (read the last message) → nothing unread.
	if got := unreadline(3); got != nil {
		t.Fatalf("readMsgID=3 (caught up): unreadline = %v, want nil", got)
	}

	// Unknown conversation → nil, no panic.
	if got := remoteUnreadlineUnknown(t, remote, ctx); got != nil {
		t.Fatalf("unknown conv: unreadline = %v, want nil", got)
	}
}

func remoteUnreadlineUnknown(t *testing.T, remote *chatRemote, ctx context.Context) *chat1.MessageID {
	t.Helper()
	res, err := remote.GetUnreadlineRemote(ctx, chat1.GetUnreadlineRemoteArg{
		ConvID: chat1.ConversationID([]byte("nonexistent-conv-id")), ReadMsgID: 0,
	})
	if err != nil {
		t.Fatalf("GetUnreadlineRemote(unknown): %v", err)
	}
	return res.UnreadlineID
}
