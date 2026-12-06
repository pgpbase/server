// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"testing"
	"time"
)

// TestMerkleCtimeAdvancesPerRoot: a root minted later carries a later ctime
// than one restored from an old snapshot, and an earlier root keeps its own.
func TestMerkleCtimeAdvancesPerRoot(t *testing.T) {
	m := NewMerkleSigner(NewUserStore())
	m.mu.Lock()
	m.ctime = time.Now().Add(-10 * 24 * time.Hour).Unix() // an install from 10 days ago
	m.mu.Unlock()
	if _, err := m.RecordMutation(`{"t":1}`); err != nil {
		t.Fatal(err)
	}
	first := rootCtime(t, m, 1)
	if age := time.Now().Unix() - first; age > 60 {
		t.Fatalf("new root ctime is %ds old, want now", age)
	}
	m.mu.Lock()
	m.ctime = first + 100 // pretend the clock moved on
	m.mu.Unlock()
	if _, err := m.RecordMutation(`{"t":1}`); err != nil {
		t.Fatal(err)
	}
	if second := rootCtime(t, m, 2); second < first {
		t.Fatalf("ctime went backwards: %d after %d", second, first)
	}
	if again := rootCtime(t, m, 1); again != first {
		t.Fatalf("root 1 ctime changed from %d to %d", first, again)
	}
}

func rootCtime(t *testing.T, m *MerkleSigner, seqno int64) int64 {
	t.Helper()
	m.mu.Lock()
	payload := m.rootHistory[seqno]
	m.mu.Unlock()
	var p struct {
		Ctime int64 `json:"ctime"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatalf("root %d payload: %v", seqno, err)
	}
	return p.Ctime
}
