// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadMerkleSeed: a missing file gets a random seed that changes the KID
// and survives a reload; a malformed file is refused.
func TestLoadMerkleSeed(t *testing.T) {
	saved := emulatorMerkleSeed
	defer func() { emulatorMerkleSeed = saved }()
	builtin := MerkleKIDHex()

	path := filepath.Join(t.TempDir(), "merkle.seed")
	created, err := loadMerkleSeed(path)
	if err != nil || !created {
		t.Fatalf("first load: created=%v err=%v", created, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("seed file mode %v", fi.Mode().Perm())
	}
	generated := MerkleKIDHex()
	if generated == builtin {
		t.Fatal("generated key equals the built-in one")
	}
	emulatorMerkleSeed = saved
	if created, err := loadMerkleSeed(path); err != nil || created || MerkleKIDHex() != generated {
		t.Fatalf("reload: created=%v err=%v", created, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.seed")
	_ = os.WriteFile(bad, []byte("not hex"), 0o600)
	if _, err := loadMerkleSeed(bad); err == nil {
		t.Fatal("malformed seed accepted")
	}
}
