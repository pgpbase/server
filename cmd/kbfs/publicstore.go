// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"sync"
)

// PublicFile is one file in a user's public folder. Path is a clean,
// slash-separated relative path (no leading slash), e.g. "photos/cat.txt".
// Content is JSON-encoded as base64 (Go's default for []byte).
type PublicFile struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
	MTime   int64  `json:"mtime"` // unix seconds
}

// PublicStore holds per-user public-folder file trees, served to kbfs-public
// (the public-pages frontend) over the /__emulator/public/* admin surface.
// Directories are implicit — derived from file paths. Thread-safe;
// snapshot/restore for -state-dir persistence (public.json).
//
// This is a deliberately simple fixture store: the emulator answers
// username -> tree -> file-bytes authoritatively from what was seeded into it,
// rather than decoding real (opaque, encrypted) KBFS blocks. Decoding real
// public-TLF blocks is a separate, deferred effort with no oracle until a real
// daemon writes /keybase/public/* into the store. See the kbfs-public
// EmulatorRPC source (internal/source/emulator.go) for the consuming side.
type PublicStore struct {
	mu    sync.RWMutex
	users map[string]map[string]PublicFile // user -> cleanPath -> file
}

func NewPublicStore() *PublicStore {
	return &PublicStore{users: make(map[string]map[string]PublicFile)}
}

// nodeKind classifies a path within a user's tree.
type nodeKind int

const (
	kindMissing nodeKind = iota
	kindFile
	kindDir
)

// cleanRel normalizes a path to a clean relative path under a virtual root so
// ".." can't escape the folder. Returns ("", false) for empty/escaping/NUL.
func cleanRel(p string) (string, bool) {
	if strings.ContainsRune(p, 0) {
		return "", false
	}
	c := strings.TrimPrefix(path.Clean("/"+p), "/")
	if c == "" || c == "." {
		return "", false
	}
	return c, true
}

// validPublicUser mirrors the kbfs-public username constraint: 2-16 chars of
// lowercase letters, digits, underscore. Enforced on both ends of the seam.
func validPublicUser(s string) bool {
	if len(s) < 2 || len(s) > 16 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '_':
		default:
			return false
		}
	}
	return true
}

// Seed replaces user's entire public folder with the given files. Paths are
// cleaned; empty/escaping ones are dropped. Returns the count stored.
func (s *PublicStore) Seed(user string, files []PublicFile) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	tree := make(map[string]PublicFile, len(files))
	for _, f := range files {
		rel, ok := cleanRel(f.Path)
		if !ok {
			continue
		}
		f.Path = rel
		tree[rel] = f
	}
	// Resolve file/directory name collisions with directory-wins precedence: if
	// a path is both a file ("a") and a directory prefix of another ("a/b"),
	// drop the file key. Otherwise List would emit two children named "a" (a dir
	// and a file) and the advertised "a/" dir would be a dead link (classify
	// resolves "a" to the file, so List("a") 404s and "a/b" is unreachable by
	// navigation). A real KBFS tree can't collide a file and a dir on one name,
	// but the seed endpoint accepts arbitrary fixtures (and cleanRel clamps ".."
	// rather than rejecting), so enforce the invariant at this authoritative
	// boundary. O(n^2) is fine for a fixture seed.
	for p := range tree {
		prefix := p + "/"
		for q := range tree {
			if strings.HasPrefix(q, prefix) {
				delete(tree, p)
				break
			}
		}
	}
	s.users[user] = tree
	return len(tree)
}

// pubEntry is the wire shape for stat/list entries (matches the kbfs-public
// EmulatorRPC wireEntry: name/is_dir/size/mtime).
type pubEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

// ListUsers returns users with at least one file, sorted.
func (s *PublicStore) ListUsers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.users))
	for u, tree := range s.users {
		if len(tree) > 0 {
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// classify resolves rel within tree to a file, an (implicit) directory, or
// missing. Caller holds the lock.
func classify(tree map[string]PublicFile, rel string) (nodeKind, PublicFile) {
	if rel == "" {
		if len(tree) > 0 {
			return kindDir, PublicFile{}
		}
		return kindMissing, PublicFile{}
	}
	if f, ok := tree[rel]; ok {
		return kindFile, f
	}
	prefix := rel + "/"
	for p := range tree {
		if strings.HasPrefix(p, prefix) {
			return kindDir, PublicFile{}
		}
	}
	return kindMissing, PublicFile{}
}

// Stat returns the entry for rel. ok=false means not found. For the root
// (rel==""), the entry name is the username (mirrors LocalDir, where the dir's
// own name is the username).
func (s *PublicStore) Stat(user, rel string) (pubEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tree, ok := s.users[user]
	if !ok {
		return pubEntry{}, false
	}
	kind, f := classify(tree, rel)
	switch kind {
	case kindFile:
		return pubEntry{Name: path.Base(rel), Size: int64(len(f.Content)), MTime: f.MTime}, true
	case kindDir:
		name := user
		if rel != "" {
			name = path.Base(rel)
		}
		return pubEntry{Name: name, IsDir: true}, true
	default:
		return pubEntry{}, false
	}
}

// List returns the immediate children of rel. found=false means rel doesn't
// exist or isn't a directory (a file → not-a-dir → handler 404s, matching
// LocalDir's ENOTDIR→ErrNotFound). Dirs sort above files, alpha within group;
// dotfiles are hidden (mirrors LocalDir).
func (s *PublicStore) List(user, rel string) ([]pubEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tree, ok := s.users[user]
	if !ok {
		return nil, false
	}
	if kind, _ := classify(tree, rel); kind != kindDir {
		return nil, false
	}
	prefix := ""
	if rel != "" {
		prefix = rel + "/"
	}
	seenDir := map[string]bool{}
	var out []pubEntry
	for p, f := range tree {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		sub := p[len(prefix):]
		if sub == "" {
			continue
		}
		if i := strings.IndexByte(sub, '/'); i >= 0 {
			name := sub[:i]
			if name == "" || strings.HasPrefix(name, ".") || seenDir[name] {
				continue
			}
			seenDir[name] = true
			out = append(out, pubEntry{Name: name, IsDir: true})
			continue
		}
		if strings.HasPrefix(sub, ".") {
			continue
		}
		out = append(out, pubEntry{Name: sub, Size: int64(len(f.Content)), MTime: f.MTime})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, true
}

// Open resolves rel for a file read. The returned kind tells the handler
// whether a non-file is a directory (→ ErrInvalid/400, matching LocalDir's
// Open-of-dir) or truly absent (→ 404).
func (s *PublicStore) Open(user, rel string) (PublicFile, nodeKind) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tree, ok := s.users[user]
	if !ok {
		return PublicFile{}, kindMissing
	}
	kind, f := classify(tree, rel)
	return f, kind
}

// Snapshot serializes the whole store as JSON for -state-dir persistence.
func (s *PublicStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(s.users)
}

// Restore replaces the store's contents from a Snapshot.
func (s *PublicStore) Restore(data []byte) error {
	var users map[string]map[string]PublicFile
	if err := json.Unmarshal(data, &users); err != nil {
		return err
	}
	if users == nil {
		users = make(map[string]map[string]PublicFile)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users = users
	return nil
}
