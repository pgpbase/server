// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package blobstore keeps opaque byte objects (KBFS blocks, chat attachments)
// outside the process: in a local directory or in an S3-compatible bucket.
//
// Objects are addressed by slash-separated keys made of [A-Za-z0-9._-]
// segments. Callers pick keys; the store never interprets them.
package blobstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// ErrNotFound is returned by Get when no object has the key.
var ErrNotFound = errors.New("blobstore: object not found")

// Store holds objects by key. Implementations are safe for concurrent use.
type Store interface {
	Put(ctx context.Context, key string, data []byte) error
	// Get returns ErrNotFound (possibly wrapped) when the key is absent.
	Get(ctx context.Context, key string) ([]byte, error)
	// Delete succeeds when the key is already absent.
	Delete(ctx context.Context, key string) error
	// String describes the store for logs. It never includes credentials.
	String() string
}

var segmentRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidKey reports whether key is a non-empty run of safe segments with no
// "." or ".." segment, so it maps onto a file path and an S3 key the same way.
func ValidKey(key string) bool {
	if key == "" {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "." || seg == ".." || !segmentRE.MatchString(seg) {
			return false
		}
	}
	return true
}

// Open builds a store from a spec. It returns (nil, nil) for "" and "memory",
// which mean "keep objects in the process's own snapshot".
//
//	fs                  <defaultDir>
//	fs:<dir>            a local directory
//	s3://bucket[/prefix]
//
// S3 settings come from the environment: S3_ENDPOINT (e.g.
// http://127.0.0.1:3900; default https://s3.<region>.amazonaws.com),
// S3_REGION (default us-east-1), AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY.
// Requests are path-style, which every self-hosted S3 server accepts.
func Open(spec, defaultDir string) (Store, error) {
	switch {
	case spec == "" || spec == "memory":
		return nil, nil
	case spec == "fs":
		if defaultDir == "" {
			return nil, fmt.Errorf("blobstore: spec %q needs a directory (fs:<dir>) when there is no -state-dir", spec)
		}
		return NewFS(defaultDir)
	case strings.HasPrefix(spec, "fs:"):
		return NewFS(strings.TrimPrefix(spec, "fs:"))
	case strings.HasPrefix(spec, "s3://"):
		rest := strings.TrimPrefix(spec, "s3://")
		bucket, prefix, _ := strings.Cut(rest, "/")
		if bucket == "" {
			return nil, fmt.Errorf("blobstore: spec %q has no bucket", spec)
		}
		region := os.Getenv("S3_REGION")
		if region == "" {
			region = "us-east-1"
		}
		endpoint := os.Getenv("S3_ENDPOINT")
		if endpoint == "" {
			endpoint = "https://s3." + region + ".amazonaws.com"
		}
		ak, sk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
		if ak == "" || sk == "" {
			return nil, fmt.Errorf("blobstore: %s needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY", spec)
		}
		s, err := NewS3(S3Config{Endpoint: endpoint, Region: region, Bucket: bucket, AccessKey: ak, SecretKey: sk})
		if err != nil {
			return nil, err
		}
		return WithPrefix(s, strings.Trim(prefix, "/")), nil
	default:
		return nil, fmt.Errorf("blobstore: unknown spec %q (want memory, fs, fs:<dir> or s3://bucket[/prefix])", spec)
	}
}

// DefaultDir is where "fs" puts objects for a process with this state dir.
func DefaultDir(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	return filepath.Join(stateDir, "blobs")
}

// WithPrefix returns a store that prepends prefix+"/" to every key, so several
// processes can share one bucket. An empty prefix returns s unchanged.
func WithPrefix(s Store, prefix string) Store {
	if s == nil || prefix == "" {
		return s
	}
	return prefixed{s: s, p: prefix + "/"}
}

type prefixed struct {
	s Store
	p string
}

func (p prefixed) Put(ctx context.Context, k string, d []byte) error { return p.s.Put(ctx, p.p+k, d) }
func (p prefixed) Get(ctx context.Context, k string) ([]byte, error) { return p.s.Get(ctx, p.p+k) }
func (p prefixed) Delete(ctx context.Context, k string) error        { return p.s.Delete(ctx, p.p+k) }
func (p prefixed) String() string                                    { return p.s.String() + "/" + strings.TrimSuffix(p.p, "/") }

// Memory keeps objects in a map. Its contents can be saved and restored with
// Snapshot/Restore by a process that persists its own state.
type Memory struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func NewMemory() *Memory { return &Memory{m: map[string][]byte{}} }

func (s *Memory) Put(_ context.Context, key string, data []byte) error {
	if !ValidKey(key) {
		return fmt.Errorf("blobstore: invalid key %q", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte{}, data...)
	return nil
}

func (s *Memory) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.m[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	return append([]byte{}, b...), nil
}

func (s *Memory) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

func (s *Memory) String() string { return "memory" }

// Snapshot returns a copy of every object.
func (s *Memory) Snapshot() map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out
}

// Restore replaces the contents.
func (s *Memory) Restore(m map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = make(map[string][]byte, len(m))
	for k, v := range m {
		s.m[k] = v
	}
}
