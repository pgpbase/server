// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestValidKey(t *testing.T) {
	for _, k := range []string{"a", "kbfs/blocks/ab/cd", "x.y-z_1"} {
		if !ValidKey(k) {
			t.Errorf("ValidKey(%q) = false", k)
		}
	}
	for _, k := range []string{"", "/a", "a/", "a//b", "../a", "a/./b", "a b", "a\\b", "ä"} {
		if ValidKey(k) {
			t.Errorf("ValidKey(%q) = true", k)
		}
	}
}

// exercise runs the same checks against any Store.
func exercise(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	key := "test/obj-" + hex.EncodeToString(rnd[:])
	data := make([]byte, 70000)
	_, _ = rand.Read(data)

	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get before Put: err = %v, want ErrNotFound", err)
	}
	if err := s.Put(ctx, key, data); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Get after Put: %d bytes, err %v", len(got), err)
	}
	if err := s.Put(ctx, key, []byte("v2")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if got, _ := s.Get(ctx, key); string(got) != "v2" {
		t.Fatalf("after overwrite got %q", got)
	}
	if err := s.Put(ctx, key+"-empty", []byte{}); err != nil {
		t.Fatalf("empty Put: %v", err)
	}
	if got, err := s.Get(ctx, key+"-empty"); err != nil || len(got) != 0 {
		t.Fatalf("empty Get: %q %v", got, err)
	}
	for _, k := range []string{key, key + "-empty"} {
		if err := s.Delete(ctx, k); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatalf("second Delete: %v", err)
	}
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete: err = %v", err)
	}
	if err := s.Put(ctx, "../escape", data); err == nil {
		t.Fatalf("Put accepted ../escape")
	}
}

func TestFS(t *testing.T) {
	s, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, s)
	exercise(t, WithPrefix(s, "kbfs"))
	exercise(t, NewMemory())
}

func TestOpen(t *testing.T) {
	if s, err := Open("memory", "/x"); s != nil || err != nil {
		t.Fatalf("memory: %v %v", s, err)
	}
	if _, err := Open("fs", ""); err == nil {
		t.Fatal("fs without dir accepted")
	}
	if _, err := Open("bogus", ""); err == nil {
		t.Fatal("bogus spec accepted")
	}
	dir := t.TempDir()
	s, err := Open("fs:"+dir, "")
	if err != nil || s.String() != "fs:"+dir {
		t.Fatalf("fs:dir: %v %v", s, err)
	}
}

// TestSigV4Vector checks the signer against the "GET Object" example in the
// AWS docs (sig-v4-header-based-auth).
func TestSigV4Vector(t *testing.T) {
	s, err := NewS3(S3Config{
		Endpoint: "https://examplebucket.s3.amazonaws.com", Region: "us-east-1", Bucket: "examplebucket",
		AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	s.sign(req, nil, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization\n got %s\nwant %s", got, want)
	}
}

// TestS3Live runs against a real server when BLOBSTORE_TEST_S3 names a bucket
// (s3://bucket[/prefix]) and the S3_* / AWS_* variables are set, e.g. after
// scripts/garage.sh up && . state/garage/s3.env.
func TestS3Live(t *testing.T) {
	spec := os.Getenv("BLOBSTORE_TEST_S3")
	if spec == "" {
		t.Skip("BLOBSTORE_TEST_S3 not set")
	}
	s, err := Open(spec, "")
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, s)
}
