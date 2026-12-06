// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // S3 ETags are MD5 sums; not a security use
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pgpbase/server/internal/blobstore"
)

// AttachmentStore is the S3-shaped object store behind chat attachments. The
// daemon talks to it with its own S3 client (go/chat/s3): single PUTs for
// small files, the multipart API above 5 MB, ranged GETs when streaming.
//
// Objects live in a blobstore.Store: by default an in-memory one saved in
// attachments.json, or a directory / S3 bucket chosen with -blob-store.
// Object keys in it are objects/<bucket>/<key>; parts of unfinished multipart
// uploads are parts/<uploadID>/<n>.
type AttachmentStore struct {
	blobs blobstore.Store
	mem   *blobstore.Memory // == blobs when the objects are kept in the snapshot

	mu      sync.Mutex
	uploads map[string]*multipartUpload // uploadID → upload
}

type multipartUpload struct {
	Bucket string                `json:"bucket"`
	Key    string                `json:"key"`
	Parts  map[int]multipartPart `json:"parts"`
	Start  time.Time             `json:"start"`
}

type multipartPart struct {
	ETag string `json:"etag"`
	Size int64  `json:"size"`
}

// maxObjectSize caps one PUT, one part and one assembled object.
const maxObjectSize = 1 << 30

// NewAttachmentStore keeps objects in memory (saved by Snapshot).
func NewAttachmentStore() *AttachmentStore {
	m := blobstore.NewMemory()
	return &AttachmentStore{blobs: m, mem: m, uploads: map[string]*multipartUpload{}}
}

// NewAttachmentStoreWithBlobs keeps objects in blobs; nil means in memory.
func NewAttachmentStoreWithBlobs(blobs blobstore.Store) *AttachmentStore {
	if blobs == nil {
		return NewAttachmentStore()
	}
	return &AttachmentStore{blobs: blobs, uploads: map[string]*multipartUpload{}}
}

func objectKey(bucket, key string) (string, bool) {
	k := "objects/" + bucket + "/" + key
	return k, blobstore.ValidKey(k)
}

func partKey(uploadID string, n int) string {
	return "parts/" + uploadID + "/" + strconv.Itoa(n)
}

func reqCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 5*time.Minute)
}

// Put stores an object directly (tests, migration).
func (s *AttachmentStore) Put(bucket, key string, data []byte) error {
	k, ok := objectKey(bucket, key)
	if !ok {
		return fmt.Errorf("invalid object key %q", key)
	}
	return s.blobs.Put(context.Background(), k, data)
}

// Get reads an object directly (tests).
func (s *AttachmentStore) Get(bucket, key string) ([]byte, bool) {
	k, ok := objectKey(bucket, key)
	if !ok {
		return nil, false
	}
	b, err := s.blobs.Get(context.Background(), k)
	return b, err == nil
}

// Count is the number of stored objects when they are kept in memory, else -1.
func (s *AttachmentStore) Count() int {
	if s.mem == nil {
		return -1
	}
	n := 0
	for k := range s.mem.Snapshot() {
		if strings.HasPrefix(k, "objects/") {
			n++
		}
	}
	return n
}

// attachmentSnapshot is attachments.json. Objects is only filled when they
// are kept in memory.
type attachmentSnapshot struct {
	Version int                         `json:"version"`
	Objects map[string][]byte           `json:"objects,omitempty"`
	Uploads map[string]*multipartUpload `json:"uploads,omitempty"`
}

func (s *AttachmentStore) Snapshot() ([]byte, error) {
	snap := attachmentSnapshot{Version: 2}
	if s.mem != nil {
		snap.Objects = s.mem.Snapshot()
	}
	s.mu.Lock()
	snap.Uploads = s.uploads
	b, err := jsonMarshal(snap)
	s.mu.Unlock()
	return b, err
}

// Restore loads attachments.json. The version-1 format (a plain map of
// "bucket/key" → bytes) is moved into the current store.
func (s *AttachmentStore) Restore(data []byte) error {
	var snap attachmentSnapshot
	if err := json.Unmarshal(data, &snap); err == nil && snap.Version == 2 {
		if snap.Objects != nil {
			if s.mem == nil {
				return s.moveIn(snap.Objects, false)
			}
			s.mem.Restore(snap.Objects)
		}
		s.mu.Lock()
		s.uploads = snap.Uploads
		if s.uploads == nil {
			s.uploads = map[string]*multipartUpload{}
		}
		s.mu.Unlock()
		return nil
	}
	var legacy map[string][]byte
	if err := jsonUnmarshal(data, &legacy); err != nil {
		return err
	}
	return s.moveIn(legacy, true)
}

// moveIn writes snapshot objects into the store; legacy keys lack "objects/".
func (s *AttachmentStore) moveIn(objs map[string][]byte, legacy bool) error {
	n := 0
	for k, v := range objs {
		if legacy {
			k = "objects/" + k
		}
		if !blobstore.ValidKey(k) {
			log.Printf("attachments: dropping object with unusable key %q", k)
			continue
		}
		if err := s.blobs.Put(context.Background(), k, v); err != nil {
			return fmt.Errorf("moving attachment %s into %s: %w", k, s.blobs, err)
		}
		n++
	}
	if s.mem == nil && n > 0 {
		log.Printf("attachments: moved %d objects into %s", n, s.blobs)
	}
	return nil
}

// ServeHTTP implements the subset of S3 the daemon's client uses, path-style:
//
//	PUT    /<bucket>/<key>                          store an object
//	GET    /<bucket>/<key>   (Range supported)      read it
//	HEAD   /<bucket>/<key>
//	DELETE /<bucket>/<key>
//	GET    /<bucket>?uploads&prefix=<key>           list unfinished uploads of <key>
//	POST   /<bucket>/<key>?uploads                  start a multipart upload
//	PUT    /<bucket>/<key>?partNumber=N&uploadId=I  upload a part
//	GET    /<bucket>/<key>?uploadId=I               list its parts
//	POST   /<bucket>/<key>?uploadId=I               complete it
//	DELETE /<bucket>/<key>?uploadId=I               abort it
//
// There is no request authentication: the daemon signs with credentials the
// server made up (GetS3Params), and object keys are unguessable.
func (s *AttachmentStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	bucket, key, hasKey := splitBucketKey(r.URL.Path)
	if !hasKey {
		bucket = strings.Trim(r.URL.Path, "/")
		if r.Method == http.MethodGet && q.Has("uploads") && bucket != "" && !strings.Contains(bucket, "/") {
			s.listUploads(w, bucket, q.Get("prefix"))
			return
		}
		s3Error(w, http.StatusBadRequest, "InvalidRequest", "expected /<bucket>/<key>")
		return
	}
	if _, ok := objectKey(bucket, key); !ok {
		s3Error(w, http.StatusBadRequest, "InvalidArgument", "unsupported object key")
		return
	}
	uploadID := q.Get("uploadId")
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		s.initUpload(w, bucket, key)
	case r.Method == http.MethodPut && uploadID != "":
		s.putPart(w, r, bucket, key, uploadID, q.Get("partNumber"))
	case r.Method == http.MethodGet && uploadID != "":
		s.listParts(w, bucket, key, uploadID)
	case r.Method == http.MethodPost && uploadID != "":
		s.completeUpload(w, r, bucket, key, uploadID)
	case r.Method == http.MethodDelete && uploadID != "":
		s.abortUpload(w, r, bucket, key, uploadID)
	case r.Method == http.MethodPut:
		s.putObject(w, r, bucket, key)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		s.getObject(w, r, bucket, key)
	case r.Method == http.MethodDelete:
		k, _ := objectKey(bucket, key)
		ctx, cancel := reqCtx(r)
		defer cancel()
		if err := s.blobs.Delete(ctx, k); err != nil {
			s.storageError(w, "delete", k, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		s3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", r.Method)
	}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxObjectSize))
	if err != nil {
		s3Error(w, http.StatusBadRequest, "IncompleteBody", err.Error())
		return nil, false
	}
	return body, true
}

func (s *AttachmentStore) storageError(w http.ResponseWriter, op, key string, err error) {
	log.Printf("attachments: %s %s: %v", op, key, err)
	s3Error(w, http.StatusServiceUnavailable, "ServiceUnavailable", "storage backend error")
}

func (s *AttachmentStore) putObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	k, _ := objectKey(bucket, key)
	ctx, cancel := reqCtx(r)
	defer cancel()
	if err := s.blobs.Put(ctx, k, body); err != nil {
		s.storageError(w, "put", k, err)
		return
	}
	log.Printf("attachments: PUT %s/%s (%d bytes)", bucket, key, len(body))
	w.Header().Set("ETag", etag(body))
	w.WriteHeader(http.StatusOK)
}

func (s *AttachmentStore) getObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	k, _ := objectKey(bucket, key)
	ctx, cancel := reqCtx(r)
	defer cancel()
	data, err := s.blobs.Get(ctx, k)
	if errors.Is(err, blobstore.ErrNotFound) && bucket == "emulator" {
		// Uploads made while GetS3Params handed out a bucket endpoint
		// arrived without the bucket (PUT /<convID>/<id>), so they are
		// stored as bucket <convID>.
		data, err = s.blobs.Get(ctx, "objects/"+key)
	}
	if errors.Is(err, blobstore.ErrNotFound) {
		s3Error(w, http.StatusNotFound, "NoSuchKey", "not found")
		return
	}
	if err != nil {
		s.storageError(w, "get", k, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", etag(data))
	// ServeContent answers Range and HEAD requests.
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

func etag(b []byte) string {
	sum := md5.Sum(b) //nolint:gosec // S3 ETag
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (s *AttachmentStore) upload(w http.ResponseWriter, bucket, key, id string) *multipartUpload {
	u := s.uploads[id]
	if u == nil || u.Bucket != bucket || u.Key != key {
		s3Error(w, http.StatusNotFound, "NoSuchUpload", "no such upload")
		return nil
	}
	return u
}

type listedUpload struct {
	Key       string
	UploadID  string `xml:"UploadId"`
	Initiated string
}

func (s *AttachmentStore) listUploads(w http.ResponseWriter, bucket, prefix string) {
	type result struct {
		XMLName     xml.Name `xml:"ListMultipartUploadsResult"`
		Bucket      string
		IsTruncated bool
		Upload      []listedUpload
	}
	res := result{Bucket: bucket}
	// Only uploads of exactly the object key named in prefix are listed. The
	// daemon's S3 client (go/chat/s3/multi.go Bucket.Multi) lists with
	// prefix=<its own object key> and uses only entries whose Key equals it.
	// A bucket-wide or partial-prefix listing would hand out other users'
	// unguessable object keys and upload IDs, which are the only access
	// control on this store.
	s.mu.Lock()
	for id, u := range s.uploads {
		if prefix != "" && u.Bucket == bucket && u.Key == prefix {
			res.Upload = append(res.Upload, listedUpload{Key: u.Key, UploadID: id, Initiated: u.Start.UTC().Format(time.RFC3339)})
		}
	}
	s.mu.Unlock()
	sort.Slice(res.Upload, func(i, j int) bool { return res.Upload[i].Key < res.Upload[j].Key })
	writeXML(w, res)
}

func (s *AttachmentStore) initUpload(w http.ResponseWriter, bucket, key string) {
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	id := hex.EncodeToString(rnd[:])
	s.mu.Lock()
	s.uploads[id] = &multipartUpload{Bucket: bucket, Key: key, Parts: map[int]multipartPart{}, Start: time.Now()}
	s.mu.Unlock()
	log.Printf("attachments: multipart upload %s started for %s/%s", id, bucket, key)
	writeXML(w, struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		Bucket   string
		Key      string
		UploadID string `xml:"UploadId"`
	}{Bucket: bucket, Key: key, UploadID: id})
}

func (s *AttachmentStore) putPart(w http.ResponseWriter, r *http.Request, bucket, key, id, num string) {
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || n > 10000 {
		s3Error(w, http.StatusBadRequest, "InvalidArgument", "partNumber must be 1..10000")
		return
	}
	s.mu.Lock()
	u := s.upload(w, bucket, key, id)
	s.mu.Unlock()
	if u == nil {
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if err := s.blobs.Put(ctx, partKey(id, n), body); err != nil {
		s.storageError(w, "put part", partKey(id, n), err)
		return
	}
	tag := etag(body)
	s.mu.Lock()
	if u = s.uploads[id]; u != nil {
		u.Parts[n] = multipartPart{ETag: tag, Size: int64(len(body))}
	}
	s.mu.Unlock()
	if u == nil { // aborted meanwhile
		_ = s.blobs.Delete(ctx, partKey(id, n))
		s3Error(w, http.StatusNotFound, "NoSuchUpload", "no such upload")
		return
	}
	w.Header().Set("ETag", tag)
	w.WriteHeader(http.StatusOK)
}

func (s *AttachmentStore) listParts(w http.ResponseWriter, bucket, key, id string) {
	type part struct {
		PartNumber int
		ETag       string
		Size       int64
	}
	type result struct {
		XMLName     xml.Name `xml:"ListPartsResult"`
		Bucket      string
		Key         string
		UploadID    string `xml:"UploadId"`
		IsTruncated bool
		Part        []part
	}
	s.mu.Lock()
	u := s.upload(w, bucket, key, id)
	if u == nil {
		s.mu.Unlock()
		return
	}
	res := result{Bucket: bucket, Key: key, UploadID: id}
	for n, p := range u.Parts {
		res.Part = append(res.Part, part{PartNumber: n, ETag: p.ETag, Size: p.Size})
	}
	s.mu.Unlock()
	sort.Slice(res.Part, func(i, j int) bool { return res.Part[i].PartNumber < res.Part[j].PartNumber })
	writeXML(w, res)
}

func (s *AttachmentStore) completeUpload(w http.ResponseWriter, r *http.Request, bucket, key, id string) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Part []struct {
			PartNumber int
			ETag       string
		}
	}
	if err := xml.Unmarshal(body, &req); err != nil || len(req.Part) == 0 {
		s3Error(w, http.StatusBadRequest, "MalformedXML", "bad CompleteMultipartUpload body")
		return
	}
	s.mu.Lock()
	u := s.upload(w, bucket, key, id)
	if u == nil {
		s.mu.Unlock()
		return
	}
	parts := make(map[int]multipartPart, len(u.Parts))
	for n, p := range u.Parts {
		parts[n] = p
	}
	s.mu.Unlock()

	var total int64
	prev := 0
	for _, p := range req.Part {
		have, ok := parts[p.PartNumber]
		if !ok || strings.Trim(have.ETag, `"`) != strings.Trim(p.ETag, `"`) {
			s3Error(w, http.StatusBadRequest, "InvalidPart", fmt.Sprintf("part %d missing or changed", p.PartNumber))
			return
		}
		if p.PartNumber <= prev {
			s3Error(w, http.StatusBadRequest, "InvalidPartOrder", "parts must be in ascending order")
			return
		}
		prev = p.PartNumber
		total += have.Size
	}
	if total > maxObjectSize {
		s3Error(w, http.StatusBadRequest, "EntityTooLarge", "object too large")
		return
	}

	ctx, cancel := reqCtx(r)
	defer cancel()
	out := make([]byte, 0, total)
	for _, p := range req.Part {
		b, err := s.blobs.Get(ctx, partKey(id, p.PartNumber))
		if err != nil {
			s.storageError(w, "read part", partKey(id, p.PartNumber), err)
			return
		}
		out = append(out, b...)
	}
	k, _ := objectKey(bucket, key)
	if err := s.blobs.Put(ctx, k, out); err != nil {
		s.storageError(w, "put", k, err)
		return
	}
	s.mu.Lock()
	delete(s.uploads, id)
	s.mu.Unlock()
	s.deleteParts(ctx, id, parts)
	log.Printf("attachments: multipart upload %s completed: %s/%s (%d parts, %d bytes)", id, bucket, key, len(req.Part), len(out))
	writeXML(w, struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		Bucket  string
		Key     string
		ETag    string
	}{Bucket: bucket, Key: key, ETag: etag(out)})
}

func (s *AttachmentStore) abortUpload(w http.ResponseWriter, r *http.Request, bucket, key, id string) {
	s.mu.Lock()
	u := s.upload(w, bucket, key, id)
	if u != nil {
		delete(s.uploads, id)
	}
	s.mu.Unlock()
	if u == nil {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	s.deleteParts(ctx, id, u.Parts)
	w.WriteHeader(http.StatusNoContent)
}

func (s *AttachmentStore) deleteParts(ctx context.Context, id string, parts map[int]multipartPart) {
	for n := range parts {
		if err := s.blobs.Delete(ctx, partKey(id, n)); err != nil {
			log.Printf("attachments: deleting %s: %v", partKey(id, n), err)
		}
	}
}

func writeXML(w http.ResponseWriter, v any) {
	b, err := xml.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(b)
}

func s3Error(w http.ResponseWriter, status int, code, msg string) {
	b, _ := xml.Marshal(struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
		Message string
	}{Code: code, Message: msg})
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(b)
}

func splitBucketKey(path string) (string, string, bool) {
	path = strings.TrimPrefix(path, "/")
	idx := strings.Index(path, "/")
	if idx <= 0 || idx == len(path)-1 {
		return "", "", false
	}
	return path[:idx], path[idx+1:], true
}
