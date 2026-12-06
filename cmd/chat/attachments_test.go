// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pgpbase/server/internal/blobstore"
)

func do(t *testing.T, method, url string, body []byte, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, b
}

// TestMultipartUpload walks the requests the daemon's S3 client
// (go/chat/s3/multi.go) makes for an attachment over 5 MB, against both the
// in-memory and the directory backend.
func TestMultipartUpload(t *testing.T) {
	fsStore, err := blobstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]*AttachmentStore{
		"memory": NewAttachmentStore(),
		"fs":     NewAttachmentStoreWithBlobs(fsStore),
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(st)
			defer srv.Close()
			base := srv.URL + "/emulator"
			key := "0000aa/1234abcd"

			// Multi(): list unfinished uploads first, none yet.
			resp, body := do(t, "GET", base+"/?uploads=&max-uploads=1000&prefix="+key, nil)
			if resp.StatusCode != 200 || strings.Contains(string(body), "<Upload>") {
				t.Fatalf("list uploads: %d %s", resp.StatusCode, body)
			}
			// InitMulti
			resp, body = do(t, "POST", base+"/"+key+"?uploads=", nil)
			var init struct {
				UploadID string `xml:"UploadId"`
			}
			if resp.StatusCode != 200 || xml.Unmarshal(body, &init) != nil || init.UploadID == "" {
				t.Fatalf("init: %d %s", resp.StatusCode, body)
			}
			// The upload is now listed for that key.
			_, body = do(t, "GET", base+"/?uploads=&prefix="+key, nil)
			var list struct {
				Upload []struct {
					Key      string
					UploadID string `xml:"UploadId"`
				}
			}
			if xml.Unmarshal(body, &list) != nil || len(list.Upload) != 1 || list.Upload[0].UploadID != init.UploadID || list.Upload[0].Key != key {
				t.Fatalf("listed: %s", body)
			}

			parts := make([][]byte, 3)
			var whole []byte
			etags := make([]string, 3)
			for i := range parts {
				parts[i] = make([]byte, 100000+i)
				_, _ = rand.Read(parts[i])
				whole = append(whole, parts[i]...)
				url := fmt.Sprintf("%s/%s?partNumber=%d&uploadId=%s", base, key, i+1, init.UploadID)
				resp, _ = do(t, "PUT", url, parts[i])
				etags[i] = resp.Header.Get("ETag")
				if resp.StatusCode != 200 || etags[i] != etag(parts[i]) {
					t.Fatalf("part %d: %d etag %q", i+1, resp.StatusCode, etags[i])
				}
			}
			// ListParts (used when resuming)
			_, body = do(t, "GET", base+"/"+key+"?uploadId="+init.UploadID+"&max-parts=1000", nil)
			var lp struct {
				Part []struct {
					PartNumber int
					ETag       string
					Size       int64
				}
			}
			if xml.Unmarshal(body, &lp) != nil || len(lp.Part) != 3 || lp.Part[2].Size != 100002 || lp.Part[0].ETag != etags[0] {
				t.Fatalf("list parts: %s", body)
			}
			// A wrong ETag is refused.
			bad := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"nope"</ETag></Part></CompleteMultipartUpload>`
			if resp, _ = do(t, "POST", base+"/"+key+"?uploadId="+init.UploadID, []byte(bad)); resp.StatusCode != 400 {
				t.Fatalf("bad complete: %d", resp.StatusCode)
			}
			var c strings.Builder
			c.WriteString("<CompleteMultipartUpload>")
			for i, e := range etags {
				fmt.Fprintf(&c, "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", i+1, e)
			}
			c.WriteString("</CompleteMultipartUpload>")
			resp, body = do(t, "POST", base+"/"+key+"?uploadId="+init.UploadID, []byte(c.String()))
			if resp.StatusCode != 200 || !strings.Contains(string(body), "CompleteMultipartUploadResult") {
				t.Fatalf("complete: %d %s", resp.StatusCode, body)
			}

			resp, body = do(t, "GET", base+"/"+key, nil)
			if resp.StatusCode != 200 || !bytes.Equal(body, whole) {
				t.Fatalf("get: %d, %d bytes", resp.StatusCode, len(body))
			}
			resp, body = do(t, "GET", base+"/"+key, nil, "Range", "bytes=100000-100009")
			if resp.StatusCode != 206 || !bytes.Equal(body, whole[100000:100010]) {
				t.Fatalf("range: %d %d", resp.StatusCode, len(body))
			}
			// Parts are gone and the upload is no longer listed.
			if st.mem != nil {
				for k := range st.mem.Snapshot() {
					if strings.HasPrefix(k, "parts/") {
						t.Fatalf("leftover part %s", k)
					}
				}
			}
			_, body = do(t, "GET", base+"/?uploads=&prefix="+key, nil)
			if strings.Contains(string(body), "<Upload>") {
				t.Fatalf("still listed: %s", body)
			}
			if resp, _ = do(t, "GET", base+"/emulator-missing/x", nil); resp.StatusCode != 404 {
				t.Fatalf("missing object: %d", resp.StatusCode)
			}
		})
	}
}

// TestAttachmentLegacySnapshot: a version-1 attachments.json (bucket/key →
// bytes) is moved into a directory backend.
func TestAttachmentLegacySnapshot(t *testing.T) {
	fsStore, err := blobstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := NewAttachmentStoreWithBlobs(fsStore)
	if err := st.Restore([]byte(`{"emulator/conv/abc": "aGVsbG8="}`)); err != nil {
		t.Fatal(err)
	}
	if got, ok := st.Get("emulator", "conv/abc"); !ok || string(got) != "hello" {
		t.Fatalf("got %q %v", got, ok)
	}
	snap, _ := st.Snapshot()
	if strings.Contains(string(snap), "aGVsbG8") {
		t.Fatalf("snapshot still holds the object: %s", snap)
	}
}

// TestAttachmentMisfiledFallback: objects uploaded without the bucket in the
// path (PUT /<convID>/<id>, before GetS3Params dropped its bucket endpoint)
// are still found at the path-style download URL /emulator/<convID>/<id>.
func TestAttachmentMisfiledFallback(t *testing.T) {
	st := NewAttachmentStore()
	srv := httptest.NewServer(st)
	defer srv.Close()
	do(t, "PUT", srv.URL+"/conv1/abc", []byte("old"))
	resp, body := do(t, "GET", srv.URL+"/emulator/conv1/abc", nil)
	if resp.StatusCode != 200 || string(body) != "old" {
		t.Fatalf("fallback: %d %q", resp.StatusCode, body)
	}
}

// TestListUploadsOnlyExactKey: the bucket-level ?uploads listing must not hand
// out other uploads' object keys or upload IDs. Only an exact-key prefix (what
// the daemon's Bucket.Multi sends) lists that key's own upload.
func TestListUploadsOnlyExactKey(t *testing.T) {
	srv := httptest.NewServer(NewAttachmentStore())
	defer srv.Close()
	base := srv.URL + "/emulator"
	key := "0000aa/1234abcd5678ef90"
	resp, body := do(t, "POST", base+"/"+key+"?uploads=", nil)
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	if resp.StatusCode != 200 || xml.Unmarshal(body, &init) != nil || init.UploadID == "" {
		t.Fatalf("init: %d %s", resp.StatusCode, body)
	}
	for _, q := range []string{"?uploads=", "?uploads=&prefix=", "?uploads=&prefix=0000aa", "?uploads=&prefix=0000aa/"} {
		_, body = do(t, "GET", base+q, nil)
		if strings.Contains(string(body), init.UploadID) || strings.Contains(string(body), key) {
			t.Fatalf("GET %s disclosed the upload: %s", q, body)
		}
	}
	_, body = do(t, "GET", base+"?uploads=&prefix="+key, nil)
	if !strings.Contains(string(body), init.UploadID) {
		t.Fatalf("exact-key listing lost the upload: %s", body)
	}
}
