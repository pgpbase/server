// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// adminServer spins up the /__emulator/* surface the same way main.go mounts
// it (StripPrefix), so these tests exercise the real routing.
func adminServer(t *testing.T, store *PublicStore) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.StripPrefix("/__emulator", emulatorAdminHandler(store)))
	t.Cleanup(srv.Close)
	return srv
}

func seedViaHTTP(t *testing.T, base, user string, files []PublicFile) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"user": user, "files": files})
	resp, err := http.Post(base+"/__emulator/public/seed", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("seed POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("seed: status %d: %s", resp.StatusCode, b)
	}
}

func getJSON(t *testing.T, url string) (int, map[string]interface{}) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if len(b) > 0 {
		_ = json.Unmarshal(b, &out)
	}
	return resp.StatusCode, out
}

func TestPublicAdminEndpointRoundTrip(t *testing.T) {
	store := NewPublicStore()
	srv := adminServer(t, store)

	// Seed a small tree for alice.
	seedViaHTTP(t, srv.URL, "alice", []PublicFile{
		{Path: "index.html", Content: []byte("<h1>alice</h1>"), MTime: 100},
		{Path: "photos/cat.txt", Content: []byte("meow"), MTime: 200},
		{Path: ".hidden", Content: []byte("secret"), MTime: 100},
	})

	// users
	code, body := getJSON(t, srv.URL+"/__emulator/public/users")
	if code != http.StatusOK {
		t.Fatalf("users: status %d", code)
	}
	users := body["users"].([]interface{})
	if len(users) != 1 || users[0].(string) != "alice" {
		t.Fatalf("users = %v, want [alice]", users)
	}

	// stat file
	code, body = getJSON(t, srv.URL+"/__emulator/public/stat/alice/photos/cat.txt")
	if code != http.StatusOK || body["name"].(string) != "cat.txt" ||
		body["is_dir"].(bool) || body["size"].(float64) != 4 || body["mtime"].(float64) != 200 {
		t.Fatalf("stat file: code=%d body=%v", code, body)
	}

	// list root: dirs first, .hidden filtered
	code, body = getJSON(t, srv.URL+"/__emulator/public/list/alice/")
	if code != http.StatusOK {
		t.Fatalf("list root: status %d", code)
	}
	ents := body["entries"].([]interface{})
	if len(ents) != 2 {
		t.Fatalf("list root: %d entries, want 2 (.hidden filtered)", len(ents))
	}
	first := ents[0].(map[string]interface{})
	if first["name"].(string) != "photos" || !first["is_dir"].(bool) {
		t.Fatalf("list root[0] = %v, want photos dir first", first)
	}

	// raw file → bytes + headers
	resp, err := http.Get(srv.URL + "/__emulator/public/raw/alice/photos/cat.txt")
	if err != nil {
		t.Fatalf("raw GET: %v", err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(rawBody) != "meow" {
		t.Fatalf("raw: status %d body %q", resp.StatusCode, rawBody)
	}
	if got := resp.Header.Get("X-Kbfs-Mtime"); got != "200" {
		t.Fatalf("raw X-Kbfs-Mtime = %q, want 200", got)
	}
	if got := resp.Header.Get("Content-Length"); got != "4" {
		t.Fatalf("raw Content-Length = %q, want 4", got)
	}
}

func TestPublicAdminErrorMapping(t *testing.T) {
	store := NewPublicStore()
	srv := adminServer(t, store)
	seedViaHTTP(t, srv.URL, "alice", []PublicFile{
		{Path: "index.html", Content: []byte("hi"), MTime: 1},
		{Path: "photos/cat.txt", Content: []byte("meow"), MTime: 2},
	})

	cases := []struct {
		name string
		path string
		want int
	}{
		{"stat-missing", "/__emulator/public/stat/alice/nope.txt", http.StatusNotFound},
		{"list-of-file", "/__emulator/public/list/alice/index.html", http.StatusNotFound}, // ENOTDIR-like
		{"raw-of-dir", "/__emulator/public/raw/alice/photos", http.StatusBadRequest},      // Open-of-dir → ErrInvalid
		{"raw-missing", "/__emulator/public/raw/alice/ghost.txt", http.StatusNotFound},
		{"unknown-user", "/__emulator/public/stat/ghost/x", http.StatusNotFound},
		{"bad-username", "/__emulator/public/stat/BadUser/x", http.StatusBadRequest},
		{"unknown-endpoint", "/__emulator/nope", http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, err := http.Get(srv.URL + c.path)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != c.want {
				t.Fatalf("%s: status %d, want %d", c.path, resp.StatusCode, c.want)
			}
		})
	}
}

func TestPublicAdminMethodGuards(t *testing.T) {
	store := NewPublicStore()
	srv := adminServer(t, store)

	// seed requires POST
	resp, _ := http.Get(srv.URL + "/__emulator/public/seed")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET seed: status %d, want 405", resp.StatusCode)
	}
	resp.Body.Close()

	// seed with bad username → 400
	body, _ := json.Marshal(map[string]interface{}{"user": "Bad!", "files": []PublicFile{}})
	resp, _ = http.Post(srv.URL+"/__emulator/public/seed", "application/json", bytes.NewReader(body))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("seed bad user: status %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()
}
