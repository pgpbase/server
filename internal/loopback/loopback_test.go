// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package loopback

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnly(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := Only(ok)
	cases := []struct {
		name, method, remote, host, ctype string
		headers                           map[string]string
		want                              int
	}{
		{"local json post", "POST", "127.0.0.1:5000", "127.0.0.1:3000", "application/json", nil, 200},
		{"localhost host", "POST", "[::1]:5000", "localhost:3000", "application/json; charset=utf-8", nil, 200},
		{"local get", "GET", "127.0.0.1:5000", "127.0.0.1:9915", "", nil, 200},
		{"remote peer", "GET", "192.0.2.7:5000", "127.0.0.1:3000", "", nil, 404},
		{"browser text/plain post", "POST", "127.0.0.1:5000", "127.0.0.1:3000", "text/plain", nil, 415},
		{"origin header", "POST", "127.0.0.1:5000", "127.0.0.1:3000", "application/json", map[string]string{"Origin": "https://evil.example"}, 403},
		{"cross-site fetch", "GET", "127.0.0.1:5000", "127.0.0.1:3000", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"dns rebinding host", "GET", "127.0.0.1:5000", "evil.example:3000", "", nil, 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/__emulator/seed_device", strings.NewReader("{}"))
		r.RemoteAddr, r.Host = c.remote, c.host
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}
