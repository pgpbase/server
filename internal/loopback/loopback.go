// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package loopback guards the /__emulator admin surfaces, which have no auth
// of their own, so only processes on the server's host can reach them.
package loopback

import (
	"mime"
	"net"
	"net/http"
	"strings"
)

// Only serves h to loopback peers and answers 404 to everyone else. Behind a
// reverse proxy on the same host every request looks local: don't proxy
// /__emulator.
//
// A web page open in a browser on the same host is also a loopback peer, so
// Only additionally refuses anything a browser would send: a request carrying
// Origin or a cross-site Sec-Fetch-Site, a Host that is not a loopback name
// (DNS rebinding), and state-changing requests without an application/json
// body (which a page cannot send cross-origin without a CORS preflight, and
// nothing here answers preflights).
func Only(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackPeer(r.RemoteAddr) {
			http.NotFound(w, r)
			return
		}
		site := r.Header.Get("Sec-Fetch-Site")
		if !loopbackHost(r.Host) || r.Header.Get("Origin") != "" || (site != "" && site != "none") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				http.Error(w, "admin requests need Content-Type: application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func loopbackPeer(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
