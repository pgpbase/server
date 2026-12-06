// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package userkeys

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// TestKIDsPrefersActiveKIDs: kbfs and chat used to trust all_bundles, which
// keeps revoked keys (the daemon needs them for chain replay). KIDs now
// returns active_kids when the api serves it, even when it is empty (a
// deleted account), and falls back to all_bundles only when it is absent.
func TestKIDsPrefersActiveKIDs(t *testing.T) {
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	body = `{"them":{"public_keys":{"all_bundles":["live","revoked"],"active_kids":["live"]}}}`
	if got, err := KIDs(srv.URL, "u"); err != nil || !slices.Equal(got, []string{"live"}) {
		t.Fatalf("active_kids: got %v, %v", got, err)
	}
	body = `{"them":{"public_keys":{"all_bundles":["live","revoked"],"active_kids":[]}}}`
	if got, err := KIDs(srv.URL, "u"); err != nil || len(got) != 0 {
		t.Fatalf("empty active_kids: got %v, %v (must not fall back)", got, err)
	}
	body = `{"them":{"public_keys":{"all_bundles":["a","b"]}}}`
	if got, err := KIDs(srv.URL, "u"); err != nil || !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("fallback: got %v, %v", got, err)
	}
}
