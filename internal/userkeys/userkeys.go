// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

// Package userkeys asks the api which keys belong to a user, for the
// processes (kbfs, chat) that check signatures but don't hold user state.
package userkeys

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 10 * time.Second}

// TrustCA makes lookups trust caPath, for an https api whose certificate
// chains to the stack's private CA. Call it before any lookup.
func TrustCA(caPath string) error {
	raw, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return fmt.Errorf("%s: no PEM certificates", caPath)
	}
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return nil
}

// KIDs returns the hex KIDs that may currently authenticate as uid: the
// api's user/lookup public_keys.active_kids (keys of non-revoked devices,
// minus keys revoked on the sigchain; empty for a deleted account). An api
// that predates active_kids is answered from all_bundles, every key ever
// delegated to the user.
func KIDs(apiURL, uid string) ([]string, error) {
	u := strings.TrimRight(apiURL, "/") + "/_/api/1.0/user/lookup.json?uid=" + url.QueryEscape(uid)
	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("user lookup for %s: %w", uid, err)
	}
	defer resp.Body.Close()
	var body struct {
		Them struct {
			PublicKeys struct {
				AllBundles []string  `json:"all_bundles"`
				ActiveKIDs *[]string `json:"active_kids"`
			} `json:"public_keys"`
		} `json:"them"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("user lookup for %s: %w", uid, err)
	}
	if body.Them.PublicKeys.ActiveKIDs != nil {
		return *body.Them.PublicKeys.ActiveKIDs, nil
	}
	return body.Them.PublicKeys.AllBundles, nil
}
