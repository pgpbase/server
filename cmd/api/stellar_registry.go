// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"strings"
	"sync"
)

// StellarAsset is the subset of stellar1.Asset the emulator models for the
// "add trustline" picker: the asset identity (type/code/issuer) plus the
// descriptive fields the daemon surfaces (verifiedDomain/issuerName/desc/
// infoUrl). The daemon decodes []stellar1.Asset and tolerates the omitted
// deposit/withdraw fields (they zero-value).
type StellarAsset struct {
	Type           string `json:"type"`
	Code           string `json:"code"`
	Issuer         string `json:"issuer"`
	VerifiedDomain string `json:"verifiedDomain"`
	IssuerName     string `json:"issuerName"`
	Desc           string `json:"desc"`
	InfoUrl        string `json:"infoUrl"`
}

// StellarAssetRegistry is the global (not per-user) catalog of "popular"
// Stellar assets the daemon offers in the add-trustline picker. Real
// keybase.io curates this list server-side; the emulator seeds it via
// /__emulator/seed_stellar_asset. Backs both stellar/list_popular_assets
// (the full list) and stellar/fuzzy_asset_search (a substring filter on
// code/issuer/issuerName/verifiedDomain).
//
// Package singleton, reset-wired through resetAuxiliaryStores. Not persisted
// — seed-only reference data, like the other auxiliary registries.
type StellarAssetRegistry struct {
	mu     sync.RWMutex
	assets []StellarAsset
}

func newStellarAssetRegistry() *StellarAssetRegistry {
	return &StellarAssetRegistry{}
}

// Add appends an asset to the catalog. Empty code is a no-op. Duplicate
// (code, issuer) pairs overwrite in place so a re-seed updates rather than
// duplicates.
func (r *StellarAssetRegistry) Add(a StellarAsset) {
	if a.Code == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.assets {
		if r.assets[i].Code == a.Code && r.assets[i].Issuer == a.Issuer {
			r.assets[i] = a
			return
		}
	}
	r.assets = append(r.assets, a)
}

// All returns a copy of the catalog in insertion order.
func (r *StellarAssetRegistry) All() []StellarAsset {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]StellarAsset, len(r.assets))
	copy(out, r.assets)
	return out
}

// Search returns the assets whose code, issuer, issuerName, or
// verifiedDomain contains the query (case-insensitive), in insertion order.
// An empty query matches everything (the picker's "show all" path).
func (r *StellarAssetRegistry) Search(query string) []StellarAsset {
	q := strings.ToLower(strings.TrimSpace(query))
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]StellarAsset, 0, len(r.assets))
	for _, a := range r.assets {
		if q == "" ||
			strings.Contains(strings.ToLower(a.Code), q) ||
			strings.Contains(strings.ToLower(a.Issuer), q) ||
			strings.Contains(strings.ToLower(a.IssuerName), q) ||
			strings.Contains(strings.ToLower(a.VerifiedDomain), q) {
			out = append(out, a)
		}
	}
	return out
}

// stellarAssets is the package-level singleton. Reset by resetAuxiliaryStores.
var stellarAssets = newStellarAssetRegistry()

// PredefinedInflationDestination mirrors stellar1.PredefinedInflationDestination
// — one named validator a user can vote their inflation toward. The daemon's
// getInflationDestinationsRes decodes {destinations: [...]} into this shape.
type PredefinedInflationDestination struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	Recommended bool   `json:"recommended"`
	AccountID   string `json:"accountID"`
	Url         string `json:"url"`
}

// InflationDestinationRegistry is the global catalog of predefined inflation
// destinations the daemon offers in the "vote your inflation" picker (read
// by stellar/inflation_destinations; the chosen vote is recorded separately
// by stellar/setinflation — Step 523). Seeded via
// /__emulator/seed_inflation_destination. Package singleton, reset-wired,
// not persisted.
type InflationDestinationRegistry struct {
	mu    sync.RWMutex
	dests []PredefinedInflationDestination
}

func newInflationDestinationRegistry() *InflationDestinationRegistry {
	return &InflationDestinationRegistry{}
}

// Add appends a destination. Empty tag is a no-op. Duplicate tags overwrite
// in place.
func (r *InflationDestinationRegistry) Add(d PredefinedInflationDestination) {
	if d.Tag == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.dests {
		if r.dests[i].Tag == d.Tag {
			r.dests[i] = d
			return
		}
	}
	r.dests = append(r.dests, d)
}

// All returns a copy of the catalog in insertion order.
func (r *InflationDestinationRegistry) All() []PredefinedInflationDestination {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PredefinedInflationDestination, len(r.dests))
	copy(out, r.dests)
	return out
}

// inflationDestinations is the package-level singleton. Reset by
// resetAuxiliaryStores.
var inflationDestinations = newInflationDestinationRegistry()
