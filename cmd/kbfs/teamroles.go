// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// teamRoles is where the folder ACL gets team membership. Team chains live
// in the api process; kbfs only asks.
type teamRoles interface {
	// rolesForTeam returns the team's current members and their roles.
	rolesForTeam(teamID keybase1.TeamID) (map[keybase1.UID]keybase1.TeamRole, error)
	// rolesForTLF finds the team whose ID a team-backed TLF ID was made from
	// (tlf.MakeIDFromTeam). An empty team ID means no team matches.
	rolesForTLF(tlfID string) (keybase1.TeamID, map[keybase1.UID]keybase1.TeamRole, error)
}

// teamRolesTTL bounds how long a removed team member keeps folder access.
const teamRolesTTL = 2 * time.Second

// apiTeamRoles asks the api's loopback-only GET /__emulator/team_members
// (cmd/api/emulator_admin.go), caching each answer for teamRolesTTL. Errors
// are not cached; callers treat them as "no access".
// ttl is teamRolesTTL outside tests.
type apiTeamRoles struct {
	base   string // api URL + "/__emulator/team_members"
	client *http.Client
	ttl    time.Duration

	mu    sync.Mutex
	cache map[string]cachedTeamRoles // "team=<id>" / "tlf=<id>"
}

type cachedTeamRoles struct {
	at    time.Time
	team  keybase1.TeamID
	roles map[keybase1.UID]keybase1.TeamRole
}

// newAPITeamRoles builds the client for apiURL; caPath (-api-ca) is the
// stack's private root CA for an https api, or "" for system roots.
func newAPITeamRoles(apiURL, caPath string) (*apiTeamRoles, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	if caPath != "" {
		raw, err := os.ReadFile(caPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("%s: no PEM certificates", caPath)
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	return &apiTeamRoles{
		base:   strings.TrimRight(apiURL, "/") + "/__emulator/team_members",
		client: client,
		ttl:    teamRolesTTL,
		cache:  map[string]cachedTeamRoles{},
	}, nil
}

func (a *apiTeamRoles) rolesForTeam(teamID keybase1.TeamID) (map[keybase1.UID]keybase1.TeamRole, error) {
	_, roles, err := a.get("team_id", teamID.String())
	return roles, err
}

func (a *apiTeamRoles) rolesForTLF(tlfID string) (keybase1.TeamID, map[keybase1.UID]keybase1.TeamRole, error) {
	return a.get("tlf_id", tlfID)
}

func (a *apiTeamRoles) get(param, id string) (keybase1.TeamID, map[keybase1.UID]keybase1.TeamRole, error) {
	key := param + "=" + id
	a.mu.Lock()
	c, ok := a.cache[key]
	a.mu.Unlock()
	if ok && time.Since(c.at) < a.ttl {
		return c.team, c.roles, nil
	}
	resp, err := a.client.Get(a.base + "?" + param + "=" + url.QueryEscape(id))
	if err != nil {
		return "", nil, fmt.Errorf("team members (%s): %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("team members (%s): api answered %s", key, resp.Status)
	}
	var body struct {
		TeamID string         `json:"team_id"`
		Roles  map[string]int `json:"roles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", nil, fmt.Errorf("team members (%s): %w", key, err)
	}
	roles := make(map[keybase1.UID]keybase1.TeamRole, len(body.Roles))
	for u, r := range body.Roles {
		uid, err := keybase1.UIDFromString(u)
		if err != nil {
			continue
		}
		roles[uid] = keybase1.TeamRole(r)
	}
	c = cachedTeamRoles{at: time.Now(), team: keybase1.TeamID(body.TeamID), roles: roles}
	a.mu.Lock()
	if len(a.cache) >= 4096 {
		for k, old := range a.cache {
			if time.Since(old.at) >= a.ttl {
				delete(a.cache, k)
			}
		}
	}
	a.cache[key] = c
	a.mu.Unlock()
	return c.team, c.roles, nil
}
