// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// ChatPusher wraps a best-effort outbound HTTP client targeting the
// chat server's /__emulator/* admin surface. Today the only callsite is
// sig/multi, which RegisterExplicitTeam-pushes new team membership so the
// chat server can scope NewMessagePayload broadcasts to every team member
// rather than just the sender (which is the default when SeedMembersFromTLF
// can't resolve a single-token TLF name like "alicebobteam").
//
// Failures are logged but never bubble up to the caller — a chat server
// that's slow, restarting, or absent (production-shape standalone deploys)
// must not turn a successful sig/multi into a failure.
type ChatPusher struct {
	baseURL string
	client  *http.Client
}

// NewChatPusher returns a pusher pointed at baseURL (e.g.
// "http://localhost:19913/__emulator"). Returns nil when baseURL is empty —
// callers check for nil to skip pushes cleanly.
func NewChatPusher(baseURL string) *ChatPusher {
	baseURL = strings.TrimSpace(baseURL)
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		return nil
	}
	return &ChatPusher{
		baseURL: baseURL,
		client:  &http.Client{Timeout: 3 * time.Second},
	}
}

// PushExplicitTeam best-effort POSTs the given team membership to the
// chat server's /__emulator/explicit_team endpoint. Errors are logged but
// not returned — the sig/multi handler must succeed even when the chat side
// is unreachable.
func (p *ChatPusher) PushExplicitTeam(ctx context.Context, teamID, teamName string, uids []string) {
	if p == nil {
		return
	}
	body := struct {
		TeamID string   `json:"team_id"`
		Name   string   `json:"name,omitempty"`
		UIDs   []string `json:"uids"`
	}{
		TeamID: teamID,
		Name:   teamName,
		UIDs:   uids,
	}
	buf, err := json.Marshal(body)
	if err != nil {
		log.Printf("chat-pusher: marshal explicit_team team_id=%s: %v", teamID, err)
		return
	}
	url := p.baseURL + "/explicit_team"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		log.Printf("chat-pusher: new request %s: %v", url, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		log.Printf("chat-pusher: POST %s team_id=%s: %v", url, teamID, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		log.Printf("chat-pusher: POST %s team_id=%s → HTTP %d: %s",
			url, teamID, resp.StatusCode, strings.TrimSpace(string(snippet)))
		return
	}
	log.Printf("chat-pusher: pushed explicit team team_id=%s name=%q uids=%v",
		teamID, teamName, uids)
}

// PushGregorItem best-effort creates an in-band gregor item for uid via the
// chat server's /__emulator/gregor_item (stored for Sync, pushed to live
// connections). Errors are logged only.
func (p *ChatPusher) PushGregorItem(ctx context.Context, uid, category, body string) {
	p.PushKeyedGregorItem(ctx, uid, category, body, "")
}

// PushKeyedGregorItem is PushGregorItem for an item that replaces only the
// user's earlier item of the category with the same key (a team ID for the
// team.* notifications); with no key it replaces the whole category.
func (p *ChatPusher) PushKeyedGregorItem(ctx context.Context, uid, category, body, key string) {
	if p == nil {
		return
	}
	item := map[string]string{"uid": uid, "category": category, "body": body}
	if key != "" {
		item["key"] = key
	}
	buf, err := json.Marshal(item)
	if err != nil {
		return
	}
	url := p.baseURL + "/gregor_item"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		log.Printf("chat-pusher: new request %s: %v", url, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		log.Printf("chat-pusher: POST %s uid=%s: %v", url, uid, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		log.Printf("chat-pusher: POST %s uid=%s → HTTP %d: %s", url, uid, resp.StatusCode, strings.TrimSpace(string(snippet)))
		return
	}
	log.Printf("chat-pusher: gregor item %s → uid=%s", category, uid)
}

// chatPusherCtxKey carries a *ChatPusher through request context, mirroring
// the merkleCtxKey pattern. main.go stamps the value on every incoming
// request; sig/multi pulls it out.
type chatPusherCtxKey struct{}

// chatPusherFromCtx returns the pusher attached to the request context, or
// nil if main.go hasn't wired one (e.g. -chat-admin-url was empty).
func chatPusherFromCtx(ctx context.Context) *ChatPusher {
	v, _ := ctx.Value(chatPusherCtxKey{}).(*ChatPusher)
	return v
}

// chatPusherDescription returns a short string for boot-log diagnostics.
func chatPusherDescription(p *ChatPusher) string {
	if p == nil {
		return "(disabled)"
	}
	return fmt.Sprintf("→ %s", p.baseURL)
}
