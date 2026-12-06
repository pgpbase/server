// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/keybase/client/go/gregor"
	gregor1 "github.com/keybase/client/go/protocol/gregor1"
)

// emulatorAdminHandler exposes side-channel /__emulator/* HTTP endpoints on
// the chat server. Today: a read-only "broker_state" introspection used by
// the integration test as the fast oracle in push-verification, plus a
// "explicit_team" upsert used by the api server to keep chat-side team
// membership in sync with sigchain state. Mounted on the attachments HTTP
// port — there's no other plain-HTTP listener and the existing attachments
// handler is path-scoped (/keybase-chat-attachments/...).
func emulatorAdminHandler(broker *Broker, store *Store, gregorStore *GregorStore) http.Handler {
	mux := http.NewServeMux()
	// POST /gregor_item {uid, category, body, key}: create a
	// server-originated in-band gregor item for uid (hex), store it for Sync
	// and push it to the user's live connections. The api uses it for
	// kbfs.favorites and the team.* notifications. The new item replaces
	// the user's earlier items of the category; with a key (a team ID),
	// only those stored with the same key.
	mux.HandleFunc("/gregor_item", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			adminError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if gregorStore == nil {
			adminError(w, http.StatusInternalServerError, "gregor store not wired")
			return
		}
		var req struct {
			UID      string `json:"uid"`
			Category string `json:"category"`
			Body     string `json:"body"`
			Key      string `json:"key"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			adminError(w, http.StatusBadRequest, "bad JSON: "+err.Error())
			return
		}
		uid, err := hex.DecodeString(req.UID)
		if err != nil || len(uid) != 16 || req.Category == "" {
			adminError(w, http.StatusBadRequest, "uid (16-byte hex) and category required")
			return
		}
		msgID := make([]byte, 16)
		if _, err := rand.Read(msgID); err != nil {
			adminError(w, http.StatusInternalServerError, err.Error())
			return
		}
		md := gregor1.Metadata{
			Uid_:           gregor1.UID(uid),
			MsgID_:         gregor1.MsgID(msgID),
			Ctime_:         gregor1.ToTime(time.Now()),
			InBandMsgType_: int(gregor.InBandMsgTypeUpdate),
		}
		item := gregor1.Item{Category_: gregor1.Category(req.Category), Body_: gregor1.Body(req.Body)}
		uidHex := hex.EncodeToString(uid)
		if req.Key == "" {
			gregorStore.DropCategory(uidHex, item.Category_)
		} else {
			gregorStore.DropCategoryKey(uidHex, item.Category_, req.Key)
		}
		gregorStore.AddKeyed(md, item, req.Key)
		n := broker.SendInBand(uidHex, gregor1.Message{Ibm_: &gregor1.InBandMessage{
			StateUpdate_: &gregor1.StateUpdateMessage{Md_: md, Creation_: &item},
		}})
		log.Printf("admin: gregor item uid=%s category=%s → %d connection(s)", uidHex, req.Category, n)
		adminJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "delivered": n})
	})
	mux.HandleFunc("/broker_state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			adminError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		uid := r.URL.Query().Get("uid")
		if uid == "" {
			adminError(w, http.StatusBadRequest, "uid query param required")
			return
		}
		recent := broker.RecentByUID(uid)
		adminJSON(w, http.StatusOK, map[string]interface{}{
			"status":     "ok",
			"uid":        uid,
			"deliveries": recent,
			"count":      len(recent),
		})
	})
	mux.HandleFunc("/explicit_team", func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			adminError(w, http.StatusInternalServerError, "store not wired")
			return
		}
		switch r.Method {
		case http.MethodPost:
			var body struct {
				TeamID string   `json:"team_id"`
				Name   string   `json:"name"`
				UIDs   []string `json:"uids"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				adminError(w, http.StatusBadRequest, "decode body: "+err.Error())
				return
			}
			if body.TeamID == "" {
				adminError(w, http.StatusBadRequest, "team_id required")
				return
			}
			store.RegisterExplicitTeam(body.TeamID, body.Name, body.UIDs)
			log.Printf("chat/admin: registered explicit team team_id=%s name=%q uids=%v",
				body.TeamID, body.Name, body.UIDs)
			adminJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "ok",
				"team_id": body.TeamID,
				"name":    body.Name,
				"uids":    body.UIDs,
			})
		case http.MethodGet:
			teamID := r.URL.Query().Get("team_id")
			if teamID == "" {
				adminError(w, http.StatusBadRequest, "team_id query param required")
				return
			}
			uids := store.ExplicitTeamMembers(teamID)
			adminJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "ok",
				"team_id": teamID,
				"name":    store.ExplicitTeamName(teamID),
				"uids":    uids,
			})
		default:
			adminError(w, http.StatusMethodNotAllowed, "POST or GET required")
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		adminError(w, http.StatusNotFound, "unknown chat server admin endpoint: "+r.URL.Path)
	})
	return mux
}

func adminJSON(w http.ResponseWriter, code int, body map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func adminError(w http.ResponseWriter, code int, msg string) {
	adminJSON(w, code, map[string]interface{}{"status": "error", "error": msg})
}
