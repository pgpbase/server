// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// emulatorAdminHandler exposes the side-channel /__emulator/public/* HTTP
// surface on the kbfs server. It lets kbfs-public (the public-pages
// frontend) resolve username -> public-folder tree -> file bytes against the
// emulator's authoritative PublicStore, without decoding real KBFS blocks.
//
// Mounted under http.StripPrefix("/__emulator", ...), so routes here omit the
// prefix. Mirrors cmd/chat/emulator_admin.go.
//
//	GET  /public/users               -> {"status","users":[...]}
//	POST /public/seed                -> body {user, files:[{path,content,mtime}]}
//	GET  /public/stat/<user>/<path>  -> {name,is_dir,size,mtime}
//	GET  /public/list/<user>/<path>  -> {"entries":[{...}]}
//	GET  /public/raw/<user>/<path>   -> raw bytes (+ X-Kbfs-Mtime, Content-Length)
//
// Status codes mirror the kbfs-public Source sentinels and LocalDir semantics:
// 404 for missing (and list-of-a-file, like ENOTDIR), 400 for a malformed
// request (and raw-of-a-directory, like Open-of-dir → ErrInvalid).
func emulatorAdminHandler(store *PublicStore) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/public/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			adminError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		adminJSON(w, http.StatusOK, map[string]interface{}{
			"status": "ok",
			"users":  store.ListUsers(),
		})
	})

	mux.HandleFunc("/public/seed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			adminError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var body struct {
			User  string       `json:"user"`
			Files []PublicFile `json:"files"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminError(w, http.StatusBadRequest, "decode body: "+err.Error())
			return
		}
		if !validPublicUser(body.User) {
			adminError(w, http.StatusBadRequest, "invalid or missing user")
			return
		}
		n := store.Seed(body.User, body.Files)
		log.Printf("kbfs/admin: seeded public folder user=%s files=%d", body.User, n)
		adminJSON(w, http.StatusOK, map[string]interface{}{
			"status": "ok",
			"user":   body.User,
			"files":  n,
		})
	})

	mux.HandleFunc("/public/stat/", publicResolve(store, "stat"))
	mux.HandleFunc("/public/list/", publicResolve(store, "list"))
	mux.HandleFunc("/public/raw/", publicResolve(store, "raw"))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		adminError(w, http.StatusNotFound, "unknown kbfs server admin endpoint: "+r.URL.Path)
	})
	return mux
}

// publicResolve handles the stat/list/raw read endpoints, which share the
// /public/<op>/<user>/<path> shape.
func publicResolve(store *PublicStore, op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			adminError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/public/"+op+"/")
		user, rel, _ := strings.Cut(rest, "/")
		if !validPublicUser(user) {
			adminError(w, http.StatusBadRequest, "invalid or missing user")
			return
		}
		cleanedRel := ""
		if rel != "" {
			c, ok := cleanRel(rel)
			if !ok {
				adminError(w, http.StatusBadRequest, "invalid path")
				return
			}
			cleanedRel = c
		}

		switch op {
		case "stat":
			ent, ok := store.Stat(user, cleanedRel)
			if !ok {
				adminError(w, http.StatusNotFound, "not found")
				return
			}
			adminJSON(w, http.StatusOK, ent)
		case "list":
			ents, ok := store.List(user, cleanedRel)
			if !ok {
				adminError(w, http.StatusNotFound, "not found")
				return
			}
			adminJSON(w, http.StatusOK, struct {
				Entries []pubEntry `json:"entries"`
			}{ents})
		case "raw":
			f, kind := store.Open(user, cleanedRel)
			switch kind {
			case kindFile:
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("X-Kbfs-Mtime", strconv.FormatInt(f.MTime, 10))
				w.Header().Set("Content-Length", strconv.Itoa(len(f.Content)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(f.Content)
			case kindDir:
				// Open-of-a-directory → ErrInvalid, matching LocalDir.
				adminError(w, http.StatusBadRequest, "is a directory")
			default:
				adminError(w, http.StatusNotFound, "not found")
			}
		}
	}
}

func adminJSON(w http.ResponseWriter, code int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func adminError(w http.ResponseWriter, code int, msg string) {
	adminJSON(w, code, map[string]interface{}{"status": "error", "error": msg})
}
