// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/keybase/client/go/protocol/keybase1"
)

// notifyPost posts links like f.expect(SCOk, ...) and returns the gregor
// items sig/multi would send for them.
func (f *playerFixture) notifyPost(what string, k testSigKey, u *User, links ...map[string]any) []teamNotifyPush {
	f.t.Helper()
	posted := make([]postedLink, len(links))
	for i, l := range links {
		posted[i] = postedLink{Type: l["type"].(string), TeamID: l["team_id"].(string), SigInner: l["sig_inner"].(string)}
	}
	n := newTeamNotifier(f.sc, posted)
	f.expect(SCOk, what, k, u, links...)
	return n.plan(u.UID, posted)
}

// recipients lists the UIDs that get category, sorted.
func recipients(pushes []teamNotifyPush, category string) []string {
	var out []string
	for _, p := range pushes {
		if p.Category == category {
			out = append(out, p.UID)
		}
	}
	sort.Strings(out)
	return out
}

// changeRow decodes the single TeamChangeRow of category's items (all
// recipients get the same body).
func changeRow(t *testing.T, pushes []teamNotifyPush, category string) keybase1.TeamChangeRow {
	t.Helper()
	var body string
	for _, p := range pushes {
		if p.Category != category {
			continue
		}
		if body != "" && p.Body != body {
			t.Fatalf("%s bodies differ: %s vs %s", category, body, p.Body)
		}
		body = p.Body
	}
	var rows []keybase1.TeamChangeRow
	if err := json.Unmarshal([]byte(body), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("%s body %q: %v (%d rows)", category, body, err, len(rows))
	}
	return rows[0]
}

func eqUIDs(t *testing.T, what string, got []string, want ...*User) {
	t.Helper()
	w := uidSet(want...)
	if strings.Join(got, ",") != strings.Join(w, ",") {
		t.Fatalf("%s: recipients %v, want %v", what, got, w)
	}
}

// TestTeamNotifyRootTeam: add, remove (with a key rotation), settings and
// delete on a root team produce upstream's gregor items for the right users.
func TestTeamNotifyRootTeam(t *testing.T) {
	f := newPlayerFixture(t)
	aKey, bKey, cKey := newTestSigKey(141), newTestSigKey(142), newTestSigKey(143)
	alice := newTeamTestUser(f.users, "nalice", aKey)
	bob := newTeamTestUser(f.users, "nbob", bKey)
	carol := newTeamTestUser(f.users, "ncarol", cKey)
	T := rootTeamID("nteam")

	p := f.notifyPost("root", aKey, alice,
		f.link(aKey, alice, "team.root", T, map[string]any{"name": "nteam", "members": members("owner", alice)["members"]}))
	eqUIDs(t, "root team.change", recipients(p, "team.change"), alice)
	if got := recipients(p, "team.newly_added_to_team"); len(got) != 0 {
		t.Fatalf("creator got team.newly_added_to_team: %v", got)
	}

	p = f.notifyPost("add bob and carol", aKey, alice,
		f.link(aKey, alice, "team.change_membership", T, map[string]any{"members": map[string]any{
			"writer": []string{uv1(bob)}, "reader": []string{uv1(carol)}}}))
	eqUIDs(t, "add team.change", recipients(p, "team.change"), alice, bob, carol)
	eqUIDs(t, "add team.newly_added_to_team", recipients(p, "team.newly_added_to_team"), bob, carol)
	if got := recipients(p, "team.exit"); len(got) != 0 {
		t.Fatalf("team.exit on an add: %v", got)
	}
	row := changeRow(t, p, "team.change")
	if row.Id != keybase1.TeamID(T) || row.Name != "nteam" || !row.MembershipChanged || row.KeyRotated || row.Misc ||
		row.ImplicitTeam || row.LatestSeqno != 2 {
		t.Fatalf("add row %+v", row)
	}
	for _, x := range p {
		if x.Key != T {
			t.Fatalf("push %+v not keyed by the team ID", x)
		}
		if x.Category == "team.newly_added_to_team" && x.Body != `[{"id":"`+T+`","name":"nteam","implicit_team":false}]` {
			t.Fatalf("newly_added body %s", x.Body)
		}
	}

	// alice removes bob and rotates the key in the same link, as the
	// daemon does.
	rm := f.link(aKey, alice, "team.change_membership", T, map[string]any{
		"members": map[string]any{"none": []string{uv1(bob)}}, "per_team_key": 2})
	p = f.notifyPost("remove bob", aKey, alice, rm)
	eqUIDs(t, "remove team.change", recipients(p, "team.change"), alice, bob, carol)
	eqUIDs(t, "remove team.exit", recipients(p, "team.exit"), bob)
	if got := recipients(p, "team.newly_added_to_team"); len(got) != 0 {
		t.Fatalf("team.newly_added_to_team on a removal: %v", got)
	}
	row = changeRow(t, p, "team.change")
	if !row.MembershipChanged || !row.KeyRotated || row.LatestSeqno != 3 {
		t.Fatalf("remove row %+v", row)
	}
	for _, x := range p {
		if x.Category == "team.exit" && x.Body != `[{"id":"`+T+`"}]` {
			t.Fatalf("team.exit body %s", x.Body)
		}
	}

	// carol leaves: she gets team.exit too.
	p = f.notifyPost("carol leaves", cKey, carol, f.link(cKey, carol, "team.leave", T, map[string]any{}))
	eqUIDs(t, "leave team.change", recipients(p, "team.change"), alice, carol)
	eqUIDs(t, "leave team.exit", recipients(p, "team.exit"), carol)

	// A settings link: misc, no membership change.
	p = f.notifyPost("settings", aKey, alice,
		f.link(aKey, alice, "team.settings", T, map[string]any{"settings": map[string]any{"open": map[string]any{"enabled": false}}}))
	eqUIDs(t, "settings team.change", recipients(p, "team.change"), alice)
	if row = changeRow(t, p, "team.change"); !row.Misc || row.MembershipChanged || row.KeyRotated {
		t.Fatalf("settings row %+v", row)
	}

	// Delete: team.delete to the members, nothing else.
	p = f.notifyPost("delete", aKey, alice, f.link(aKey, alice, "team.delete_root", T, map[string]any{}))
	eqUIDs(t, "delete team.delete", recipients(p, "team.delete"), alice)
	if len(p) != 1 {
		t.Fatalf("delete pushes %+v", p)
	}
	if row = changeRow(t, p, "team.delete"); row.Name != "nteam" {
		t.Fatalf("delete row %+v", row)
	}
}

// TestTeamNotifySubteam: a subteam's implicit admins hear about its
// changes; a rename goes out as team.rename with the new name; the parent's
// half of a subteam create/rename is a misc team.change to the parent.
func TestTeamNotifySubteam(t *testing.T) {
	f := newPlayerFixture(t)
	oKey, bKey := newTestSigKey(151), newTestSigKey(152)
	owner := newTeamTestUser(f.users, "nsowner", oKey)
	bob := newTeamTestUser(f.users, "nsbob", bKey)
	T := rootTeamID("nsteam")
	S := "dddddddddddddddddddddddddddddd25"
	admin := map[string]any{"team_id": T, "seqno": 1, "seq_type": 3}

	f.expect(SCOk, "root", oKey, owner, f.link(oKey, owner, "team.root", T, map[string]any{"name": "nsteam", "members": members("owner", owner)["members"]}))
	newSub := f.link(oKey, owner, "team.new_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "nsteam.sub"}})
	head := teamLink(t, oKey, owner.UID, "team.subteam_head", S, map[string]any{"name": "nsteam.sub",
		"parent": map[string]any{"id": T, "seqno": 2, "seq_type": 3}, "members": map[string]any{}, "admin": admin}, 1, nil)
	p := f.notifyPost("subteam create", oKey, owner, newSub, head)
	// Both teams' items go to the owner (the subteam's implicit admin).
	var teamsSeen []string
	for _, x := range p {
		if x.Category == "team.change" && x.UID == owner.UID {
			teamsSeen = append(teamsSeen, x.Key)
		}
	}
	sort.Strings(teamsSeen)
	want := []string{S, T}
	sort.Strings(want)
	if strings.Join(teamsSeen, ",") != strings.Join(want, ",") {
		t.Fatalf("subteam create: team.change for %v, want %v", teamsSeen, want)
	}

	p = f.notifyPost("implicit admin adds bob", oKey, owner,
		f.link(oKey, owner, "team.change_membership", S, map[string]any{"members": map[string]any{"writer": []string{uv1(bob)}}, "admin": admin}))
	eqUIDs(t, "subteam add team.change", recipients(p, "team.change"), owner, bob)
	eqUIDs(t, "subteam add newly_added", recipients(p, "team.newly_added_to_team"), bob)
	if row := changeRow(t, p, "team.change"); row.Name != "nsteam.sub" || row.Id != keybase1.TeamID(S) {
		t.Fatalf("subteam row %+v", row)
	}

	ren := f.link(oKey, owner, "team.rename_subteam", T, map[string]any{"subteam": map[string]any{"id": S, "name": "nsteam.sub2"}})
	up := f.link(oKey, owner, "team.rename_up_pointer", S, map[string]any{"name": "nsteam.sub2",
		"parent": map[string]any{"id": T, "seqno": f.seqnos[T] + 1, "seq_type": 3}, "admin": admin})
	p = f.notifyPost("rename", oKey, owner, ren, up)
	eqUIDs(t, "rename team.rename", recipients(p, "team.rename"), owner, bob)
	if row := changeRow(t, p, "team.rename"); row.Name != "nsteam.sub2" || row.Id != keybase1.TeamID(S) {
		t.Fatalf("rename row %+v", row)
	}
	eqUIDs(t, "rename parent team.change", recipients(p, "team.change"), owner)
	if row := changeRow(t, p, "team.change"); row.Id != keybase1.TeamID(T) || !row.Misc {
		t.Fatalf("parent row %+v", row)
	}
}

// TestPushKeyedGregorItem: the pusher posts the item with its key to the
// chat server's /gregor_item.
func TestPushKeyedGregorItem(t *testing.T) {
	got := make(chan map[string]string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__emulator/gregor_item" {
			http.NotFound(w, r)
			return
		}
		var m map[string]string
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &m)
		got <- m
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	p := NewChatPusher(srv.URL + "/__emulator")
	sendTeamNotifications(p, []teamNotifyPush{
		{UID: "u1", Category: "team.exit", Body: `[{"id":"t"}]`, Key: "t"},
		{UID: "u2", Category: "team.change", Body: `[]`, Key: "t"},
	})
	for _, want := range []map[string]string{
		{"uid": "u1", "category": "team.exit", "body": `[{"id":"t"}]`, "key": "t"},
		{"uid": "u2", "category": "team.change", "body": `[]`, "key": "t"},
	} {
		select {
		case m := <-got:
			for k, v := range want {
				if m[k] != v {
					t.Fatalf("pushed %v, want %v", m, want)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no push")
		}
	}
}

// TestTeamGetRefusesRemovedMember: after his removal bob's team/get is
// refused with SCTeamReadError (2623), as upstream refuses a non-member, so
// his daemon reports "not a member" instead of loading stale keys; the
// remaining member still loads the team.
func TestTeamGetRefusesRemovedMember(t *testing.T) {
	f := newPlayerFixture(t)
	aKey, bKey := newTestSigKey(161), newTestSigKey(162)
	alice := newTeamTestUser(f.users, "galice", aKey)
	bob := newTeamTestUser(f.users, "gbob", bKey)
	T := rootTeamID("gteam")
	f.expect(SCOk, "root", aKey, alice, f.link(aKey, alice, "team.root", T, map[string]any{"name": "gteam", "members": members("owner", alice)["members"]}))
	f.expect(SCOk, "add bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("writer", bob)))
	get := func(k testSigKey, u *User) int {
		req := httptest.NewRequest(http.MethodGet, "/_/api/1.0/team/get.json?id="+T, nil)
		req.Header.Set("X-Keybase-Session", k.nist(t, u.UID))
		w := httptest.NewRecorder()
		handleTeamGet(w, req, f.users, f.sessions, f.sc)
		return envelopeCode(t, w)
	}
	if code := get(bKey, bob); code != SCOk {
		t.Fatalf("member bob: code %d", code)
	}
	f.expect(SCOk, "remove bob", aKey, alice, f.link(aKey, alice, "team.change_membership", T, members("none", bob)))
	if code := get(bKey, bob); code != 2623 {
		t.Fatalf("removed bob: code %d, want 2623", code)
	}
	if code := get(aKey, alice); code != SCOk {
		t.Fatalf("alice: code %d", code)
	}
}
