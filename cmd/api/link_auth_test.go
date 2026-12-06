// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keybase/client/go/kbcrypto"
	"github.com/keybase/client/go/protocol/keybase1"
	codec "github.com/keybase/go-codec/codec"
)

// ---- helpers -------------------------------------------------------------

type testSigKey struct {
	priv kbcrypto.NaclSigningKeyPrivate
	pub  kbcrypto.NaclSigningKeyPublic
	kid  string
}

func newTestSigKey(b byte) testSigKey {
	seed := bytes.Repeat([]byte{b}, 32)
	priv, pub := pdpkaKeyFromSeed(seed)
	return testSigKey{priv: priv, pub: pub, kid: pub.GetKID().String()}
}

// signV1 signs a V1 link body (the JSON is the signed payload).
func (k testSigKey) signV1(t *testing.T, body map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sig, _, err := k.priv.SignToStringV0(raw, k.pub)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// signV2 signs a V2 outer link at (seqno, prev) whose curr is sha256(inner).
func (k testSigKey) signV2(t *testing.T, inner string, linkType int, seqno int, prev []byte) string {
	t.Helper()
	sum := sha256.Sum256([]byte(inner))
	outer, err := msgpackEncode(outerLinkV2Partial2{Version: 2, Seqno: int64(seqno), Prev: prev, Curr: sum[:], LinkType: linkType, SeqType: 3})
	if err != nil {
		t.Fatal(err)
	}
	sig, _, err := k.priv.SignToStringV0(outer, k.pub)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// at stamps a chain position onto a V1 link body (prev null for seqno 1).
// A user link also gets the fields the daemon always signs and libkb needs
// to import it (libkb/chain_link.go::unpackPayloadJSON): ctime and
// expire_in, body.key.username (looked up in the process-wide user store by
// body.key.uid), and body.key.eldest_kid once the user has an eldest key.
func at(body map[string]any, seqno int, prev []byte) map[string]any {
	body["seqno"] = seqno
	body["prev"] = nil
	if prev != nil {
		body["prev"] = hex.EncodeToString(prev)
	}
	b, _ := body["body"].(map[string]any)
	if _, team := b["team"]; b == nil || team {
		return body
	}
	if _, ok := body["ctime"]; !ok {
		body["ctime"] = 1700000000
	}
	if _, ok := body["expire_in"]; !ok {
		body["expire_in"] = 504576000
	}
	key, _ := b["key"].(map[string]any)
	uid, _ := key["uid"].(string)
	if us := activeUsers.Load(); us != nil && uid != "" {
		if u, ok := us.ByUID(uid); ok {
			if _, ok := key["username"]; !ok {
				key["username"] = u.Username
			}
			eldest := ""
			if u.SelfChain {
				eldest, _ = selfChainEldest(selfChainLinks(uid))
			} else {
				eldest = UserEldestKID(u.Username)
			}
			if _, ok := key["eldest_kid"]; !ok && eldest != "" && b["type"] != "eldest" {
				key["eldest_kid"] = eldest
			}
		}
	}
	return body
}

// seededEldestKey is the bootstrap eldest key of seeded user name: an active
// sibkey of its chain, as a provisioned device's key would be.
func seededEldestKey(name string) testSigKey {
	seed := userEldestSeed(name)
	priv, pub := pdpkaKeyFromSeed(seed[:])
	return testSigKey{priv: priv, pub: pub, kid: pub.GetKID().String()}
}

// linkIDOf is the link ID of a posted link: sha256 of its signed payload.
func linkIDOf(t *testing.T, link map[string]any) []byte {
	t.Helper()
	pkt, err := kbcrypto.DecodeArmoredNaclSigInfoPacket(link["sig"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pkt.Payload)
	return sum[:]
}

// nist builds a long-form NIST (libkb/nist.go) for uid signed by k.
func (k testSigKey) nist(t *testing.T, uid string) string {
	t.Helper()
	uidB, err := hex.DecodeString(uid)
	if err != nil {
		t.Fatal(err)
	}
	type payload struct {
		_struct   bool `codec:",toarray"` //nolint
		Version   int
		Mode      int
		Hostname  string
		UID       []byte
		DeviceID  []byte
		KID       []byte
		Generated int64
		Lifetime  int64
		SessionID []byte
	}
	type short struct {
		_struct     bool `codec:",toarray"` //nolint
		UID         []byte
		DeviceID    []byte
		Generated   int64
		Lifetime    int64
		SessionID   []byte
		OldNISTHash []byte
	}
	type sigT struct {
		_struct bool `codec:",toarray"` //nolint
		Version int
		Mode    int
		Sig     []byte
		Payload short
	}
	dev := bytes.Repeat([]byte{7}, 16)
	sid := bytes.Repeat([]byte{9}, 16)
	now := time.Now().Unix()
	p := payload{Version: 34, Mode: 1, Hostname: "keybase.io", UID: uidB, DeviceID: dev,
		KID: k.pub.GetKID().ToBytes(), Generated: now, Lifetime: 3600, SessionID: sid}
	var packed []byte
	if err := codec.NewEncoderBytes(&packed, kbcrypto.CodecHandle()).Encode(p); err != nil {
		t.Fatal(err)
	}
	info, err := k.priv.SignInfoV2(packed, k.pub, kbcrypto.SignaturePrefixNIST)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	tok := sigT{Version: 34, Mode: 1, Sig: info.Sig[:], Payload: short{UID: uidB, DeviceID: dev, Generated: now, Lifetime: 3600, SessionID: sid}}
	if err := codec.NewEncoderBytes(&out, codecHandle()).Encode(tok); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// useGlobalStores points the process-wide store pointers at the test's stores
// for the duration of the test.
func useGlobalStores(t *testing.T, users *UserStore, sc *SigchainStore) {
	prevU, prevS := activeUsers.Load(), activeSigchain.Load()
	activeUsers.Store(users)
	activeSigchain.Store(sc)
	t.Cleanup(func() {
		activeUsers.Store(prevU)
		activeSigchain.Store(prevS)
	})
}

func postLinks(t *testing.T, h func(http.ResponseWriter, *http.Request, *UserStore, *Sessions, *SigchainStore),
	users *UserStore, sessions *Sessions, sc *SigchainStore, auth string, body map[string]any) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/x.json", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("X-Keybase-Session", auth)
	}
	w := httptest.NewRecorder()
	h(w, req, users, sessions, sc)
	return envelopeCode(t, w)
}

func callerFor(users *UserStore, sessions *Sessions, auth string) string {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Keybase-Session", auth)
	name, _ := identifyCaller(req, users, sessions)
	return name
}

func sibkeyLink(t *testing.T, signer testSigKey, uid, newKID, devID string, seqno int, prev []byte) map[string]any {
	body := at(map[string]any{"body": map[string]any{
		"type": "sibkey", "version": 1,
		"key":    map[string]any{"uid": uid, "kid": signer.kid},
		"sibkey": map[string]any{"kid": newKID},
		"device": map[string]any{"id": devID, "kid": newKID, "type": "desktop", "name": "new", "status": 1},
	}}, seqno, prev)
	return map[string]any{"sig": signer.signV1(t, body), "signing_kid": signer.kid, "type": "sibkey"}
}

func newSelfChainUser(store *UserStore, name string, devKey *testSigKey) *User {
	u := &User{Username: name, UID: deriveUID(name), Salt: []byte("0123456789abcdef"), PPGeneration: 1, SelfChain: true}
	if devKey != nil {
		u.Devices = []*Device{{DeviceID: hex.EncodeToString([]byte(name + "-dev-000000"))[:30] + "18", Name: name + " dev", Type: "desktop", SigningKID: devKey.kid}}
	}
	store.Add(u)
	return u
}

// ---- lead 1: user-link delegation bound to the caller ---------------------

// TestKeyMultiSigMultiBindLinksToCaller: sig/multi and key/multi used to be
// unauthenticated and file links under the uid named in sig_inner, so anyone
// could add a device key to any user and then pass NIST/KBFS/chat
// authentication as them. Now the caller must authenticate, every link must
// name the caller and be signed by one of the caller's active keys (or a key
// delegated earlier in the batch, or self-signed for a first eldest).
func TestKeyMultiSigMultiBindLinksToCaller(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)

	vKey, aKey, xKey, nKey := newTestSigKey(1), newTestSigKey(2), newTestSigKey(3), newTestSigKey(4)
	victim := newSelfChainUser(users, "victim", &vKey)
	attacker := newSelfChainUser(users, "attacker", &aKey)
	attSess := sessions.Mint(attacker).Token

	evil := sibkeyLink(t, xKey, victim.UID, xKey.kid, "11111111111111111111111111111118", 1, nil)
	batch := map[string]any{"sigs": []any{evil}}

	// (a) unauthenticated → BAD_SESSION, nothing stored.
	for _, h := range []func(http.ResponseWriter, *http.Request, *UserStore, *Sessions, *SigchainStore){handleKeyMulti, handleSigMulti} {
		if code := postLinks(t, h, users, sessions, sc, "", batch); code != SCBadSession {
			t.Fatalf("unauthenticated post: code %d, want %d", code, SCBadSession)
		}
	}
	// (b) authenticated as the attacker, link naming the victim → refused.
	for _, h := range []func(http.ResponseWriter, *http.Request, *UserStore, *Sessions, *SigchainStore){handleKeyMulti, handleSigMulti} {
		if code := postLinks(t, h, users, sessions, sc, attSess, batch); code != SCSigWrongKey {
			t.Fatalf("cross-user link: code %d, want %d", code, SCSigWrongKey)
		}
	}
	if slices.Contains(userSigningKIDs(victim), xKey.kid) || len(sc.UserLinks(victim.UID)) != 0 {
		t.Fatalf("attacker key reached the victim's key set")
	}
	// (c) a NIST for the victim signed by the attacker key does not verify.
	if got := callerFor(users, sessions, xKey.nist(t, victim.UID)); got != "" {
		t.Fatalf("forged NIST accepted as %q", got)
	}
	// (d) a stolen victim session cannot delegate a key no active key signed.
	vSess := sessions.Mint(victim).Token
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, vSess, batch); code != SCSigWrongKey {
		t.Fatalf("session-only delegation: code %d, want %d", code, SCSigWrongKey)
	}

	// (e) legit: victim's device (NIST) delegates a new sibkey, and the new
	// key signs a subkey in the same batch.
	devID := "22222222222222222222222222222218"
	sib := sibkeyLink(t, vKey, victim.UID, nKey.kid, devID, 1, nil)
	sub := at(map[string]any{"body": map[string]any{
		"type": "subkey", "version": 1,
		"key":    map[string]any{"uid": victim.UID, "kid": nKey.kid},
		"subkey": map[string]any{"kid": "0121" + strings.Repeat("ab", 32) + "0a"},
		"device": map[string]any{"id": devID, "kid": "0121" + strings.Repeat("ab", 32) + "0a", "status": 1},
	}}, 2, linkIDOf(t, sib))
	good := map[string]any{"sigs": []any{
		sib,
		map[string]any{"sig": nKey.signV1(t, sub), "signing_kid": nKey.kid, "type": "subkey"},
	}}
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, vKey.nist(t, victim.UID), good); code != SCOk {
		t.Fatalf("legit delegation: code %d, want %d", code, SCOk)
	}
	if got := callerFor(users, sessions, nKey.nist(t, victim.UID)); got != "victim" {
		t.Fatalf("NIST by the newly delegated key: caller %q, want victim", got)
	}
	var dev *Device
	for _, d := range victim.Devices {
		if d.DeviceID == devID {
			dev = d
		}
	}
	if dev == nil || dev.Status != 0 || dev.SigningKID != nKey.kid || dev.EncryptKID == "" {
		t.Fatalf("delegated device record wrong: %+v", dev)
	}
	// (f) a retried post of the same batch is acknowledged, not re-stored.
	n := len(sc.UserLinks(victim.UID))
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, vKey.nist(t, victim.UID), good); code != SCOk {
		t.Fatalf("retried post: code %d, want %d", code, SCOk)
	}
	if len(sc.UserLinks(victim.UID)) != n {
		t.Fatalf("retried post re-stored links: %d → %d", n, len(sc.UserLinks(victim.UID)))
	}

	// (g) signup: a fresh self-chain user with only its signup session posts a
	// self-signed eldest and a per_user_key signed by it; a second eldest is
	// refused.
	fresh := newSelfChainUser(users, "fresh", nil)
	fSess := sessions.Mint(fresh).Token
	eKey, e2Key := newTestSigKey(5), newTestSigKey(6)
	eldest := func(k testSigKey) map[string]any {
		body := at(map[string]any{"body": map[string]any{
			"type": "eldest", "version": 1,
			"key":    map[string]any{"uid": fresh.UID, "kid": k.kid},
			"device": map[string]any{"id": "33333333333333333333333333333318", "kid": k.kid, "type": "desktop", "name": "first", "status": 1},
		}}, 1, nil)
		return map[string]any{"sig": k.signV1(t, body), "signing_kid": k.kid, "type": "eldest"}
	}
	el := eldest(eKey)
	puk := at(map[string]any{"body": map[string]any{"type": "per_user_key", "version": 1, "key": map[string]any{"uid": fresh.UID, "kid": eKey.kid}}}, 2, linkIDOf(t, el))
	signup := map[string]any{"sigs": []any{el, map[string]any{"sig": eKey.signV1(t, puk), "signing_kid": eKey.kid, "type": "per_user_key"}}}
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, fSess, signup); code != SCOk {
		t.Fatalf("signup eldest batch: code %d, want %d", code, SCOk)
	}
	if !slices.Contains(userSigningKIDs(fresh), eKey.kid) {
		t.Fatalf("eldest key not active after signup")
	}
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, fSess, map[string]any{"sigs": []any{eldest(e2Key)}}); code != SCSigWrongKey {
		t.Fatalf("second eldest: code %d, want %d", code, SCSigWrongKey)
	}
	// (h) a seeded (non-self-chain) user can never post an eldest.
	users.Seed()
	alice, _ := users.ByUsername("alice")
	aliceEldest := map[string]any{"body": map[string]any{"type": "eldest", "key": map[string]any{"uid": alice.UID, "kid": e2Key.kid}}}
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, sessions.Mint(alice).Token,
		map[string]any{"sigs": []any{map[string]any{"sig": e2Key.signV1(t, aliceEldest), "signing_kid": e2Key.kid, "type": "eldest"}}}); code != SCSigWrongKey {
		t.Fatalf("seeded-user eldest: code %d, want %d", code, SCSigWrongKey)
	}
}

// ---- lead 2: team links need team rights --------------------------------

// teamLink builds a team link as the daemon does (teams/sig.go): a V2 outer
// link over the inner JSON {body:{key,team,type,version:2}, ctime, prev,
// seqno, seq_type:3, tag:"signature"}. team.root and team.subteam_head get a
// generation-1 per-team key; any link whose team map has "per_team_key": n
// (an int) gets generation n. The key's reverse sig is made with a signing
// key derived from (team, generation), so the team chain player accepts it.
func teamLink(t *testing.T, k testSigKey, uid, typ, teamID string, team map[string]any, seqno int, prev []byte) map[string]any {
	t.Helper()
	team["id"] = teamID
	gen, _ := team["per_team_key"].(int)
	if gen == 0 && (typ == "team.root" || typ == "team.subteam_head") {
		gen = 1
	}
	inner := at(map[string]any{"body": map[string]any{
		"type": typ, "version": 2, "key": map[string]any{"uid": uid, "kid": k.kid}, "team": team,
	}, "ctime": 1700000000, "seq_type": 3, "tag": "signature"}, seqno, prev)
	if gen > 0 {
		ptk := ptkTestKey(teamID, gen)
		enc := sha256.Sum256([]byte(fmt.Sprintf("enc|%s|%d", teamID, gen)))
		sec := map[string]any{"generation": gen, "signing_kid": ptk.kid,
			"encryption_kid": "0121" + hex.EncodeToString(enc[:]) + "0a", "reverse_sig": nil}
		team["per_team_key"] = sec
		raw, _ := json.Marshal(inner)
		rsig, _, err := ptk.priv.SignToStringV0(raw, ptk.pub)
		if err != nil {
			t.Fatal(err)
		}
		sec["reverse_sig"] = rsig
	}
	raw, _ := json.Marshal(inner)
	innerS := string(raw)
	return map[string]any{"sig": k.signV2(t, innerS, v2LinkTypeFromString(typ), seqno, prev), "signing_kid": k.kid,
		"type": typ, "seq_type": 3, "sig_inner": innerS, "team_id": teamID, "version": 2}
}

// ptkTestKey is the per-team signing key of (team, generation) in tests.
func ptkTestKey(teamID string, gen int) testSigKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("ptk|%s|%d", teamID, gen)))
	priv, pub := pdpkaKeyFromSeed(seed[:])
	return testSigKey{priv: priv, pub: pub, kid: pub.GetKID().String()}
}

// rootTeamID is the team ID of a private root team (sha256 of its name).
func rootTeamID(name string) string {
	n, err := keybase1.TeamNameFromString(name)
	if err != nil {
		panic(err)
	}
	return n.ToPrivateTeamID().String()
}

// newTeamTestUser is a user with eldest seqno 1 (members are listed as
// uid%1) whose device key k is active.
func newTeamTestUser(store *UserStore, name string, k testSigKey) *User {
	u := &User{Username: name, UID: deriveUID(name), Salt: []byte("0123456789abcdef"), PPGeneration: 1, EldestSeqno: 1,
		Devices: []*Device{{DeviceID: hex.EncodeToString([]byte(name + "-dev-000000"))[:30] + "18", Name: name + " dev", Type: "desktop", SigningKID: k.kid}}}
	store.Add(u)
	return u
}

// TestSigMultiTeamLinksRequireTeamRights: team links used to be applied for
// any team_id without authentication. Now only an admin may change
// membership, rename or delete, a new team must not reuse an existing
// team_id or name, and a tampered sig_inner is refused.
func TestSigMultiTeamLinksRequireTeamRights(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	aKey, mKey, bKey := newTestSigKey(11), newTestSigKey(12), newTestSigKey(13)
	alice := newTeamTestUser(users, "talice", aKey)
	mallory := newTeamTestUser(users, "tmallory", mKey)
	bob := newTeamTestUser(users, "tbob", bKey)
	aNIST := func() string { return aKey.nist(t, alice.UID) }
	mNIST := func() string { return mKey.nist(t, mallory.UID) }
	T, T2 := rootTeamID("acme"), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb25"
	post := func(auth string, links ...map[string]any) int {
		sigs := make([]any, len(links))
		for i := range links {
			sigs[i] = links[i]
		}
		return postLinks(t, handleSigMulti, users, sessions, sc, auth, map[string]any{"sigs": sigs})
	}

	root := teamLink(t, aKey, alice.UID, "team.root", T, map[string]any{"name": "acme", "members": map[string]any{"owner": []string{alice.UID + "%1"}}}, 1, nil)
	if code := post(aNIST(), root); code != SCOk {
		t.Fatalf("alice creates acme: code %d", code)
	}
	if sc.LookupExplicitTeam("acme") != T {
		t.Fatalf("acme not registered")
	}
	addMallory := teamLink(t, mKey, mallory.UID, "team.change_membership", T, map[string]any{"members": map[string]any{"writer": []string{mallory.UID + "%1"}}}, 2, linkIDOf(t, root))
	if code := post("", addMallory); code != SCBadSession {
		t.Fatalf("unauthenticated change_membership: code %d, want %d", code, SCBadSession)
	}
	if code := post(mNIST(), addMallory); code != SCTeamWritePermDenied {
		t.Fatalf("outsider change_membership: code %d, want %d", code, SCTeamWritePermDenied)
	}
	if slices.Contains(sc.TeamMembers(T), mallory.UID) {
		t.Fatalf("outsider added to team")
	}
	steal := teamLink(t, mKey, mallory.UID, "team.root", T2, map[string]any{"name": "acme", "members": map[string]any{"owner": []string{mallory.UID + "%1"}}}, 1, nil)
	if code := post(mNIST(), steal); code == SCOk || sc.LookupExplicitTeam("acme") != T {
		t.Fatalf("team name re-pointed: code %d, acme → %s", code, sc.LookupExplicitTeam("acme"))
	}
	reroot := teamLink(t, mKey, mallory.UID, "team.root", T, map[string]any{"name": "mine", "members": map[string]any{"owner": []string{mallory.UID + "%1"}}}, 1, nil)
	if code := post(mNIST(), reroot); code == SCOk {
		t.Fatalf("second team.root on an existing team accepted")
	}
	del := teamLink(t, mKey, mallory.UID, "team.delete_up_pointer", T, map[string]any{}, 2, linkIDOf(t, root))
	if code := post(mNIST(), del); code != SCTeamWritePermDenied || sc.LookupExplicitTeam("acme") != T {
		t.Fatalf("outsider delete: code %d", code)
	}
	sub := teamLink(t, mKey, mallory.UID, "team.subteam_head", T2, map[string]any{"name": "acme.evil", "parent": map[string]any{"id": T}}, 1, nil)
	if code := post(mNIST(), sub); code != SCTeamWritePermDenied {
		t.Fatalf("outsider subteam: code %d, want %d", code, SCTeamWritePermDenied)
	}
	// Alice (owner) adds bob as a writer; bob (writer) cannot add mallory.
	addBob := teamLink(t, aKey, alice.UID, "team.change_membership", T, map[string]any{"members": map[string]any{"writer": []string{bob.UID + "%1"}}}, 2, linkIDOf(t, root))
	if code := post(aNIST(), addBob); code != SCOk || !slices.Contains(sc.TeamMembers(T), bob.UID) {
		t.Fatalf("owner adds bob: code %d members %v", code, sc.TeamMembers(T))
	}
	bobAdds := teamLink(t, bKey, bob.UID, "team.change_membership", T, map[string]any{"members": map[string]any{"writer": []string{mallory.UID + "%1"}}}, 3, linkIDOf(t, addBob))
	if code := post(bKey.nist(t, bob.UID), bobAdds); code != SCTeamWritePermDenied {
		t.Fatalf("writer change_membership: code %d, want %d", code, SCTeamWritePermDenied)
	}
	// A valid alice signature with a tampered sig_inner is refused.
	tampered := teamLink(t, aKey, alice.UID, "team.change_membership", T, map[string]any{"members": map[string]any{"reader": []string{bob.UID + "%1"}}}, 3, linkIDOf(t, addBob))
	tampered["sig_inner"] = strings.Replace(tampered["sig_inner"].(string), bob.UID, mallory.UID, 1)
	if code := post(aNIST(), tampered); code != SCKeyBadSig {
		t.Fatalf("tampered sig_inner: code %d, want %d", code, SCKeyBadSig)
	}
	if slices.Contains(sc.TeamMembers(T), mallory.UID) {
		t.Fatalf("mallory ended up in the team")
	}
}

// ---- lead 6: simplified signups are real, credentialed accounts ---------

func signupForm(t *testing.T, store *UserStore, sessions *Sessions, form url.Values) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/signup.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleSignup(w, req, store, sessions)
	return envelopeCode(t, w)
}

func loginForm(t *testing.T, store *UserStore, sessions *Sessions, form url.Values) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/login.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleLogin(w, req, store, sessions)
	return envelopeCode(t, w)
}

// TestSimplifiedSignupIsCredentialed: a signup with a plaintext passphrase and
// no pwh used to create a non-self-chain account with no verifier, so login
// needed only the username and NISTs could be forged from the public
// constant-derived keys. It is now a self-chain account whose login needs the
// passphrase and whose key set holds no constant-derived key.
func TestSimplifiedSignupIsCredentialed(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)

	if code := signupForm(t, users, sessions, url.Values{"username": {"victim1"}, "email": {"v@example.test"}, "passphrase": {"longenough1"}}); code != SCOk {
		t.Fatalf("signup: code %d", code)
	}
	u, _ := users.ByUsername("victim1")
	if !u.SelfChain || u.PassphraseVerifier == "" || u.PWHash != "" {
		t.Fatalf("simplified signup stored SelfChain=%v verifier=%q", u.SelfChain, u.PassphraseVerifier)
	}
	if code := loginForm(t, users, sessions, url.Values{"email_or_username": {"victim1"}}); code != SCBadLoginPassword {
		t.Fatalf("login without proof: code %d, want %d", code, SCBadLoginPassword)
	}
	if code := loginForm(t, users, sessions, url.Values{"email_or_username": {"victim1"}, "passphrase": {"wrong-passphrase"}}); code != SCBadLoginPassword {
		t.Fatalf("login wrong passphrase: code %d, want %d", code, SCBadLoginPassword)
	}
	if code := loginForm(t, users, sessions, url.Values{"email_or_username": {"victim1"}, "passphrase": {"longenough1"}}); code != SCOk {
		t.Fatalf("login right passphrase: code %d, want %d", code, SCOk)
	}
	// No constant-derived key authenticates the account.
	seed := userEldestSeed("victim1")
	edPriv := ed25519.NewKeyFromSeed(seed[:])
	var k testSigKey
	copy(k.priv[:], edPriv)
	copy(k.pub[:], edPriv.Public().(ed25519.PublicKey))
	k.kid = k.pub.GetKID().String()
	if got := callerFor(users, sessions, k.nist(t, u.UID)); got != "" {
		t.Fatalf("NIST from the public eldest seed accepted as %q", got)
	}
	_, paperKID, _ := PaperKeyPrivateAndKID(IntegrationPaperKeyPhrase)
	if kids := userSigningKIDs(u); slices.Contains(kids, UserEldestKID("victim1")) || slices.Contains(kids, paperKID) {
		t.Fatalf("constant-derived key in a real signup's key set: %v", kids)
	}
	// A credential-less real signup (bot_token, no pwh) cannot log in.
	if code := signupForm(t, users, sessions, url.Values{"username": {"botnopw"}, "bot_token": {"tok"}}); code != SCOk {
		t.Fatalf("bot signup: code %d", code)
	}
	if code := loginForm(t, users, sessions, url.Values{"email_or_username": {"botnopw"}}); code != SCBadLoginPassword {
		t.Fatalf("credential-less login: code %d, want %d", code, SCBadLoginPassword)
	}
}

// ---- lead 7: reset_password ----------------------------------------------

// TestResetPasswordRequiresOwnSession: account/reset_password used to be
// anonymous and rotate the salt (stranding the salt-bound verifiers). It now
// needs the account's own session and never touches the salt.
func TestResetPasswordRequiresOwnSession(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	useGlobalStores(t, users, NewSigchainStore())
	victim := newSelfChainUser(users, "rpvictim", nil)
	victim.PWHash = strings.Repeat("ab", 32)
	other := newSelfChainUser(users, "rpother", nil)
	vSess := sessions.Mint(victim)
	salt := victim.SaltHex()

	reset := func(auth string) int {
		form := url.Values{"username": {"rpvictim"}, "new_passphrase": {"xxxxxxxxxx"}}
		req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/account/reset_password.json", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth != "" {
			req.Header.Set("X-Keybase-Session", auth)
		}
		w := httptest.NewRecorder()
		handleResetPassword(w, req, users, sessions)
		return envelopeCode(t, w)
	}
	if code := reset(""); code != SCBadSession {
		t.Fatalf("anonymous reset: code %d, want %d", code, SCBadSession)
	}
	if code := reset(sessions.Mint(other).Token); code != SCBadSession {
		t.Fatalf("other user's reset: code %d, want %d", code, SCBadSession)
	}
	if _, ok := sessions.ByToken(vSess.Token); !ok || victim.SaltHex() != salt || victim.PPGeneration != 1 {
		t.Fatalf("refused reset changed state")
	}
	if code := reset(vSess.Token); code != SCOk {
		t.Fatalf("own reset: code %d, want %d", code, SCOk)
	}
	if victim.SaltHex() != salt {
		t.Fatalf("reset rotated the salt")
	}
	if _, ok := sessions.ByToken(vSess.Token); ok || victim.PPGeneration != 2 {
		t.Fatalf("own reset: sessions not revoked or ppgen %d", victim.PPGeneration)
	}
}

// ---- lead 8: revoked keys -------------------------------------------------

// TestRevokedDeviceKeysDoNotAuthenticate: a revoked device (key/revoke, or a
// revoke link posted to key/multi as `keybase device remove` does) used to
// keep authenticating. Its keys now drop out of the NIST key set and of
// public_keys.active_kids, while all_bundles keeps them for chain replay.
func TestRevokedDeviceKeysDoNotAuthenticate(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	sc := NewSigchainStore()
	useGlobalStores(t, users, sc)
	aKey, bKey := newTestSigKey(21), newTestSigKey(22)
	encA := "0121" + strings.Repeat("a1", 32) + "0a"

	// Legacy key/revoke on a seeded-style user.
	legacy := &User{Username: "revtest", UID: deriveUID("revtest"), Salt: []byte("0123456789abcdef"), PPGeneration: 1,
		Devices: []*Device{
			{DeviceID: "a0000000000000000000000000000018", SigningKID: aKey.kid, EncryptKID: encA},
			{DeviceID: "b0000000000000000000000000000018", SigningKID: bKey.kid},
		}}
	users.Add(legacy)
	form := url.Values{"kid": {aKey.kid}}
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/key/revoke.json", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Keybase-Session", sessions.Mint(legacy).Token)
	w := httptest.NewRecorder()
	handleKeyRevoke(w, req, users, sessions)
	if code := envelopeCode(t, w); code != SCOk {
		t.Fatalf("key/revoke: code %d", code)
	}
	if got := callerFor(users, sessions, aKey.nist(t, legacy.UID)); got != "" {
		t.Fatalf("revoked key NIST accepted as %q", got)
	}
	if got := callerFor(users, sessions, bKey.nist(t, legacy.UID)); got != "revtest" {
		t.Fatalf("active key NIST: caller %q", got)
	}
	pk := publicKeysFor(legacy)
	if all := pk["all_bundles"].([]string); !slices.Contains(all, aKey.kid) {
		t.Fatalf("revoked key dropped from all_bundles (daemon needs it): %v", all)
	}
	if act := pk["active_kids"].([]string); slices.Contains(act, aKey.kid) || slices.Contains(act, encA) || !slices.Contains(act, bKey.kid) {
		t.Fatalf("active_kids wrong: %v", act)
	}

	// Revoke link through key/multi on a self-chain user (RevokeEngine).
	u := newSelfChainUser(users, "revself", nil)
	u.Devices = []*Device{
		{DeviceID: "c0000000000000000000000000000018", SigningKID: aKey.kid, EncryptKID: encA},
		{DeviceID: "d0000000000000000000000000000018", SigningKID: bKey.kid},
	}
	body := at(map[string]any{"body": map[string]any{
		"type": "revoke", "version": 1,
		"key":    map[string]any{"uid": u.UID, "kid": bKey.kid},
		"revoke": map[string]any{"kids": []string{aKey.kid, encA}},
		"device": map[string]any{"id": "c0000000000000000000000000000018", "type": "desktop", "status": 2},
	}}, 1, nil)
	link := map[string]any{"sig": bKey.signV1(t, body), "signing_kid": bKey.kid, "type": "revoke"}
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, bKey.nist(t, u.UID), map[string]any{"sigs": []any{link}}); code != SCOk {
		t.Fatalf("revoke link: code %d", code)
	}
	if u.Devices[0].Status != 1 || !chainRevokedKIDs(u.UID)[aKey.kid] {
		t.Fatalf("revoke link not applied: status %d", u.Devices[0].Status)
	}
	if got := callerFor(users, sessions, aKey.nist(t, u.UID)); got != "" {
		t.Fatalf("chain-revoked key NIST accepted as %q", got)
	}
	// The revoked device cannot resurrect itself by re-posting a sibkey.
	resurrect := sibkeyLink(t, aKey, u.UID, aKey.kid, "c0000000000000000000000000000018", 2, linkIDOf(t, link))
	if code := postLinks(t, handleKeyMulti, users, sessions, sc, bKey.nist(t, u.UID), map[string]any{"sigs": []any{resurrect}}); code != SCSigWrongKey {
		t.Fatalf("resurrecting sibkey by revoked key: code %d, want %d", code, SCSigWrongKey)
	}
}

// ---- lead 11: passphrase/replace -------------------------------------------

// TestPassphraseReplaceNeedsOldProofAndRotates: passphrase/replace used to
// accept a new pwh from any session with no old-passphrase proof, keep the old
// PDPKA5 key valid and leave other sessions logged in.
func TestPassphraseReplaceNeedsOldProofAndRotates(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	useGlobalStores(t, users, NewSigchainStore())
	k0, k1 := newTestSigKey(31), newTestSigKey(32)
	u := newSelfChainUser(users, "ppvictim", nil)
	u.PWHash = strings.Repeat("cd", 32)
	u.PDPKA5KID = k0.kid
	s1, s2 := sessions.Mint(u), sessions.Mint(u)

	if code := replacePassphrase(t, users, sessions, s1.Token, map[string]any{"pwh": strings.Repeat("ee", 32)}); code != SCBadLoginPassword {
		t.Fatalf("replace without old proof: code %d, want %d", code, SCBadLoginPassword)
	}
	if u.PWHash != strings.Repeat("cd", 32) {
		t.Fatalf("pwh changed without proof")
	}
	old := signPDPKA5(t, getSaltLoginSession(t, users, sessions, "ppvictim"), k0.kid, k0.priv, k0.pub)
	if code := replacePassphrase(t, users, sessions, s1.Token, map[string]any{
		"old_pdpka5": old, "pwh": strings.Repeat("ef", 32), "pdpka5_kid": k1.kid,
	}); code != SCOk {
		t.Fatalf("replace with old proof: code %d", code)
	}
	if u.PDPKA5KID != k1.kid {
		t.Fatalf("PDPKA5KID not rotated: %s", u.PDPKA5KID)
	}
	if _, ok := sessions.ByToken(s2.Token); ok {
		t.Fatalf("other session survived the passphrase change")
	}
	if _, ok := sessions.ByToken(s1.Token); !ok {
		t.Fatalf("caller's own session was revoked")
	}
	stale := signPDPKA5(t, getSaltLoginSession(t, users, sessions, "ppvictim"), k0.kid, k0.priv, k0.pub)
	if code := pdpkaLogin(t, users, sessions, "ppvictim", stale); code != SCBadLoginPassword {
		t.Fatalf("old passphrase still logs in: code %d", code)
	}
	fresh := signPDPKA5(t, getSaltLoginSession(t, users, sessions, "ppvictim"), k1.kid, k1.priv, k1.pub)
	if code := pdpkaLogin(t, users, sessions, "ppvictim", fresh); code != SCOk {
		t.Fatalf("new passphrase login: code %d", code)
	}

	// A website account proves the old passphrase against its verifier.
	if code := signupForm(t, users, sessions, url.Values{"username": {"ppweb"}, "email": {"w@example.test"}, "passphrase": {"hunter2hunter2"}}); code != SCOk {
		t.Fatalf("signup: %d", code)
	}
	web, _ := users.ByUsername("ppweb")
	ws := sessions.Mint(web).Token
	if code := replacePassphrase(t, users, sessions, ws, map[string]any{"old_passphrase": "nope-nope-nope", "pwh": strings.Repeat("aa", 32)}); code != SCBadLoginPassword {
		t.Fatalf("web replace wrong old passphrase: code %d", code)
	}
	if code := replacePassphrase(t, users, sessions, ws, map[string]any{"old_passphrase": "hunter2hunter2", "pwh": strings.Repeat("aa", 32)}); code != SCOk {
		t.Fatalf("web replace right old passphrase: code %d", code)
	}
	if web.PassphraseVerifier != "" || web.PWHash != strings.Repeat("aa", 32) {
		t.Fatalf("web replace did not swap credentials")
	}
}

// ---- lead 12: deleted accounts ------------------------------------------

// TestDeletedAccountStopsAuthenticating: deleting an account used to leave its
// sessions and device NISTs valid.
func TestDeletedAccountStopsAuthenticating(t *testing.T) {
	users := NewUserStore()
	sessions := NewSessions()
	useGlobalStores(t, users, NewSigchainStore())
	k := newTestSigKey(41)
	u := newSelfChainUser(users, "dummydel", &k)
	tok := sessions.Mint(u).Token
	req := httptest.NewRequest(http.MethodPost, "/_/api/1.0/delete.json", nil)
	req.Header.Set("X-Keybase-Session", tok)
	w := httptest.NewRecorder()
	handleAccountDelete(w, req, users, sessions)
	if code := envelopeCode(t, w); code != SCOk || !u.Deleted {
		t.Fatalf("delete: code %d deleted=%v", code, u.Deleted)
	}
	if got := callerFor(users, sessions, tok); got != "" {
		t.Fatalf("session survived delete: %q", got)
	}
	if got := callerFor(users, sessions, k.nist(t, u.UID)); got != "" {
		t.Fatalf("device NIST survived delete: %q", got)
	}
	// requireSession also refuses a deleted account's session.
	tok2 := sessions.Mint(u).Token
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.Header.Set("X-Keybase-Session", tok2)
	if s := requireSession(httptest.NewRecorder(), r2, sessions); s != nil {
		t.Fatalf("requireSession accepted a deleted account")
	}
	if act := publicKeysFor(u)["active_kids"].([]string); len(act) != 0 {
		t.Fatalf("deleted account has active keys: %v", act)
	}
}
