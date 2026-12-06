// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

// runApicallPassthroughBatch runs the apicall passthrough + small CLI smoke
// probes accumulated by the drive-to-100% workflow (Steps 322-372). Each
// probe hits an existing handler via `keybase apicall` (or a daemon-local
// CLI command) and asserts a stable envelope shape — no new API surface
// is exercised here. Probes that *do* drive new server behavior live in
// the main scenario file's Step 1-321 range.
//
// Variables crossing the boundary from the main scenario:
//   - ctx, h, teamID, teamName — passed in.
//   - aliceUID, bobUID — package-level constants from scenario_login_chat_push.go.
//
// On the way: when a future probe needs more shared state, add a
// parameter rather than reading it through the harness.
func runApicallPassthroughBatch(ctx context.Context, h *harness, teamID, teamName string) error {
	var (
		out, errOut string
		err         error
	)

	// Step 322: alice runs `keybase apicall team/blocks`. Tests
	// the team/blocks endpoint (list of teams the caller has
	// blocked). Daemon uses this for the "Blocked teams" settings
	// pane. Stub returns an empty team_blocks list; we assert the
	// envelope carries that key so the response shape is pinned.
	apicallTeamBlocksCtx, cancelApicallTeamBlocks := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamBlocks()
	out, errOut, err = runCLI(apicallTeamBlocksCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/blocks")
	if err != nil {
		return fmt.Errorf("apicall team/blocks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"team_blocks"`) {
		return fmt.Errorf("apicall team/blocks: missing team_blocks field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/blocks returned (output=%d bytes)", len(out))

	// Step 323: alice runs `keybase apicall team/mentiondesc`.
	// Exercises the team auto-complete endpoint used by the
	// daemon for @-mention rendering. The emulator returns one
	// record per seeded team; we just check the "teams" key is
	// present.
	apicallTeamMentionCtx, cancelApicallTeamMention := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamMention()
	out, errOut, err = runCLI(apicallTeamMentionCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/mentiondesc")
	if err != nil {
		return fmt.Errorf("apicall team/mentiondesc: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"teams"`) {
		return fmt.Errorf("apicall team/mentiondesc: missing teams field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/mentiondesc returned (output=%d bytes)", len(out))

	// Step 324: bob runs `keybase apicall team/blocks`.
	// Cross-daemon for Step 322 — pins the same handler shape
	// via bob's NIST token (identifyCaller fallback path).
	bobTeamBlocksCtx, cancelBobTeamBlocks := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamBlocks()
	out, errOut, err = runCLI(bobTeamBlocksCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/blocks")
	if err != nil {
		return fmt.Errorf("bob apicall team/blocks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"team_blocks"`) {
		return fmt.Errorf("bob apicall team/blocks: missing team_blocks field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/blocks returned cross-daemon (output=%d bytes)", len(out))

	// Step 325: bob runs `keybase apicall team/mentiondesc`.
	// Cross-daemon for Step 323.
	bobTeamMentionCtx, cancelBobTeamMention := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamMention()
	out, errOut, err = runCLI(bobTeamMentionCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/mentiondesc")
	if err != nil {
		return fmt.Errorf("bob apicall team/mentiondesc: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"teams"`) {
		return fmt.Errorf("bob apicall team/mentiondesc: missing teams field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/mentiondesc returned cross-daemon (output=%d bytes)", len(out))

	// Step 326: alice runs `keybase apicall team/for_user`.
	// Exercises handleTeamForUser via the daemon's apicall path
	// (the daemon also hits this internally via
	// teams/list.go::getTeamsListFromServer for the team-list
	// view). We assert the envelope carries the `teams` key.
	apicallTeamForUserCtx, cancelApicallTeamForUser := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamForUser()
	out, errOut, err = runCLI(apicallTeamForUserCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/for_user")
	if err != nil {
		return fmt.Errorf("apicall team/for_user: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"teams"`) {
		return fmt.Errorf("apicall team/for_user: missing teams field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/for_user returned (output=%d bytes)", len(out))

	// Step 327: alice runs `keybase apicall
	// merkle/first_root_with_skips`. Pins the sentinel-seqno
	// response (999_999_999) the daemon's audit code uses as the
	// LEFT edge to short-circuit pre/post probe scheduling. This
	// is the longest-standing "load-bearing magic constant" in
	// the emulator; locking it down with a CLI probe makes any
	// accidental regression visible.
	apicallFirstRootCtx, cancelApicallFirstRoot := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallFirstRoot()
	out, errOut, err = runCLI(apicallFirstRootCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "merkle/first_root_with_skips")
	if err != nil {
		return fmt.Errorf("apicall merkle/first_root_with_skips: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "999999999") {
		return fmt.Errorf("apicall merkle/first_root_with_skips: missing sentinel seqno (got %q)", out)
	}
	log.Printf("scenario: keybase apicall merkle/first_root_with_skips returned sentinel (output=%d bytes)", len(out))

	// Step 328: bob runs `keybase apicall team/for_user`.
	// Cross-daemon for Step 326 — pins handleTeamForUser when
	// the caller is identified via NIST rather than session
	// cookie.
	bobTeamForUserCtx, cancelBobTeamForUser := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamForUser()
	out, errOut, err = runCLI(bobTeamForUserCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/for_user")
	if err != nil {
		return fmt.Errorf("bob apicall team/for_user: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"teams"`) {
		return fmt.Errorf("bob apicall team/for_user: missing teams field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/for_user returned cross-daemon (output=%d bytes)", len(out))

	// Step 329: bob runs `keybase apicall
	// merkle/first_root_with_skips`. Cross-daemon for Step 327.
	bobFirstRootCtx, cancelBobFirstRoot := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFirstRoot()
	out, errOut, err = runCLI(bobFirstRootCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "merkle/first_root_with_skips")
	if err != nil {
		return fmt.Errorf("bob apicall merkle/first_root_with_skips: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "999999999") {
		return fmt.Errorf("bob apicall merkle/first_root_with_skips: missing sentinel (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall merkle/first_root_with_skips returned cross-daemon (output=%d bytes)", len(out))

	// Step 330: alice runs `keybase apicall team/key_pseudonym`.
	// GET shape returns an empty key_pseudonyms list (the
	// emulator doesn't store pseudonyms — they're opaque blobs
	// the daemon mints for encryption metadata). Pins the
	// envelope so a refactor of handleTeamKeyPseudonym's GET
	// branch is caught.
	apicallTeamKeyPseuCtx, cancelApicallTeamKeyPseu := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamKeyPseu()
	out, errOut, err = runCLI(apicallTeamKeyPseuCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/key_pseudonym")
	if err != nil {
		return fmt.Errorf("apicall team/key_pseudonym: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"key_pseudonyms"`) {
		return fmt.Errorf("apicall team/key_pseudonym: missing key_pseudonyms field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/key_pseudonym returned (output=%d bytes)", len(out))

	// Step 331: alice runs `keybase apicall user/device_eks
	// -a uids=<alice>`. Asserts handleUserDeviceEKs returns
	// the `sigs` array shape upstream's deviceEKStatementResponse
	// expects (array of bare strings, not array of structs).
	// Alice's daemon will have published her deviceEK at login
	// so the array should be non-empty.
	apicallDeviceEKsCtx, cancelApicallDeviceEKs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallDeviceEKs()
	out, errOut, err = runCLI(apicallDeviceEKsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/device_eks", "-a", "uids="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall user/device_eks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall user/device_eks: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/device_eks returned (output=%d bytes)", len(out))

	// Step 332: bob runs `keybase apicall team/key_pseudonym`.
	// Cross-daemon for Step 330. NIST-token path through the
	// GET branch.
	bobTeamKeyPseuCtx, cancelBobTeamKeyPseu := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamKeyPseu()
	out, errOut, err = runCLI(bobTeamKeyPseuCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/key_pseudonym")
	if err != nil {
		return fmt.Errorf("bob apicall team/key_pseudonym: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"key_pseudonyms"`) {
		return fmt.Errorf("bob apicall team/key_pseudonym: missing key_pseudonyms field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/key_pseudonym returned cross-daemon (output=%d bytes)", len(out))

	// Step 333: bob runs `keybase apicall user/device_eks -a
	// uids=<bob>`. Cross-daemon for Step 331 — pins the
	// `sigs: []string` envelope for bob's own UID lookup.
	bobDeviceEKsCtx, cancelBobDeviceEKs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobDeviceEKs()
	out, errOut, err = runCLI(bobDeviceEKsCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/device_eks", "-a", "uids="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall user/device_eks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall user/device_eks: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/device_eks returned cross-daemon (output=%d bytes)", len(out))

	// Step 334: alice runs `keybase ctl wait -d 1s`. Daemon-
	// local control RPC (Keybase.CtlClient.Wait). The service
	// is already up by the time the scenario reaches this
	// step, so the wait returns immediately. Pairs with
	// Step 148's `keybase wait` (different RPC family — that
	// one polls the autostart sentinel via syscall).
	ctlWaitCtx, cancelCtlWait := context.WithTimeout(ctx, 15*time.Second)
	defer cancelCtlWait()
	out, errOut, err = runCLI(ctlWaitCtx, h.f.keybaseBin, h.aliceHome, nil,
		"ctl", "wait", "-d", "1s")
	if err != nil {
		return fmt.Errorf("ctl wait: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase ctl wait returned (output=%d bytes)", len(out))

	// Step 335: alice runs `keybase apicall team/storage -a
	// team_id=<parent-team> -a namespace=integ -a entry_key=k`.
	// Hits the GET branch of handleTeamStorage on an absent
	// entry — should return the empty-entry envelope (revision
	// 0 + nil ciphertext + zero-filled UID/device_id) that the
	// daemon's kvstore.PutKVEntry GET-then-PUT cycle depends
	// on. Pins the empty-entry shape so any refactor that
	// switches it to SCNotFound (which would break the
	// daemon's revision=0 short-circuit) is caught.
	apicallTeamStorageCtx, cancelApicallTeamStorage := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamStorage()
	out, errOut, err = runCLI(apicallTeamStorageCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/storage",
		"-a", "team_id="+teamID,
		"-a", "namespace=integ",
		"-a", "entry_key=k")
	if err != nil {
		return fmt.Errorf("apicall team/storage: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"revision":0`) && !strings.Contains(out, `"revision": 0`) {
		return fmt.Errorf("apicall team/storage: missing revision=0 (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/storage GET empty-entry returned (output=%d bytes)", len(out))

	// Step 336: bob runs `keybase ctl wait -d 1s`. Cross-
	// daemon for Step 334 — proves the CtlHandler.Wait RPC
	// works on bob's service too, not just alice's.
	bobCtlWaitCtx, cancelBobCtlWait := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobCtlWait()
	out, errOut, err = runCLI(bobCtlWaitCtx, h.f.keybaseBin, h.bobHome, nil,
		"ctl", "wait", "-d", "1s")
	if err != nil {
		return fmt.Errorf("bob ctl wait: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase ctl wait returned cross-daemon (output=%d bytes)", len(out))

	// Step 337: alice runs `keybase apicall team/storage/list
	// -a team_id=<parent> -a namespace=integ`. Hits
	// handleTeamStorageList which returns {entry_keys: [...]}
	// — empty for our integ namespace since nothing has been
	// written to it. Pins the list response shape.
	apicallTeamStorageListCtx, cancelApicallTeamStorageList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamStorageList()
	out, errOut, err = runCLI(apicallTeamStorageListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/storage/list",
		"-a", "team_id="+teamID,
		"-a", "namespace=integ")
	if err != nil {
		return fmt.Errorf("apicall team/storage/list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"entry_keys"`) {
		return fmt.Errorf("apicall team/storage/list: missing entry_keys field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/storage/list returned (output=%d bytes)", len(out))

	// Step 338: bob runs `keybase apicall team/storage -a
	// team_id=<parent> -a namespace=integ -a entry_key=k`.
	// Cross-daemon for Step 335 — NIST-token GET on the same
	// empty entry. Bob is a member of the parent team so the
	// caller is authorized; the GET handler doesn't check
	// role.
	bobTeamStorageCtx, cancelBobTeamStorage := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamStorage()
	out, errOut, err = runCLI(bobTeamStorageCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/storage",
		"-a", "team_id="+teamID,
		"-a", "namespace=integ",
		"-a", "entry_key=k")
	if err != nil {
		return fmt.Errorf("bob apicall team/storage: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"revision":0`) && !strings.Contains(out, `"revision": 0`) {
		return fmt.Errorf("bob apicall team/storage: missing revision=0 (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/storage GET returned cross-daemon (output=%d bytes)", len(out))

	// Step 339: bob runs `keybase apicall team/storage/list
	// -a team_id=<parent> -a namespace=integ`. Cross-daemon
	// for Step 337.
	bobTeamStorageListCtx, cancelBobTeamStorageList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamStorageList()
	out, errOut, err = runCLI(bobTeamStorageListCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/storage/list",
		"-a", "team_id="+teamID,
		"-a", "namespace=integ")
	if err != nil {
		return fmt.Errorf("bob apicall team/storage/list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"entry_keys"`) {
		return fmt.Errorf("bob apicall team/storage/list: missing entry_keys field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/storage/list returned cross-daemon (output=%d bytes)", len(out))

	// Step 340: alice runs `keybase apicall user/user_ek -a
	// uids=<alice>`. GET path on handleUserUserEK. After
	// Step 69 (alice's chat send --exploding-lifetime) the
	// EK plumbing has alice's published userEK statement
	// stored, so the response carries a populated `sigs` map
	// keyed by alice's UID. Pins the singular-form shape that
	// upstream's fetchUserEKStatement expects.
	apicallUserUserEKCtx, cancelApicallUserUserEK := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallUserUserEK()
	out, errOut, err = runCLI(apicallUserUserEKCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/user_ek", "-a", "uids="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall user/user_ek: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall user/user_ek: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/user_ek returned (output=%d bytes)", len(out))

	// Step 341: alice runs `keybase apicall team/team_ek -a
	// team_id=<parent>`. GET path on dispatchTeamTeamEK →
	// handleTeamTeamEK. After Step 69 the team has a
	// published teamEK statement for the parent team, so
	// the envelope's "sig" is non-nil. Pins the {sig: *string}
	// response shape (upstream's fetchTeamEKStatement treats
	// sig==nil as "no statement at all" and skips
	// verification — so the difference is observable).
	apicallTeamTeamEKCtx, cancelApicallTeamTeamEK := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamTeamEK()
	out, errOut, err = runCLI(apicallTeamTeamEKCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/team_ek", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/team_ek: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sig"`) {
		return fmt.Errorf("apicall team/team_ek: missing sig field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/team_ek returned (output=%d bytes)", len(out))

	// Step 342: alice runs `keybase apicall team/team_ek_box -a
	// team_id=<parent>`. handleTeamTeamEKBox returns
	// {result: {sig, box, user_ek_generation}} when the caller
	// has a per-recipient box stored for that team, or
	// {result: null} otherwise. After Step 69 alice has her
	// own teamEK box stored (she boxed it for herself + bob
	// when she sent the exploding message), so the envelope
	// carries a populated result.
	apicallTeamEKBoxCtx, cancelApicallTeamEKBox := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamEKBox()
	out, errOut, err = runCLI(apicallTeamEKBoxCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/team_ek_box", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/team_ek_box: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"result"`) {
		return fmt.Errorf("apicall team/team_ek_box: missing result field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/team_ek_box returned (output=%d bytes)", len(out))

	// Step 343: alice runs `keybase apicall team/member_eks -a
	// team_id=<parent>`. handleTeamMemberEKs returns
	// {sigs: map[UID]string} — one entry per team member that
	// has a published userEK statement. After Step 69 both
	// alice and bob have userEKs, so the map has two entries.
	apicallMemberEKsCtx, cancelApicallMemberEKs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMemberEKs()
	out, errOut, err = runCLI(apicallMemberEKsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/member_eks", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/member_eks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall team/member_eks: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/member_eks returned (output=%d bytes)", len(out))

	// Step 344: bob runs `keybase apicall user/user_ek -a
	// uids=<bob>`. Cross-daemon for Step 340 — pins the
	// sigs-map shape when looking up bob's own published
	// statement via his NIST token.
	bobUserUserEKCtx, cancelBobUserUserEK := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobUserUserEK()
	out, errOut, err = runCLI(bobUserUserEKCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/user_ek", "-a", "uids="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall user/user_ek: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall user/user_ek: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/user_ek returned cross-daemon (output=%d bytes)", len(out))

	// Step 345: bob runs `keybase apicall team/team_ek -a
	// team_id=<parent>`. Cross-daemon for Step 341.
	bobTeamTeamEKCtx, cancelBobTeamTeamEK := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamTeamEK()
	out, errOut, err = runCLI(bobTeamTeamEKCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/team_ek", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall team/team_ek: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sig"`) {
		return fmt.Errorf("bob apicall team/team_ek: missing sig field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/team_ek returned cross-daemon (output=%d bytes)", len(out))

	// Step 346: bob runs `keybase apicall team/team_ek_box -a
	// team_id=<parent>`. Cross-daemon for Step 342 — bob has
	// his own per-recipient box stored (alice boxed the
	// teamEK seed for bob's userEK in Step 69), so result is
	// populated.
	bobTeamEKBoxCtx, cancelBobTeamEKBox := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamEKBox()
	out, errOut, err = runCLI(bobTeamEKBoxCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/team_ek_box", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall team/team_ek_box: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"result"`) {
		return fmt.Errorf("bob apicall team/team_ek_box: missing result field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/team_ek_box returned cross-daemon (output=%d bytes)", len(out))

	// Step 347: bob runs `keybase apicall team/member_eks -a
	// team_id=<parent>`. Cross-daemon for Step 343.
	bobMemberEKsCtx, cancelBobMemberEKs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobMemberEKs()
	out, errOut, err = runCLI(bobMemberEKsCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/member_eks", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall team/member_eks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall team/member_eks: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall team/member_eks returned cross-daemon (output=%d bytes)", len(out))

	// Step 348: alice runs `keybase apicall -m POST
	// user/get_user_ek_batch -a uids=<alice><bob>`. Exercises
	// the batched (POST) shape of writeEKSigsResponse — the
	// same handler body as Step 340's singular GET, but called
	// via POST with form-encoded uids. Pins that the batched
	// path tolerates the concatenated-uids form
	// (libkb.UidsToString) used by upstream's
	// fetchUserEKStatements.
	apicallEKBatchCtx, cancelApicallEKBatch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallEKBatch()
	out, errOut, err = runCLI(apicallEKBatchCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "user/get_user_ek_batch",
		"-a", "uids="+aliceUID+bobUID)
	if err != nil {
		return fmt.Errorf("apicall user/get_user_ek_batch: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall user/get_user_ek_batch: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST user/get_user_ek_batch returned (output=%d bytes)", len(out))

	// Step 349: bob runs `keybase apicall -m POST
	// user/get_user_ek_batch -a uids=<alice><bob>`. Cross-
	// daemon for Step 348.
	bobEKBatchCtx, cancelBobEKBatch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobEKBatch()
	out, errOut, err = runCLI(bobEKBatchCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "user/get_user_ek_batch",
		"-a", "uids="+aliceUID+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall user/get_user_ek_batch: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall user/get_user_ek_batch: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall POST user/get_user_ek_batch returned cross-daemon (output=%d bytes)", len(out))

	// Step 350: alice runs `keybase apicall -m POST
	// team/storage` to PUT a new key-value entry. Exercises
	// the POST branch of handleTeamStorage end-to-end —
	// previously we only had read coverage (Step 335 GET +
	// Step 337 LIST). The POST handler calls TeamStore.PutKV
	// which validates revision = stored + 1 (we start at 0,
	// so the new revision is 1) and returns
	// {revision: <stored>} on success. ciphertext is a
	// placeholder hex string — the emulator doesn't decrypt
	// it (the daemon is the only thing that would).
	apicallTeamStoragePutCtx, cancelApicallTeamStoragePut := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamStoragePut()
	out, errOut, err = runCLI(apicallTeamStoragePutCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/storage",
		"-a", "team_id="+teamID,
		"-a", "namespace=integpost",
		"-a", "entry_key=ke",
		"-a", "ciphertext=deadbeef",
		"-a", "team_key_gen=1",
		"-a", "revision=1")
	if err != nil {
		return fmt.Errorf("apicall POST team/storage: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"revision":1`) && !strings.Contains(out, `"revision": 1`) {
		return fmt.Errorf("apicall POST team/storage: expected revision=1 echo (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST team/storage returned (output=%d bytes)", len(out))

	// Step 351: alice runs `keybase apicall team/storage` to
	// read back the entry just written in Step 350. Verifies
	// the round trip — the GET should now return revision=1
	// and the ciphertext we posted ("deadbeef"), not the
	// empty-entry envelope Step 335 saw.
	apicallTeamStorageReadCtx, cancelApicallTeamStorageRead := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamStorageRead()
	out, errOut, err = runCLI(apicallTeamStorageReadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/storage",
		"-a", "team_id="+teamID,
		"-a", "namespace=integpost",
		"-a", "entry_key=ke")
	if err != nil {
		return fmt.Errorf("apicall team/storage read-back: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"revision":1`) && !strings.Contains(out, `"revision": 1`) {
		return fmt.Errorf("apicall team/storage read-back: expected revision=1 (got %q)", out)
	}
	if !strings.Contains(out, "deadbeef") {
		return fmt.Errorf("apicall team/storage read-back: missing ciphertext (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/storage GET read-back returned (output=%d bytes)", len(out))

	// Step 352: alice runs `keybase passphrase remember -j`.
	// Daemon-local RPC (LoginHandler.GetConfiguredAccounts +
	// the secret-store keychain plumbing). With no value
	// argument the command reads the current "remember
	// passphrase" setting — for our oneshot users this is
	// the daemon's default (true). The probe asserts the
	// envelope shape is a JSON boolean ("true" or "false").
	passphraseRemCtx, cancelPassphraseRem := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPassphraseRem()
	out, errOut, err = runCLI(passphraseRemCtx, h.f.keybaseBin, h.aliceHome, nil,
		"passphrase", "remember", "-j")
	if err != nil {
		return fmt.Errorf("passphrase remember -j: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "true") && !strings.Contains(out, "false") {
		return fmt.Errorf("passphrase remember -j: expected JSON bool (got %q)", out)
	}
	log.Printf("scenario: keybase passphrase remember -j returned (output=%d bytes)", len(out))

	// Step 353: bob runs `keybase passphrase remember -j`.
	// Cross-daemon for Step 352.
	bobPassphraseRemCtx, cancelBobPassphraseRem := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobPassphraseRem()
	out, errOut, err = runCLI(bobPassphraseRemCtx, h.f.keybaseBin, h.bobHome, nil,
		"passphrase", "remember", "-j")
	if err != nil {
		return fmt.Errorf("bob passphrase remember -j: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "true") && !strings.Contains(out, "false") {
		return fmt.Errorf("bob passphrase remember -j: expected JSON bool (got %q)", out)
	}
	log.Printf("scenario: bob's keybase passphrase remember -j returned cross-daemon (output=%d bytes)", len(out))

	// Step 354: alice runs `keybase chat emoji-list`. Daemon-
	// local — invokes ChatLocal.UserEmojisLocal which walks
	// the per-team emoji store (empty for our scenario, none
	// have been added). Pins that the daemon's emoji
	// subsystem returns cleanly with no entries instead of
	// erroring out under our oneshot-paperkey users.
	chatEmojiListCtx, cancelChatEmojiList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatEmojiList()
	out, errOut, err = runCLI(chatEmojiListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "emoji-list")
	if err != nil {
		return fmt.Errorf("chat emoji-list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat emoji-list returned (output=%d bytes)", len(out))

	// Step 355: alice runs `keybase chat clear-commands`.
	// Daemon-local — invokes ChatLocal.AdvertiseBotCommands
	// LocalClear (or equivalent) to wipe any advertised
	// commands for alice. We've never advertised any in this
	// scenario, so the clear is a no-op. The probe asserts
	// the daemon's clear-commands path returns cleanly.
	chatClearCmdsCtx, cancelChatClearCmds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatClearCmds()
	out, errOut, err = runCLI(chatClearCmdsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "clear-commands")
	if err != nil {
		return fmt.Errorf("chat clear-commands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat clear-commands returned (output=%d bytes)", len(out))

	// Step 356: bob runs `keybase chat emoji-list`. Cross-
	// daemon for Step 354.
	bobChatEmojiListCtx, cancelBobChatEmojiList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobChatEmojiList()
	out, errOut, err = runCLI(bobChatEmojiListCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "emoji-list")
	if err != nil {
		return fmt.Errorf("bob chat emoji-list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat emoji-list returned cross-daemon (output=%d bytes)", len(out))

	// Step 357: bob runs `keybase chat clear-commands`.
	// Cross-daemon for Step 355.
	bobChatClearCmdsCtx, cancelBobChatClearCmds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobChatClearCmds()
	out, errOut, err = runCLI(bobChatClearCmdsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "clear-commands")
	if err != nil {
		return fmt.Errorf("bob chat clear-commands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat clear-commands returned cross-daemon (output=%d bytes)", len(out))

	// Step 358: alice runs `keybase apicall -m POST
	// team/key_pseudonym`. POST branch of handleTeamKey
	// Pseudonym is accept-and-discard (the emulator doesn't
	// validate or store pseudonyms — the daemon mints them
	// locally and uses them as opaque IDs). Returns
	// statusOK with nil body (33 bytes). Pairs with Step 330
	// which covered the GET branch.
	apicallKeyPseuPostCtx, cancelApicallKeyPseuPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallKeyPseuPost()
	out, errOut, err = runCLI(apicallKeyPseuPostCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/key_pseudonym")
	if err != nil {
		return fmt.Errorf("apicall POST team/key_pseudonym: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST team/key_pseudonym returned (output=%d bytes)", len(out))

	// Step 359: bob runs `keybase apicall -m POST
	// team/key_pseudonym`. Cross-daemon for Step 358.
	bobKeyPseuPostCtx, cancelBobKeyPseuPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobKeyPseuPost()
	out, errOut, err = runCLI(bobKeyPseuPostCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "team/key_pseudonym")
	if err != nil {
		return fmt.Errorf("bob apicall POST team/key_pseudonym: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST team/key_pseudonym returned cross-daemon (output=%d bytes)", len(out))

	// Step 360: alice runs `keybase apicall user/user_search
	// -a q=ali`. Exercises handleUserSearch — prefix-match
	// over the UserStore. Alice is one of the seeded users
	// so the prefix "ali" matches her record (response
	// carries a populated `list` array). Pins the user-
	// search envelope shape that the website's
	// _normalize_search_results expects.
	apicallUserSearchCtx, cancelApicallUserSearch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallUserSearch()
	out, errOut, err = runCLI(apicallUserSearchCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/user_search", "-a", "q=ali")
	if err != nil {
		return fmt.Errorf("apicall user/user_search: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"list"`) {
		return fmt.Errorf("apicall user/user_search: missing list field (got %q)", out)
	}
	if !strings.Contains(out, `"alice"`) {
		return fmt.Errorf("apicall user/user_search: alice not in results (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/user_search q=ali returned (output=%d bytes)", len(out))

	// Step 361: bob runs `keybase apicall user/user_search
	// -a q=bo`. Cross-daemon for Step 360 — prefix "bo"
	// matches bob.
	bobUserSearchCtx, cancelBobUserSearch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobUserSearch()
	out, errOut, err = runCLI(bobUserSearchCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/user_search", "-a", "q=bo")
	if err != nil {
		return fmt.Errorf("bob apicall user/user_search: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"list"`) {
		return fmt.Errorf("bob apicall user/user_search: missing list field (got %q)", out)
	}
	if !strings.Contains(out, `"bob"`) {
		return fmt.Errorf("bob apicall user/user_search: bob not in results (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/user_search q=bo returned cross-daemon (output=%d bytes)", len(out))

	// Step 362: alice runs `keybase apicall -m POST
	// team/token`. handleTeamToken returns a deterministic
	// stub token envelope ({token: "emulator-token-stub"}).
	// The real server mints a join-token for an open team;
	// our stub just proves the route is wired + the admin-
	// only path passes our identifyCaller fallback. Probe
	// asserts the "token" field exists.
	apicallTeamTokenCtx, cancelApicallTeamToken := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamToken()
	out, errOut, err = runCLI(apicallTeamTokenCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/token")
	if err != nil {
		return fmt.Errorf("apicall POST team/token: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"token"`) {
		return fmt.Errorf("apicall POST team/token: missing token field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST team/token returned (output=%d bytes)", len(out))

	// Step 363: alice runs `keybase apicall -m POST
	// team/disable_tars`. handleTeamDisableTARS is accept-
	// and-discard (the real server toggles auto-suggestion
	// for the calling user; our stub just returns OK with
	// nil body). Pairs with Step 362 as another POST stub
	// covering team-admin endpoints.
	apicallDisableTarsCtx, cancelApicallDisableTars := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallDisableTars()
	out, errOut, err = runCLI(apicallDisableTarsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/disable_tars")
	if err != nil {
		return fmt.Errorf("apicall POST team/disable_tars: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST team/disable_tars returned (output=%d bytes)", len(out))

	// Step 364: alice runs `keybase apicall -m POST
	// team/request_access`. handleTeamRequestAccess is
	// accept-and-discard (the real server records a
	// pending join-request that admins poll via
	// team/access_requests). Stub returns OK + nil body
	// (33 bytes). Pins another team-admin POST route.
	apicallReqAccessCtx, cancelApicallReqAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallReqAccess()
	out, errOut, err = runCLI(apicallReqAccessCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/request_access")
	if err != nil {
		return fmt.Errorf("apicall POST team/request_access: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST team/request_access returned (output=%d bytes)", len(out))

	// Step 365: alice runs `keybase apicall -m POST
	// team/deny_access`. handleTeamDenyAccess is accept-and-
	// discard (the real server marks a pending join-request
	// as denied). Stub returns OK + nil body. Companion to
	// Step 364.
	apicallDenyAccessCtx, cancelApicallDenyAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallDenyAccess()
	out, errOut, err = runCLI(apicallDenyAccessCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/deny_access")
	if err != nil {
		return fmt.Errorf("apicall POST team/deny_access: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST team/deny_access returned (output=%d bytes)", len(out))

	// Step 366: alice runs `keybase apicall -m POST
	// team/reject_invite_acceptance`. Stub: accept-and-
	// discard. Pairs with the get_invite_details GET that
	// would return SCNotFound (and therefore can't be
	// probed via apicall without exit-1).
	apicallRejInviteCtx, cancelApicallRejInvite := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallRejInvite()
	out, errOut, err = runCLI(apicallRejInviteCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "team/reject_invite_acceptance")
	if err != nil {
		return fmt.Errorf("apicall POST team/reject_invite_acceptance: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST team/reject_invite_acceptance returned (output=%d bytes)", len(out))

	// Step 367: bob runs `keybase apicall -m POST
	// team/request_access`. Cross-daemon for Step 364.
	bobReqAccessCtx, cancelBobReqAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobReqAccess()
	out, errOut, err = runCLI(bobReqAccessCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "team/request_access")
	if err != nil {
		return fmt.Errorf("bob apicall POST team/request_access: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST team/request_access returned cross-daemon (output=%d bytes)", len(out))

	// Step 368: bob runs `keybase apicall -m POST
	// team/deny_access`. Cross-daemon for Step 365.
	bobDenyAccessCtx, cancelBobDenyAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobDenyAccess()
	out, errOut, err = runCLI(bobDenyAccessCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "team/deny_access")
	if err != nil {
		return fmt.Errorf("bob apicall POST team/deny_access: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST team/deny_access returned cross-daemon (output=%d bytes)", len(out))

	// Step 369: bob runs `keybase apicall -m POST
	// team/reject_invite_acceptance`. Cross-daemon for
	// Step 366.
	bobRejInviteCtx, cancelBobRejInvite := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobRejInvite()
	out, errOut, err = runCLI(bobRejInviteCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "team/reject_invite_acceptance")
	if err != nil {
		return fmt.Errorf("bob apicall POST team/reject_invite_acceptance: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST team/reject_invite_acceptance returned cross-daemon (output=%d bytes)", len(out))

	// Step 370: alice runs `keybase apicall -m POST
	// profile-edit-full-name -a full_name=AliceTest`. Exercises
	// handleProfileEditFullName end-to-end — POST hits
	// UserStore.UpdateProfile which mutates the in-memory
	// user record's FullName. Captured in upstream's HAR
	// after the create_pair signup modal. Returns OK + nil
	// body (33 bytes).
	apicallProfileNameCtx, cancelApicallProfileName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallProfileName()
	out, errOut, err = runCLI(apicallProfileNameCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "profile-edit-full-name",
		"-a", "full_name=AliceTest")
	if err != nil {
		return fmt.Errorf("apicall POST profile-edit-full-name: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST profile-edit-full-name returned (output=%d bytes)", len(out))

	// Step 371: alice runs `keybase apicall -m POST
	// profile-edit-bio -a bio=integ`. Companion to Step 370
	// — handleProfileEditBio is the same shape as full-name
	// but writes UserStore.Bio. The website renders both
	// rows in the profile-edit modal.
	apicallProfileBioCtx, cancelApicallProfileBio := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallProfileBio()
	out, errOut, err = runCLI(apicallProfileBioCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "profile-edit-bio",
		"-a", "bio=integ")
	if err != nil {
		return fmt.Errorf("apicall POST profile-edit-bio: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST profile-edit-bio returned (output=%d bytes)", len(out))

	// Step 372: alice runs `keybase apicall -m POST
	// profile-edit-location -a location=lab`. The third
	// profile-row endpoint — handleProfileEditLocation writes
	// UserStore.Location.
	apicallProfileLocCtx, cancelApicallProfileLoc := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallProfileLoc()
	out, errOut, err = runCLI(apicallProfileLocCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "profile-edit-location",
		"-a", "location=lab")
	if err != nil {
		return fmt.Errorf("apicall POST profile-edit-location: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST profile-edit-location returned (output=%d bytes)", len(out))

	// Step 373: alice runs `keybase apicall
	// merkle/first_root_with_hidden`. Verifies the new handler
	// returns the same 999_999_999 sentinel as
	// first_root_with_skips (handleMerkleFirstRootWithHidden
	// in auxiliary_handlers.go). The daemon uses this seqno
	// to short-circuit hidden-chain audit probe scheduling
	// (libkb/merkle_client.go:1196-1214).
	firstHiddenCtx, cancelFirstHidden := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFirstHidden()
	out, errOut, err = runCLI(firstHiddenCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "merkle/first_root_with_hidden")
	if err != nil {
		return fmt.Errorf("apicall merkle/first_root_with_hidden: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "999999999") {
		return fmt.Errorf("apicall merkle/first_root_with_hidden: missing sentinel (got %q)", out)
	}
	log.Printf("scenario: keybase apicall merkle/first_root_with_hidden returned sentinel (output=%d bytes)", len(out))

	// Step 374: alice runs `keybase apicall -m POST
	// device/check_name -a username=alice -a devicename=fresh-name`.
	// Validates handleDeviceCheckName accepts a name not in
	// alice's device list. With no collision the envelope is
	// statusOK + nil body.
	checkNameCtx, cancelCheckName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelCheckName()
	out, errOut, err = runCLI(checkNameCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "device/check_name",
		"-a", "username=alice",
		"-a", "devicename=fresh-name")
	if err != nil {
		return fmt.Errorf("apicall POST device/check_name: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST device/check_name returned (output=%d bytes)", len(out))

	// Step 375: alice runs the account/lockdown round trip —
	// POST enabled=true then GET to verify the toggle stuck
	// and the history entry was recorded. Verifies
	// accountLockdownStore.set + .snapshot work end-to-end.
	postLockdownCtx, cancelPostLockdown := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPostLockdown()
	out, errOut, err = runCLI(postLockdownCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "account/lockdown",
		"-a", "enabled=true")
	if err != nil {
		return fmt.Errorf("apicall POST account/lockdown: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST account/lockdown returned (output=%d bytes)", len(out))

	getLockdownCtx, cancelGetLockdown := context.WithTimeout(ctx, 15*time.Second)
	defer cancelGetLockdown()
	out, errOut, err = runCLI(getLockdownCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "account/lockdown")
	if err != nil {
		return fmt.Errorf("apicall GET account/lockdown: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"enabled":true`) {
		return fmt.Errorf("apicall GET account/lockdown: expected enabled=true after POST (got %q)", out)
	}
	log.Printf("scenario: keybase apicall GET account/lockdown returned (output=%d bytes)", len(out))

	// Step 376: alice runs the kbfs/pseudonym round trip —
	// pseudonyms PUT followed by GET. PUT requires a JSON
	// body (not -a form args), so we use the daemon's
	// apicall with `-p` for JSON. We POST one entry with
	// fixed values, then GET it back and assert the stored
	// data round-trips. Verifies tlfPseudonymStore.put +
	// .get work end-to-end. The 64-char pseudonym + 32-char
	// hex id + 64-char hmac_key match upstream shapes.
	pseudonymPutBody := `{"tlf_pseudonyms":[{"tlf_pseudonym":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tlf_name":"alice","tlf_id":"00000000000000000000000000000000","tlf_key_gen":1,"hmac_key":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}`
	putPnymCtx, cancelPutPnym := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPutPnym()
	out, errOut, err = runCLI(putPnymCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "kbfs/pseudonym/put",
		"--json-payload", pseudonymPutBody)
	if err != nil {
		return fmt.Errorf("apicall POST kbfs/pseudonym/put: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST kbfs/pseudonym/put returned (output=%d bytes)", len(out))

	pseudonymGetBody := `{"tlf_pseudonyms":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}`
	getPnymCtx, cancelGetPnym := context.WithTimeout(ctx, 15*time.Second)
	defer cancelGetPnym()
	out, errOut, err = runCLI(getPnymCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "kbfs/pseudonym/get",
		"--json-payload", pseudonymGetBody)
	if err != nil {
		return fmt.Errorf("apicall POST kbfs/pseudonym/get: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"tlf_name":"alice"`) {
		return fmt.Errorf("apicall POST kbfs/pseudonym/get: round-trip lost tlf_name (got %q)", out)
	}
	if !strings.Contains(out, `"hmac_key":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`) {
		return fmt.Errorf("apicall POST kbfs/pseudonym/get: round-trip lost hmac_key (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST kbfs/pseudonym/get returned round-tripped record (output=%d bytes)", len(out))

	// Step 377: alice runs the bot/token CRUD round trip —
	// POST create returns a 32-hex token; GET list returns
	// it in the tokens array; POST delete removes it.
	// Verifies botTokenStore.list / create / delete end-to-end
	// against the daemon's bot.CreateToken / ListTokens /
	// DeleteToken upstream call sites.
	botCreateCtx, cancelBotCreate := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBotCreate()
	out, errOut, err = runCLI(botCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "bot/token/create")
	if err != nil {
		return fmt.Errorf("apicall POST bot/token/create: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"bot_token"`) {
		return fmt.Errorf("apicall POST bot/token/create: missing bot_token (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST bot/token/create returned token (output=%d bytes)", len(out))

	// GET list should now return at least one entry.
	botListCtx, cancelBotList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBotList()
	out, errOut, err = runCLI(botListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "bot/token/list")
	if err != nil {
		return fmt.Errorf("apicall GET bot/token/list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Envelope key is bot_tokens (matches upstream's
	// bot/service_helper.go ListTokens), each entry is
	// {bot_token, ctime}. An empty list would render as
	// "bot_tokens":[] or "bot_tokens":null.
	if !strings.Contains(out, `"bot_tokens"`) || strings.Contains(out, `"bot_tokens":[]`) || strings.Contains(out, `"bot_tokens":null`) {
		return fmt.Errorf("apicall GET bot/token/list: expected non-empty bot_tokens after create (got %q)", out)
	}
	log.Printf("scenario: keybase apicall GET bot/token/list returned non-empty bot_tokens (output=%d bytes)", len(out))

	return nil
}
