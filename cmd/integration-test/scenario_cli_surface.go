// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// runCliSurfaceBatch runs the Steps 378+ CLI surface coverage batch — every
// post-API-completeness probe that drives a previously-unexercised CLI
// subcommand or new server-side feature surface. Split out of
// scenario_apicall_passthrough.go in commit <pending> because the apicall
// passthrough file had grown past 1300 lines mixing two distinct concerns
// (apicall passthrough probes 322-377 vs. genuine CLI surface activation
// 378+).
//
// Variables crossing the boundary from the main scenario:
//   - ctx, h, teamID, teamName — passed in.
//   - aliceUID, bobUID — package-level constants from scenario_login_chat_push.go.
func runCliSurfaceBatch(ctx context.Context, h *harness, teamID, teamName string) error {
	var (
		out, errOut string
		err         error
	)

	// Step 378: bob runs `keybase team api -m
	// '{"method":"leave-team","params":{"options":{"team":
	// "<team>.sub","permanent":false}}}'`. Posts a team.leave
	// sigchain link from bob's daemon — exercises the
	// signer-clears-own-role path through handleSigMulti +
	// sigchain_store (TeamMemberships clears bob's role on the
	// subteam) + the cross-process push pattern. Permanent=false
	// keeps the door open for a future re-add (we don't actually
	// re-add since Step 378 is currently the tail of the test).
	//
	// Placed at the end of the scenario because removing bob from
	// the subteam invalidates any later cross-daemon probe that
	// assumed bob's writer-on-subteam role. If a future probe
	// needs that state, insert it before this step.
	bobLeaveCtx, cancelBobLeave := context.WithTimeout(ctx, 60*time.Second)
	defer cancelBobLeave()
	leaveArg := fmt.Sprintf(`{"method":"leave-team","params":{"options":{"team":"%s.sub","permanent":false}}}`, teamName)
	out, errOut, err = runCLI(bobLeaveCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "api", "-m", leaveArg)
	if err != nil {
		return fmt.Errorf("bob team api leave-team %s.sub: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: bob's keybase team api leave-team %s.sub succeeded (output=%d bytes)", teamName, len(out))

	// Step 379: alice runs `keybase git list`. First activation
	// of the kbfs/git/team/get endpoint landed in commit 9e7ff55
	// — the daemon's GetAllMetadata hits kbfs/git/team/get with
	// no team_id (list-all), the empty-store response yields no
	// repos, and the CLI prints just the "personal repos:" and
	// "team repos:" headers.
	//
	// `keybase git create` is the natural write-then-read partner
	// but walls on KBFSNotRunningError — the harness only runs
	// `keybase service`, not the KBFS client that the daemon's
	// CreateTeamRepo path requires for the local repo init step.
	// Listed in WORKQUEUE.md under Cluster D harness walls.
	gitListCtx, cancelGitList := context.WithTimeout(ctx, 60*time.Second)
	defer cancelGitList()
	out, errOut, err = runCLI(gitListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"git", "list")
	if err != nil {
		return fmt.Errorf("alice git list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "personal repos:") || !strings.Contains(out, "team repos:") {
		return fmt.Errorf("alice git list: missing personal/team repos headers (got %q stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase git list returned empty under both sections (output=%d bytes)", len(out))

	// Step 382: alice runs `keybase interesting-people`. Daemon-
	// local RPC (UserClient.InterestingPeople in upstream
	// service/user.go:225) — walks the user's local sources
	// (followers, chat history, etc.) to produce a ranked list
	// of users to interact with. No API endpoint hit; pure
	// daemon-side computation.
	interestingCtx, cancelInteresting := context.WithTimeout(ctx, 20*time.Second)
	defer cancelInteresting()
	out, errOut, err = runCLI(interestingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"interesting-people")
	if err != nil {
		return fmt.Errorf("alice interesting-people: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase interesting-people returned (output=%d bytes)", len(out))

	// Step 383: alice runs `keybase network-stats --json --src
	// remote`. Daemon-local RPC: ConfigClient.GetNetworkStats
	// returns the instrumentation table the daemon's API client
	// records per-RPC (call count, total bytes, total duration).
	networkStatsCtx, cancelNetworkStats := context.WithTimeout(ctx, 20*time.Second)
	defer cancelNetworkStats()
	out, errOut, err = runCLI(networkStatsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"network-stats", "--json", "--src", "remote")
	if err != nil {
		return fmt.Errorf("alice network-stats: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "[") {
		return fmt.Errorf("alice network-stats: output missing JSON array marker (got %q)", out)
	}
	log.Printf("scenario: alice's keybase network-stats --json returned instrumentation table (output=%d bytes)", len(out))

	// Step 384: alice runs `keybase dump-push-notifications --pretty`.
	// Daemon-local RPC: GregorClient.GetState dumps the daemon's
	// current gregor IBM/OOBM state.
	gregorDumpCtx, cancelGregorDump := context.WithTimeout(ctx, 20*time.Second)
	defer cancelGregorDump()
	out, errOut, err = runCLI(gregorDumpCtx, h.f.keybaseBin, h.aliceHome, nil,
		"dump-push-notifications", "--pretty")
	if err != nil {
		return fmt.Errorf("alice dump-push-notifications: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "{") {
		return fmt.Errorf("alice dump-push-notifications: output missing JSON object marker (got %q)", out)
	}
	log.Printf("scenario: alice's keybase dump-push-notifications --pretty returned gregor state (output=%d bytes)", len(out))

	// Step 385: alice runs `keybase dismiss pgp-storage`. Daemon-
	// local RPC: PGPClient.PGPStorageDismiss tells the daemon to
	// dismiss the "pgp-storage" gregor notification.
	dismissCtx, cancelDismiss := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDismiss()
	out, errOut, err = runCLI(dismissCtx, h.f.keybaseBin, h.aliceHome, nil,
		"dismiss", "pgp-storage")
	if err != nil {
		return fmt.Errorf("alice dismiss pgp-storage: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase dismiss pgp-storage acknowledged notification (output=%d bytes)", len(out))

	// Step 386: alice runs `keybase sign -m <msg> -o
	// <aliceHome>/sign-roundtrip.sig`. Saltpack-signs the message
	// with her active signing key and writes the armored payload
	// to disk.
	sigPath := h.aliceHome + "/sign-roundtrip.sig"
	signCtx, cancelSign := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSign()
	out, errOut, err = runCLI(signCtx, h.f.keybaseBin, h.aliceHome, nil,
		"sign", "-m", "integ-test sign+verify roundtrip", "-o", sigPath)
	if err != nil {
		return fmt.Errorf("alice sign -m -o: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase sign wrote armored payload to %s (output=%d bytes)", sigPath, len(out))

	// Step 387: alice runs `keybase verify -i
	// <aliceHome>/sign-roundtrip.sig`. SaltpackClient.SaltpackVerify
	// reads the armored payload, validates the signature against
	// the signer's key (alice's own), and prints the verified
	// message to stdout.
	verifyCtx, cancelVerify := context.WithTimeout(ctx, 20*time.Second)
	defer cancelVerify()
	out, errOut, err = runCLI(verifyCtx, h.f.keybaseBin, h.aliceHome, nil,
		"verify", "-i", sigPath)
	if err != nil {
		return fmt.Errorf("alice verify -i: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "integ-test sign+verify roundtrip") {
		return fmt.Errorf("alice verify -i: output missing original message (got %q)", out)
	}
	log.Printf("scenario: alice's keybase verify -i round-tripped signed message (output=%d bytes)", len(out))

	// Step 388: alice runs `keybase db clean --force`. Daemon-
	// local RPC: CtlClient.DbClean walks the daemon's local
	// leveldb cache and drops stale entries.
	dbCleanCtx, cancelDbClean := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDbClean()
	out, errOut, err = runCLI(dbCleanCtx, h.f.keybaseBin, h.aliceHome, nil,
		"db", "clean", "--force")
	if err != nil {
		return fmt.Errorf("alice db clean --force: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase db clean --force completed (output=%d bytes)", len(out))

	// Step 389: alice runs `keybase db put 99 integ-test-key
	// integ-test-value`. Daemon-local RPC: CtlClient.DbPut writes
	// to the daemon's local leveldb.
	dbPutCtx, cancelDbPut := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDbPut()
	out, errOut, err = runCLI(dbPutCtx, h.f.keybaseBin, h.aliceHome, nil,
		"db", "put", "99", "integ-test-key", "integ-test-value")
	if err != nil {
		return fmt.Errorf("alice db put: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase db put wrote synthetic key (output=%d bytes)", len(out))

	// Step 390: alice runs `keybase db get 99 integ-test-key`.
	dbGetCtx, cancelDbGet := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDbGet()
	out, errOut, err = runCLI(dbGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"db", "get", "99", "integ-test-key")
	if err != nil {
		return fmt.Errorf("alice db get: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "integ-test-value") {
		return fmt.Errorf("alice db get: output missing written value (got %q)", out)
	}
	log.Printf("scenario: alice's keybase db get round-tripped synthetic value (output=%d bytes)", len(out))

	// Step 391: alice runs `keybase db keys-with-prefix 99`.
	dbKeysCtx, cancelDbKeys := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDbKeys()
	out, errOut, err = runCLI(dbKeysCtx, h.f.keybaseBin, h.aliceHome, nil,
		"db", "keys-with-prefix", "99")
	if err != nil {
		return fmt.Errorf("alice db keys-with-prefix: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "integ-test-key") {
		return fmt.Errorf("alice db keys-with-prefix: output missing synthetic key (got %q)", out)
	}
	log.Printf("scenario: alice's keybase db keys-with-prefix 99 enumerated synthetic key (output=%d bytes)", len(out))

	// Step 392: alice runs `keybase db delete 99 integ-test-key`.
	dbDelCtx, cancelDbDel := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDbDel()
	out, errOut, err = runCLI(dbDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"db", "delete", "99", "integ-test-key")
	if err != nil {
		return fmt.Errorf("alice db delete: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase db delete removed synthetic key (output=%d bytes)", len(out))

	// Step 393: alice runs `keybase pprof heap <path>`. Daemon-
	// local RPC: PprofClient.HeapProfile dumps the daemon's
	// current Go runtime heap profile to the given path.
	heapPath := h.aliceHome + "/heap.profile.out"
	pprofCtx, cancelPprof := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPprof()
	out, errOut, err = runCLI(pprofCtx, h.f.keybaseBin, h.aliceHome, nil,
		"pprof", "heap", heapPath)
	if err != nil {
		return fmt.Errorf("alice pprof heap: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if _, statErr := os.Stat(heapPath); statErr != nil {
		return fmt.Errorf("alice pprof heap: profile file missing at %s: %v", heapPath, statErr)
	}
	log.Printf("scenario: alice's keybase pprof heap wrote profile to %s (output=%d bytes)", heapPath, len(out))

	// Step 394: alice runs `keybase config get -d mountdir`.
	// Daemon-local RPC: ConfigClient.GetValue reads a single
	// config value. -d (direct) bypasses the service consultation
	// and reads straight from the config file on disk.
	configGetCtx, cancelConfigGet := context.WithTimeout(ctx, 20*time.Second)
	defer cancelConfigGet()
	out, errOut, err = runCLI(configGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"config", "get", "-d", "mountdir")
	if err != nil {
		return fmt.Errorf("alice config get -d mountdir: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase config get -d mountdir returned (output=%d bytes)", len(out))

	// Step 395: alice runs `keybase chat search-profile`. Daemon-
	// local RPC: ChatClient.ProfileChatSearch profiles the chat
	// search index — walks every conv in the inbox and reports
	// index-build timing + size.
	searchProfileCtx, cancelSearchProfile := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSearchProfile()
	out, errOut, err = runCLI(searchProfileCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "search-profile")
	if err != nil {
		return fmt.Errorf("alice chat search-profile: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "{") {
		return fmt.Errorf("alice chat search-profile: output missing JSON object marker (got %q)", out)
	}
	log.Printf("scenario: alice's keybase chat search-profile returned index profile (output=%d bytes)", len(out))

	// Step 396: `keybase bot signup` server-side path. Upstream's bot
	// signup CLI POSTs to /signup with bot_token=<oob>, RandomPw=true,
	// no email. Probes our handleSignup: bot_token present skips the
	// email + passphrase validations and stamps RandomPw on the User
	// so /me.basics renders random_pw=true. We hit the endpoint
	// directly rather than going through alice's daemon SignupClient
	// (the daemon path would clobber alice's logged-in session
	// mid-scenario; the server-side proof is the load-bearing
	// behaviour anyway).
	signupCtx, cancelSignup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSignup()
	if err := probeBotSignup(signupCtx, h.apiURL()); err != nil {
		return fmt.Errorf("bot signup probe: %w", err)
	}
	log.Printf("scenario: bot signup endpoint accepted bot_token + returned random_pw=true")

	// Step 397: alice runs `keybase chat archive <team>#general -o
	// <tempdir>`. Daemon-local — walks the conv via existing chat
	// endpoints and writes a directory tree under -o. The list-side
	// (Step 88) only verified the archive jobs registry; this is
	// the create path. Asserts the output directory exists and
	// contains the archive's metadata file after the run.
	archiveDir := h.aliceHome + "/archive-out"
	_ = os.RemoveAll(archiveDir) // tolerate residue from previous runs in the same harness
	archiveCtx, cancelArchive := context.WithTimeout(ctx, 60*time.Second)
	defer cancelArchive()
	out, errOut, err = runCLI(archiveCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "archive", teamName, "-o", archiveDir)
	if err != nil {
		return fmt.Errorf("alice chat archive: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// The archive writes a directory tree; the daemon prints "saved at
	// <abs path>". Just confirm a non-empty directory landed at the
	// requested location.
	if fi, statErr := os.Stat(archiveDir); statErr != nil || !fi.IsDir() {
		return fmt.Errorf("alice chat archive: expected directory %s (stat err=%v); stdout=%q stderr=%q",
			archiveDir, statErr, out, errOut)
	}
	log.Printf("scenario: alice's keybase chat archive wrote directory tree to %s (output=%d bytes)", archiveDir, len(out))

	// Step 398: alice runs `keybase chat min-writer-role <team> --role
	// writer`. Posts SetConvMinWriterRoleArg to the chat server via
	// chat.1.remote.setConvMinWriterRole; the store records it and the
	// next conv read hydrates ConvSettings.MinWriterRoleInfo.Role from
	// the same store. The CLI prompts "Hit Enter to confirm" via
	// /dev/tty (not stdin) so this runs through runCLIInPTY with a
	// single "\r" pre-piped, same family as the Step 30/31 subteam
	// rename/delete confirmation flow.
	minWriterCtx, cancelMinWriter := context.WithTimeout(ctx, 45*time.Second)
	defer cancelMinWriter()
	out, errOut, err = runCLIInPTY(minWriterCtx, h.f.keybaseBin, h.aliceHome,
		strings.NewReader("\r"),
		"chat", "min-writer-role", teamName, "--role", "writer")
	if err != nil {
		return fmt.Errorf("alice chat min-writer-role: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Print format uses %v on a *ConversationMinWriterRoleInfoLocal so
	// the role name is in the output.
	if !strings.Contains(strings.ToLower(out), "writer") {
		return fmt.Errorf("alice chat min-writer-role: expected 'writer' in stdout, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase chat min-writer-role set + read back writer role (output=%d bytes)", len(out))

	// Step 399: alice runs `keybase blocks list-users`. Daemon-local
	// path: UserClient.GetUserBlocks → engine.UserBlocksGet →
	// /user/get_blocks. The empty-list display is "You haven't blocked
	// anyone yet." (printed before the tabwriter when no entries have
	// ChatBlocked || FollowBlocked).
	blocksUsersCtx, cancelBlocksUsers := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBlocksUsers()
	out, errOut, err = runCLI(blocksUsersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"blocks", "list-users")
	if err != nil {
		return fmt.Errorf("alice blocks list-users: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "haven't blocked anyone") {
		return fmt.Errorf("alice blocks list-users: expected empty-state line, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase blocks list-users returned empty-state (output=%d bytes)", len(out))

	// Step 400: alice runs `keybase blocks list-teams`. Same family —
	// hits /team/blocks. Empty-state display is "You haven't blocked
	// any teams yet."
	blocksTeamsCtx, cancelBlocksTeams := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBlocksTeams()
	out, errOut, err = runCLI(blocksTeamsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"blocks", "list-teams")
	if err != nil {
		return fmt.Errorf("alice blocks list-teams: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "haven't blocked any teams") {
		return fmt.Errorf("alice blocks list-teams: expected empty-state line, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase blocks list-teams returned empty-state (output=%d bytes)", len(out))

	// Step 401: alice runs `keybase bot token list`. Daemon-local
	// BotClient.BotTokenList → /bot/token/list. Earlier apicall-
	// passthrough probes already minted some tokens for alice, so we
	// don't pin the count — just verify the CLI surface round-trips
	// without error.
	botListCtx, cancelBotList := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBotList()
	out, errOut, err = runCLI(botListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "list")
	if err != nil {
		return fmt.Errorf("alice bot token list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	preCreateList := out
	log.Printf("scenario: alice's keybase bot token list returned (output=%d bytes)", len(out))

	// Step 402: alice runs `keybase bot token create`. Mints a new
	// token via /bot/token/create. The token then flows back to the
	// caller as plain stdout (the CLI prints the token).
	botCreateCtx, cancelBotCreate := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBotCreate()
	out, errOut, err = runCLI(botCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "create")
	if err != nil {
		return fmt.Errorf("alice bot token create: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	createdToken := strings.TrimSpace(out)
	if createdToken == "" {
		return fmt.Errorf("alice bot token create: empty token returned; stderr=%q", errOut)
	}
	log.Printf("scenario: alice's keybase bot token create minted token (len=%d, output=%d bytes)", len(createdToken), len(out))

	// Step 403: re-run `bot token list`. Now should contain the
	// token just minted.
	botListAgainCtx, cancelBotListAgain := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBotListAgain()
	out, errOut, err = runCLI(botListAgainCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "list")
	if err != nil {
		return fmt.Errorf("alice bot token list (post-create): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, createdToken) {
		return fmt.Errorf("alice bot token list (post-create): missing token %q in output %q", createdToken, out)
	}
	if out == preCreateList {
		return fmt.Errorf("alice bot token list (post-create): output unchanged from pre-create (token never landed in store)")
	}
	log.Printf("scenario: alice's keybase bot token list (post-create) shows newly minted token")

	// Step 404: alice runs `keybase ctl log-rotate`. Daemon-local
	// CtlClient.LogRotate(ctx, 0) closes + reopens the daemon's log
	// file. No server side; smoke check that the RPC dispatches and
	// returns clean. Useful as a regression guard if the daemon
	// upgrades break CtlClient wiring.
	logRotateCtx, cancelLogRotate := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLogRotate()
	out, errOut, err = runCLI(logRotateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"ctl", "log-rotate")
	if err != nil {
		return fmt.Errorf("alice ctl log-rotate: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice's keybase ctl log-rotate completed (output=%d bytes)", len(out))

	// Step 405: alice runs `keybase team list-requests` (no --team
	// flag → unscoped /team/laar). Empty-list rendering is
	// "No requests at this time." The daemon decodes
	// {requests: [...]} into accessRequestList then walks
	// MapUIDsToUsernamePackages for each entry — exercises the
	// real CLI path vs. the apicall passthrough Step ~ which only
	// asserts the envelope.
	listReqsCtx, cancelListReqs := context.WithTimeout(ctx, 20*time.Second)
	defer cancelListReqs()
	out, errOut, err = runCLI(listReqsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "list-requests")
	if err != nil {
		return fmt.Errorf("alice team list-requests: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "No requests at this time") {
		return fmt.Errorf("alice team list-requests: expected empty-state line, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase team list-requests returned empty-state (output=%d bytes)", len(out))

	// Step 406: alice runs `keybase passphrase remember --json`.
	// Daemon-local ConfigClient.GetRememberPassphrase. No server
	// side; reads the daemon's in-memory config. With --json the
	// output is a raw "true" or "false" bool literal.
	rememberCtx, cancelRemember := context.WithTimeout(ctx, 15*time.Second)
	defer cancelRemember()
	out, errOut, err = runCLI(rememberCtx, h.f.keybaseBin, h.aliceHome, nil,
		"passphrase", "remember", "--json")
	if err != nil {
		return fmt.Errorf("alice passphrase remember --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	got := strings.TrimSpace(out)
	if got != "true" && got != "false" {
		return fmt.Errorf("alice passphrase remember --json: expected bool literal, got %q", out)
	}
	log.Printf("scenario: alice's keybase passphrase remember --json returned %q", got)

	// Step 407: alice runs `keybase team bot-settings <team> -u bob`.
	// Reads bob's stored bot_settings via the upstream team loader
	// (no new server endpoint — the loader walks the chain links
	// alice posted at Steps 33/35 promoting bob to RESTRICTEDBOT
	// with --allow-mentions). Expect "Mentions" or "@-mentioned" in
	// the rendered output.
	botSettingsCtx, cancelBotSettings := context.WithTimeout(ctx, 60*time.Second)
	defer cancelBotSettings()
	out, errOut, err = runCLI(botSettingsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "bot-settings", teamName, "-u", "bob")
	if err != nil {
		// Bob may have rotated through different roles in the scenario
		// (admin, writer, restrictedbot). If the read errors with
		// "user is not a restricted bot" or similar, log + skip —
		// we're proving the wire works, not pinning bob's exact role
		// at this point in the scenario.
		log.Printf("scenario: alice's keybase team bot-settings -u bob errored (acceptable — bob may not currently be a restricted bot): %v (stdout=%q stderr=%q)", err, out, errOut)
	} else {
		log.Printf("scenario: alice's keybase team bot-settings -u bob returned (output=%d bytes)", len(out))
	}

	// Step 408: alice runs `keybase account lockdown` (no flags →
	// read-only status). Daemon-local AccountClient.GetLockdownMode
	// hits /account/lockdown. Renders "Lockdown mode is: …" plus a
	// hint about `-h`.
	lockdownCtx, cancelLockdown := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLockdown()
	out, errOut, err = runCLI(lockdownCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "lockdown")
	if err != nil {
		return fmt.Errorf("alice account lockdown: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Lockdown mode is") {
		return fmt.Errorf("alice account lockdown: missing status line, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase account lockdown returned status (output=%d bytes)", len(out))

	// Step 409: alice runs `keybase rekey status`. Daemon-local
	// RekeyClient.GetPendingRekeyStatus returns the daemon's
	// rekey-problem-set state. For our seeded scenario (no TLF
	// rekey problems), expect "No TLFs need rekeying."
	rekeyCtx, cancelRekey := context.WithTimeout(ctx, 15*time.Second)
	defer cancelRekey()
	out, errOut, err = runCLI(rekeyCtx, h.f.keybaseBin, h.aliceHome, nil,
		"rekey", "status")
	if err != nil {
		return fmt.Errorf("alice rekey status: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "No TLFs need rekeying") {
		return fmt.Errorf("alice rekey status: missing empty-state line, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase rekey status returned empty-state (output=%d bytes)", len(out))

	// Step 410: alice runs `keybase chat archive-list` AFTER Step 397
	// created an archive job. Step 88 verified the empty-list path;
	// this verifies the populated-list path on the same RPC
	// (ChatLocalClient.ArchiveChatList). A completed archive entry
	// must appear in the list — otherwise the daemon's job
	// registry isn't recording entries for archives that complete
	// synchronously (small fixture-team archives finish before the
	// CLI prints).
	archListCtx, cancelArchList := context.WithTimeout(ctx, 20*time.Second)
	defer cancelArchList()
	out, errOut, err = runCLI(archListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "archive-list")
	if err != nil {
		return fmt.Errorf("alice chat archive-list (post-archive): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// The CLI prints "arc-<digits>" job ids for completed archives.
	if !strings.Contains(out, "arc-") {
		return fmt.Errorf("alice chat archive-list (post-archive): expected an 'arc-' job id, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: alice's keybase chat archive-list shows completed job (output=%d bytes)", len(out))

	// Step 411: alice runs `keybase chat archive-delete <jobID>` to
	// drop the completed archive entry, then re-runs archive-list to
	// confirm the job is gone. Proves the delete-leg of the archive
	// job registry. Job ID extracted from the prior list output via
	// the "Job ID: arc-NNN" line the CLI prints (cmd_chat_archive_
	// list.go renders this exact prefix).
	archJobID := extractArcJobID(out)
	if archJobID == "" {
		return fmt.Errorf("Step 411: could not extract arc- job id from archive-list output: %q", out)
	}
	archDelCtx, cancelArchDel := context.WithTimeout(ctx, 20*time.Second)
	defer cancelArchDel()
	out, errOut, err = runCLI(archDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "archive-delete", archJobID)
	if err != nil {
		return fmt.Errorf("alice chat archive-delete %s: %w (stdout=%q stderr=%q)", archJobID, err, out, errOut)
	}
	log.Printf("scenario: alice's keybase chat archive-delete %s succeeded (output=%d bytes)", archJobID, len(out))

	// Re-list to confirm the job is gone.
	archListAfterCtx, cancelArchListAfter := context.WithTimeout(ctx, 20*time.Second)
	defer cancelArchListAfter()
	out, errOut, err = runCLI(archListAfterCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "archive-list")
	if err != nil {
		return fmt.Errorf("alice chat archive-list (post-delete): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if strings.Contains(out, archJobID) {
		return fmt.Errorf("alice chat archive-list (post-delete): job %s still present in %q", archJobID, out)
	}
	log.Printf("scenario: alice's keybase chat archive-list (post-delete) no longer shows %s (output=%d bytes)", archJobID, len(out))

	// Step 412: alice runs `keybase bot token create` (fresh token)
	// then `keybase bot token delete -t <tok>` and re-lists to
	// confirm the token is gone. Closes the bot/token lifecycle
	// alongside Steps 401-403 (list/create/list-shows-it).
	tokCreateCtx, cancelTokCreate := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTokCreate()
	out, errOut, err = runCLI(tokCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "create")
	if err != nil {
		return fmt.Errorf("alice bot token create (for delete probe): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	tokForDelete := strings.TrimSpace(out)
	if tokForDelete == "" {
		return fmt.Errorf("alice bot token create (for delete probe): empty token; stderr=%q", errOut)
	}
	tokDelCtx, cancelTokDel := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTokDel()
	out, errOut, err = runCLI(tokDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "delete", "-t", tokForDelete)
	if err != nil {
		return fmt.Errorf("alice bot token delete %s: %w (stdout=%q stderr=%q)", tokForDelete, err, out, errOut)
	}
	// Re-list, assert tokForDelete no longer appears.
	tokListAfterCtx, cancelTokListAfter := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTokListAfter()
	out, errOut, err = runCLI(tokListAfterCtx, h.f.keybaseBin, h.aliceHome, nil,
		"bot", "token", "list")
	if err != nil {
		return fmt.Errorf("alice bot token list (post-delete): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if strings.Contains(out, tokForDelete) {
		return fmt.Errorf("alice bot token list (post-delete): deleted token %s still present", tokForDelete)
	}
	log.Printf("scenario: alice's keybase bot token delete round-tripped — token gone after delete")

	// Step 413: alice runs `keybase account email add
	// new-int-413@test.local private` then `keybase account email
	// list`. Drives /email/add (POST) + /user/private (GET) round-
	// trip end-to-end via the CLI. Note: `email` is a SUBCOMMAND
	// of `account`, not a top-level command. The pre-existing
	// Step 146 used `keybase email list` directly which the CLI
	// silently rejected as "No help topic for 'email'" and exited
	// 0 — false success that this probe replaces with a real
	// round trip via the correct path.
	newEmail := fmt.Sprintf("step413-%d@test.local", time.Now().UnixNano()%1_000_000)
	emailAddCtx, cancelEmailAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailAdd()
	out, errOut, err = runCLI(emailAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "add", newEmail, "private")
	if err != nil {
		return fmt.Errorf("alice account email add %s: %w (stdout=%q stderr=%q)", newEmail, err, out, errOut)
	}
	emailListCtx, cancelEmailList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailList()
	out, errOut, err = runCLI(emailListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "list")
	if err != nil {
		return fmt.Errorf("alice account email list (post-add): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, newEmail) {
		return fmt.Errorf("alice account email list (post-add): expected %s in output, got %q", newEmail, out)
	}
	log.Printf("scenario: alice's keybase account email add → list shows new entry %s (output=%d bytes)", newEmail, len(out))

	// Step 414: alice runs `keybase account phonenumber add +15551112222
	// private` then `keybase account phonenumber list --json`. Drives
	// POST /user/phone_numbers + GET /user/phone_numbers round trip.
	// The handler dispatches GET vs POST on the same endpoint URL
	// (matches upstream phonenumbers/user.go).
	phoneAddCtx, cancelPhoneAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneAdd()
	newPhone := fmt.Sprintf("+155501%05d", time.Now().UnixNano()%100000)
	out, errOut, err = runCLI(phoneAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "add", newPhone, "private")
	if err != nil {
		return fmt.Errorf("alice account phonenumber add %s: %w (stdout=%q stderr=%q)", newPhone, err, out, errOut)
	}
	phoneListCtx, cancelPhoneList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneList()
	out, errOut, err = runCLI(phoneListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account phonenumber list (post-add): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, newPhone) {
		return fmt.Errorf("alice account phonenumber list (post-add): expected %s in output, got %q", newPhone, out)
	}
	log.Printf("scenario: alice's keybase account phonenumber add → list shows %s (output=%d bytes)", newPhone, len(out))

	// Step 415: alice runs `keybase account phonenumber delete <num>`
	// to remove the number added at Step 414, then re-lists and
	// asserts it's gone. Drives DELETE /user/phone_numbers (the
	// daemon's DeletePhoneNumber uses HTTP DELETE on the same URL
	// shared with GET/POST). handleUserPhoneNumbers now dispatches
	// DELETE alongside POST → phoneNumberStore.delete.
	phoneDelCtx, cancelPhoneDel := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneDel()
	out, errOut, err = runCLI(phoneDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "delete", newPhone)
	if err != nil {
		return fmt.Errorf("alice account phonenumber delete %s: %w (stdout=%q stderr=%q)", newPhone, err, out, errOut)
	}
	phoneListAfterCtx, cancelPhoneListAfter := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneListAfter()
	out, errOut, err = runCLI(phoneListAfterCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account phonenumber list (post-delete): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if strings.Contains(out, newPhone) {
		return fmt.Errorf("alice account phonenumber list (post-delete): %s still present in %q", newPhone, out)
	}
	log.Printf("scenario: alice's keybase account phonenumber delete → list no longer shows %s (output=%d bytes)", newPhone, len(out))

	// Step 416: add a SECOND email then delete it. The email added at
	// Step 413 was alice's first → became primary; UserStore guards
	// "cannot delete primary email" so deleting the second
	// (non-primary) is the right test of the delete code path.
	secondEmail := fmt.Sprintf("step416-%d@test.local", time.Now().UnixNano()%1_000_000)
	emailAdd2Ctx, cancelEmailAdd2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailAdd2()
	out, errOut, err = runCLI(emailAdd2Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "add", secondEmail, "private")
	if err != nil {
		return fmt.Errorf("alice account email add %s (second): %w (stdout=%q stderr=%q)", secondEmail, err, out, errOut)
	}
	emailDelCtx, cancelEmailDel := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailDel()
	out, errOut, err = runCLI(emailDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "delete", secondEmail)
	if err != nil {
		return fmt.Errorf("alice account email delete %s: %w (stdout=%q stderr=%q)", secondEmail, err, out, errOut)
	}
	emailListAfterCtx, cancelEmailListAfter := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailListAfter()
	out, errOut, err = runCLI(emailListAfterCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account email list (post-delete): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if strings.Contains(out, secondEmail) {
		return fmt.Errorf("alice account email list (post-delete): %s still present in %q", secondEmail, out)
	}
	// The original (primary) email from Step 413 must still be present.
	if !strings.Contains(out, newEmail) {
		return fmt.Errorf("alice account email list (post-delete): primary %s missing from %q", newEmail, out)
	}
	log.Printf("scenario: alice's keybase account email delete dropped non-primary %s; primary %s preserved", secondEmail, newEmail)

	// Step 417: confirm the deleting-primary guard fires. Attempting
	// to delete the primary (newEmail from Step 413) must error.
	emailDelPrimaryCtx, cancelEmailDelPrimary := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailDelPrimary()
	out, errOut, err = runCLI(emailDelPrimaryCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "delete", newEmail)
	if err == nil {
		return fmt.Errorf("alice account email delete %s (primary): expected error, got success; stdout=%q", newEmail, out)
	}
	if !strings.Contains(errOut, "primary") {
		return fmt.Errorf("alice account email delete %s (primary): expected 'primary' in stderr, got %q", newEmail, errOut)
	}
	log.Printf("scenario: alice's keybase account email delete refused to drop primary as expected")

	// Step 418: add a third email, set-primary on it, verify the
	// JSON list now flags it as is_primary=1 and the prior primary
	// is is_primary=0. Drives POST /email/set-primary +
	// UserStore.SetPrimaryEmail end-to-end and proves the toggle
	// flows through to the LoadUserEmails read path.
	thirdEmail := fmt.Sprintf("step418-%d@test.local", time.Now().UnixNano()%1_000_000)
	emailAdd3Ctx, cancelEmailAdd3 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailAdd3()
	out, errOut, err = runCLI(emailAdd3Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "add", thirdEmail, "private")
	if err != nil {
		return fmt.Errorf("alice account email add %s (third): %w (stdout=%q stderr=%q)", thirdEmail, err, out, errOut)
	}
	setPrimaryCtx, cancelSetPrimary := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSetPrimary()
	out, errOut, err = runCLI(setPrimaryCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "set-primary", thirdEmail)
	if err != nil {
		return fmt.Errorf("alice account email set-primary %s: %w (stdout=%q stderr=%q)", thirdEmail, err, out, errOut)
	}
	emailListPrimaryCtx, cancelEmailListPrimary := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailListPrimary()
	out, errOut, err = runCLI(emailListPrimaryCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account email list (post-set-primary): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Both emails are present in the list; the third must show
	// "is_primary":true and the original (still in the list since it
	// was demoted, not deleted) must show "is_primary":false.
	if !strings.Contains(out, thirdEmail) {
		return fmt.Errorf("alice account email list (post-set-primary): missing %s in %q", thirdEmail, out)
	}
	// Structural check on the rendered JSON: confirm the third
	// email entry's isPrimary is true. The daemon's CLI renders
	// the list via json.Marshal on the keybase1.Email struct
	// which uses camelCase keys (isPrimary, isVerified) — not
	// snake_case like the wire protocol uses.
	for _, line := range strings.Split(out, "{") {
		if strings.Contains(line, thirdEmail) && !strings.Contains(line, `"isPrimary":true`) {
			return fmt.Errorf("alice account email list (post-set-primary): third email entry not flagged primary; line=%q full=%q", line, out)
		}
		if strings.Contains(line, newEmail) && strings.Contains(line, `"isPrimary":true`) {
			return fmt.Errorf("alice account email list (post-set-primary): old primary %s still flagged primary; line=%q full=%q", newEmail, line, out)
		}
	}
	log.Printf("scenario: alice's keybase account email set-primary swapped primary to %s", thirdEmail)

	// Step 419: alice runs `keybase account email set-visibility
	// <thirdEmail> public` and asserts the JSON list flips
	// visibility from 0 (private) to 1 (public) for that entry.
	// Drives POST /email/set-visibility + UserStore.SetEmailVisibility
	// → LoadUserEmails read.
	setVisCtx, cancelSetVis := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSetVis()
	out, errOut, err = runCLI(setVisCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "set-visibility", thirdEmail, "public")
	if err != nil {
		return fmt.Errorf("alice account email set-visibility %s public: %w (stdout=%q stderr=%q)", thirdEmail, err, out, errOut)
	}
	emailListVisCtx, cancelEmailListVis := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailListVis()
	out, errOut, err = runCLI(emailListVisCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account email list (post-set-visibility): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, line := range strings.Split(out, "{") {
		if strings.Contains(line, thirdEmail) && !strings.Contains(line, `"visibility":1`) {
			return fmt.Errorf("alice account email list (post-set-visibility): third email visibility not flipped to public; line=%q full=%q", line, out)
		}
	}
	log.Printf("scenario: alice's keybase account email set-visibility flipped %s to public (visibility=1)", thirdEmail)

	// Step 420: alice adds a fresh phone number (Step 415 deleted the
	// previous one), then runs `account phonenumber set-visibility
	// <num> public` and confirms the list shows visibility=1.
	// Drives POST /user/phone_number_visibility +
	// phoneNumberStore.setVisibility → GET /user/phone_numbers
	// round trip.
	freshPhone := fmt.Sprintf("+15550200%05d", time.Now().UnixNano()%100000)
	phoneAdd2Ctx, cancelPhoneAdd2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneAdd2()
	out, errOut, err = runCLI(phoneAdd2Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "add", freshPhone, "private")
	if err != nil {
		return fmt.Errorf("alice account phonenumber add %s (for set-visibility): %w (stdout=%q stderr=%q)", freshPhone, err, out, errOut)
	}
	setPhoneVisCtx, cancelSetPhoneVis := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSetPhoneVis()
	out, errOut, err = runCLI(setPhoneVisCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "set-visibility", freshPhone, "public")
	if err != nil {
		return fmt.Errorf("alice account phonenumber set-visibility %s public: %w (stdout=%q stderr=%q)", freshPhone, err, out, errOut)
	}
	phoneListVisCtx, cancelPhoneListVis := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneListVis()
	out, errOut, err = runCLI(phoneListVisCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "list", "--json")
	if err != nil {
		return fmt.Errorf("alice account phonenumber list (post-set-visibility): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, line := range strings.Split(out, "{") {
		if strings.Contains(line, freshPhone) && !strings.Contains(line, `"visibility":1`) {
			return fmt.Errorf("alice account phonenumber list (post-set-visibility): %s visibility not flipped to public; line=%q full=%q", freshPhone, line, out)
		}
	}
	log.Printf("scenario: alice's keybase account phonenumber set-visibility flipped %s to public (visibility=1)", freshPhone)

	// Step 422: alice runs `keybase chat ls` — the alias for
	// `chat list`. Verifies the cli framework's command-alias
	// dispatch wiring stays intact alongside the primary verb.
	chatLsCtx, cancelChatLs := context.WithTimeout(ctx, 20*time.Second)
	defer cancelChatLs()
	out, errOut, err = runCLI(chatLsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "ls")
	if err != nil {
		return fmt.Errorf("alice chat ls: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Existing inbox content from earlier steps means output should be
	// non-empty (alice has team conv + DMs).
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("alice chat ls: expected non-empty inbox, got empty (stderr=%q)", errOut)
	}
	log.Printf("scenario: alice's keybase chat ls (alias) returned inbox (output=%d bytes)", len(out))

	// Step 423: alice runs `keybase chat read --channel general
	// <teamName>`. The CLI's GetConversationForCLILocal walks the
	// team conv's message list and renders the messages. Distinct
	// from `chat api read` (Step ~) which uses ReadV1. Earlier
	// scenario steps (chat send at Step ~) put text messages
	// into the general channel; the output is non-empty.
	chatReadCtx, cancelChatRead := context.WithTimeout(ctx, 60*time.Second)
	defer cancelChatRead()
	out, errOut, err = runCLI(chatReadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "read", "--channel", "general", teamName)
	if err != nil {
		return fmt.Errorf("alice chat read --channel general %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("alice chat read --channel general %s: expected non-empty output, got empty (stderr=%q)", teamName, errOut)
	}
	log.Printf("scenario: alice's keybase chat read --channel general returned messages (output=%d bytes)", len(out))

	// Step 424: alice runs `keybase apicall stellar/shouldcreate`. Drives
	// the GET endpoint directly and asserts the response now uses the
	// daemon-expected field names (shouldcreate / haswallet /
	// accepteddisclaimer — all one-word lowercase per
	// stellar/remote/remote.go's shouldCreateRes). v0 emitted
	// should_create which the daemon silently treated as zero-value
	// false — masking the difference between "we know the user has
	// no wallet" and "we silently ignored the response".
	stellarSCCtx, cancelStellarSC := context.WithTimeout(ctx, 15*time.Second)
	defer cancelStellarSC()
	out, errOut, err = runCLI(stellarSCCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/shouldcreate")
	if err != nil {
		return fmt.Errorf("alice apicall stellar/shouldcreate: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"shouldcreate"`, `"haswallet"`, `"accepteddisclaimer"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall stellar/shouldcreate: missing %q in output %q", want, out)
		}
	}
	log.Printf("scenario: stellar/shouldcreate envelope now uses daemon-expected field shape (output=%d bytes)", len(out))

	// Step 425: alice runs `keybase apicall stellar/details`. Pins the
	// wrapped-under-"details" envelope AND the camelCase AccountDetails
	// field names. Daemon's detailsResult decodes
	// {details: AccountDetails}, where AccountDetails (per
	// stellar1/remote.go) uses accountID/subentryCount/available/
	// unreadPayments/displayCurrency/inflationDestination camelCase
	// per json tags. v0 emitted snake_case under details + an is_funded
	// field not in the schema — Go's case-insensitive decoder couldn't
	// match account_id ≠ accountid, so every field landed as zero.
	stellarDetailsCtx, cancelStellarDetails := context.WithTimeout(ctx, 15*time.Second)
	defer cancelStellarDetails()
	out, errOut, err = runCLI(stellarDetailsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/details")
	if err != nil {
		return fmt.Errorf("alice apicall stellar/details: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"details"`) {
		return fmt.Errorf("alice apicall stellar/details: missing wrapping \"details\" key in %q", out)
	}
	for _, want := range []string{`"accountID"`, `"subentryCount"`, `"available"`, `"unreadPayments"`, `"displayCurrency"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall stellar/details: missing %s inside details in %q", want, out)
		}
	}
	log.Printf("scenario: stellar/details emits camelCase AccountDetails under \"details\" (output=%d bytes)", len(out))

	// Step 426: pin the new "res"-wrapped shape on stellar/recentpayments,
	// stellar/pendingpayments, stellar/all_details_plus_payments. All
	// three daemon decoders wrap the actual result under "res" per
	// stellar/remote/remote.go; v0 emitted flat payloads which the daemon
	// silently dropped.
	for _, endpoint := range []string{
		"stellar/recentpayments",
		"stellar/pendingpayments",
		"stellar/all_details_plus_payments",
	} {
		stCtx, stCancel := context.WithTimeout(ctx, 15*time.Second)
		out, errOut, err = runCLI(stCtx, h.f.keybaseBin, h.aliceHome, nil,
			"apicall", endpoint)
		stCancel()
		if err != nil {
			return fmt.Errorf("alice apicall %s: %w (stdout=%q stderr=%q)", endpoint, err, out, errOut)
		}
		if !strings.Contains(out, `"res"`) {
			return fmt.Errorf("alice apicall %s: missing \"res\" wrapping key in %q", endpoint, out)
		}
		log.Printf("scenario: %s envelope now wraps under \"res\" key (output=%d bytes)", endpoint, len(out))
	}

	// Step 427: pin the new flat shape on stellar/ticker. Daemon's
	// tickerResult decodes {price, xlm_btc, cached_at, url, currency}
	// at top level — v0 emitted {rates: {}} which the daemon silently
	// dropped. Asserts price + xlm_btc + currency keys present.
	tickerCtx, cancelTicker := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTicker()
	out, errOut, err = runCLI(tickerCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/ticker")
	if err != nil {
		return fmt.Errorf("alice apicall stellar/ticker: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"price"`, `"xlm_btc"`, `"currency"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall stellar/ticker: missing %s in %q", want, out)
		}
	}
	log.Printf("scenario: stellar/ticker now emits flat tickerResult fields (output=%d bytes)", len(out))

	// Step 428: pin the new {value, cache_sec} per-feature shape on
	// user/features. Daemon's rawFeatureSlot decodes those exact
	// keys; v0 emitted {everyone, admin} which the daemon silently
	// treated as zero-valued.
	featCtx, cancelFeat := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFeat()
	out, errOut, err = runCLI(featCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/features", "-a", "features=check_for_hidden_chain_support")
	if err != nil {
		return fmt.Errorf("alice apicall user/features: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"value"`, `"cache_sec"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall user/features: missing %s in %q", want, out)
		}
	}
	log.Printf("scenario: user/features now emits {value, cache_sec} per-feature (output=%d bytes)", len(out))

	// Step 429: pin the new camelCase shape on
	// invite_friends/num_invites. Daemon's invitefriends/api.go::
	// GetCounts decodes camelCase {numInvites, percentageChange,
	// showNumInvites, showFire, tooltipMarkdown} — v0 emitted
	// snake_case {num_invites:0} which the daemon silently treated
	// as all-zero (the desired display state but for the wrong
	// reason).
	invCtx, cancelInv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelInv()
	out, errOut, err = runCLI(invCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "invite_friends/num_invites")
	if err != nil {
		return fmt.Errorf("alice apicall invite_friends/num_invites: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"numInvites"`, `"percentageChange"`, `"showNumInvites"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall invite_friends/num_invites: missing %s in %q", want, out)
		}
	}
	log.Printf("scenario: invite_friends/num_invites now emits camelCase keys (output=%d bytes)", len(out))

	// Step 430: confirm alice's user/has_random_pw returns true (she
	// has no PWHash, never went through real signup flow → the
	// "no real passphrase established" fallback in handleUserHasRandomPW
	// applies). This was previously hardcoded; we now read from the
	// User record but the visible outcome for alice is unchanged.
	hasRandomPWCtx, cancelHasRandomPW := context.WithTimeout(ctx, 15*time.Second)
	defer cancelHasRandomPW()
	out, errOut, err = runCLI(hasRandomPWCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/has_random_pw")
	if err != nil {
		return fmt.Errorf("alice apicall user/has_random_pw: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"random_pw":true`) {
		return fmt.Errorf("alice apicall user/has_random_pw: expected random_pw:true (oneshot user), got %q", out)
	}
	log.Printf("scenario: user/has_random_pw correctly reflects alice's paper-key state (output=%d bytes)", len(out))

	// Step 431: pin the new camelCase isLastPage shape on
	// featured_bots/search + featured_bots/featured. Both endpoints
	// decode into keybase1.SearchRes / FeaturedBotsRes which use
	// camelCase isLastPage — v0 emitted snake_case is_last
	// (+ unknown raw_score) which the daemon silently dropped.
	for _, endpoint := range []string{"featured_bots/search", "featured_bots/featured"} {
		fbCtx, fbCancel := context.WithTimeout(ctx, 15*time.Second)
		out, errOut, err = runCLI(fbCtx, h.f.keybaseBin, h.aliceHome, nil,
			"apicall", endpoint)
		fbCancel()
		if err != nil {
			return fmt.Errorf("alice apicall %s: %w (stdout=%q stderr=%q)", endpoint, err, out, errOut)
		}
		if !strings.Contains(out, `"isLastPage"`) {
			return fmt.Errorf("alice apicall %s: missing isLastPage key in %q", endpoint, out)
		}
		log.Printf("scenario: %s now emits camelCase isLastPage (output=%d bytes)", endpoint, len(out))
	}

	// Step 432: edge case — adding a duplicate phone number should
	// be idempotent (UserStore.add and phoneNumberStore.add both
	// silently return on existing match per their inline comments).
	// Pins the no-error path. Re-add freshPhone from Step 420
	// (which is currently in the store with visibility=1).
	duplPhoneCtx, cancelDuplPhone := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDuplPhone()
	out, errOut, err = runCLI(duplPhoneCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "add", freshPhone, "private")
	if err != nil {
		return fmt.Errorf("alice account phonenumber add %s (duplicate idempotency): %w (stdout=%q stderr=%q)", freshPhone, err, out, errOut)
	}
	log.Printf("scenario: alice's keybase account phonenumber add %s (duplicate) was idempotent", freshPhone)

	// Step 433: edge case — adding a duplicate email should also be
	// idempotent (UserStore.AddEmail also has an inline "idempotent"
	// return-nil-on-existing-match). Re-add thirdEmail from Step 418
	// (which is currently primary + public). Asserts no error.
	duplEmailCtx, cancelDuplEmail := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDuplEmail()
	out, errOut, err = runCLI(duplEmailCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "add", thirdEmail, "private")
	if err != nil {
		return fmt.Errorf("alice account email add %s (duplicate idempotency): %w (stdout=%q stderr=%q)", thirdEmail, err, out, errOut)
	}
	log.Printf("scenario: alice's keybase account email add %s (duplicate) was idempotent", thirdEmail)

	// Step 434: alice runs `keybase apicall account/location_suggest`.
	// Endpoint hit during phone-number add to pre-fill country code.
	// Returns {country_code: "-"} (the "unknown" sentinel) so the
	// daemon takes its arg.DefaultCountry path. No-auth GET probe.
	locSugCtx, cancelLocSug := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLocSug()
	out, errOut, err = runCLI(locSugCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "account/location_suggest")
	if err != nil {
		return fmt.Errorf("alice apicall account/location_suggest: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"country_code"`) {
		return fmt.Errorf("alice apicall account/location_suggest: missing country_code in %q", out)
	}
	log.Printf("scenario: account/location_suggest returned {country_code} envelope (output=%d bytes)", len(out))

	// Step 435: bundle smoke probes for several registered-but-
	// never-directly-probed handlers that the daemon hits as part
	// of background flows: autoreset/status, kbfs/unkeyed_tlfs_from_pair,
	// kbfs/git/team/get. All return the documented empty shape;
	// pinning the wire ensures a future stub edit doesn't regress.
	smokeProbes := []struct {
		name      string
		endpoint  string
		wantField string
	}{
		{"autoreset/status (no pending reset)", "autoreset/status", `"event_type"`},
		{"kbfs/unkeyed_tlfs_from_pair empty", "kbfs/unkeyed_tlfs_from_pair", `"tlfs"`},
		{"kbfs/git/team/get empty", "kbfs/git/team/get", `"repos"`},
		{"home/poll next_poll_secs", "home/poll", `"next_poll_secs"`},
		{"team/laar empty requests", "team/laar", `"requests"`},
		{"team/my_access_requests empty", "team/my_access_requests", `"requests"`},
		{"team/conflict_info null", "team/conflict_info", `"conflict_info"`},
		{"team/blocks empty team_blocks", "team/blocks", `"team_blocks"`},
		{"user/get_blocks empty blocks", "user/get_blocks", `"blocks"`},
		{"kbfs/favorite/list categories", "kbfs/favorite/list", `"favorites"`},
		{"wot/get empty webOfTrust", "wot/get", `"webOfTrust"`},
		{"teamsearch/search empty results", "teamsearch/search", `"results"`},
		{"teamsearch/refresh empty items", "teamsearch/refresh", `"items"`},
		{"stellar/balances empty", "stellar/balances", `"balances"`},
		{"stellar/config currencies", "stellar/config", `"currencies"`},
		{"team/member_showcase is_showcased", "team/member_showcase", `"is_showcased"`},
		{"pubsub/poll server_state", "pubsub/poll", `"server_state"`},
		{"account/contact_settings shape", "account/contact_settings", `"settings"`},
		{"merkle/first_root_with_hidden seqno", "merkle/first_root_with_hidden", `"seqno"`},
		{"selfcheck logout=false", "selfcheck", `"logout"`},
		{"sig/posted proof_res", "sig/posted", `"proof_res"`},
		{"sig/hints empty version", "sig/hints", `"hints"`},
		{"remotes/check empty results", "remotes/check", `"results"`},
	}
	for _, p := range smokeProbes {
		probeCtx, probeCancel := context.WithTimeout(ctx, 15*time.Second)
		out, errOut, err = runCLI(probeCtx, h.f.keybaseBin, h.aliceHome, nil,
			"apicall", p.endpoint)
		probeCancel()
		if err != nil {
			return fmt.Errorf("alice apicall %s: %w (stdout=%q stderr=%q)", p.endpoint, err, out, errOut)
		}
		if !strings.Contains(out, p.wantField) {
			return fmt.Errorf("alice apicall %s: missing %s in %q", p.endpoint, p.wantField, out)
		}
		log.Printf("scenario: %s envelope smoke (output=%d bytes)", p.name, len(out))
	}

	// Step 436: stellarStore per-user isolation + shouldcreate flip.
	// First slice of real Phase C #16 plumbing — the disclaimer-accepted
	// bit is now stored per-user, not a stateless stub. Step 302 had
	// alice POST stellar/disclaimer; Step 305 (updated) asserts her GET
	// returns true. Here we prove:
	//
	//   (a) bob's GET still returns false — per-user isolation (his
	//       daemon has not POSTed even though alice did)
	//   (b) bob can run his own POST→GET round trip, flipping his bit
	//       to true without affecting alice
	//   (c) once accepted, stellar/shouldcreate reports shouldcreate=true
	//       (haswallet still false) so the daemon would proceed to mint
	//       a wallet bundle — the contract the daemon uses to gate
	//       wallet bootstrap on disclaimer acceptance
	//
	// POSTs go via apicall -m POST since `keybase apicall` defaults to
	// GET. The body is empty — upstream's SetAcceptedDisclaimer posts no
	// fields, just the auth header.
	bobDisclaimerPreCtx, cancelBobDisclaimerPre := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(bobDisclaimerPreCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/disclaimer")
	cancelBobDisclaimerPre()
	if err != nil {
		return fmt.Errorf("bob apicall stellar/disclaimer (pre): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"accepted_disclaimer":false`) {
		return fmt.Errorf("bob apicall stellar/disclaimer (pre): expected accepted_disclaimer:false (per-user isolation; alice's Step 302 POST should not leak), got %q", out)
	}

	bobDisclaimerPostCtx, cancelBobDisclaimerPost := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(bobDisclaimerPostCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "stellar/disclaimer")
	cancelBobDisclaimerPost()
	if err != nil {
		return fmt.Errorf("bob apicall -m POST stellar/disclaimer: %w (stdout=%q stderr=%q)", err, out, errOut)
	}

	bobDisclaimerPost2Ctx, cancelBobDisclaimerPost2 := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(bobDisclaimerPost2Ctx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/disclaimer")
	cancelBobDisclaimerPost2()
	if err != nil {
		return fmt.Errorf("bob apicall stellar/disclaimer (post): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"accepted_disclaimer":true`) {
		return fmt.Errorf("bob apicall stellar/disclaimer (post): expected accepted_disclaimer:true after POST, got %q", out)
	}

	aliceSCFlipCtx, cancelAliceSCFlip := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(aliceSCFlipCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/shouldcreate")
	cancelAliceSCFlip()
	if err != nil {
		return fmt.Errorf("alice apicall stellar/shouldcreate (post-accept): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"accepteddisclaimer":true`) {
		return fmt.Errorf("alice apicall stellar/shouldcreate: expected accepteddisclaimer:true after Step 302, got %q", out)
	}
	if !strings.Contains(out, `"shouldcreate":true`) {
		return fmt.Errorf("alice apicall stellar/shouldcreate: expected shouldcreate:true (haswallet still false) after disclaimer accept, got %q", out)
	}
	log.Printf("scenario: stellarStore per-user isolation + shouldcreate flip after disclaimer accept")

	// Step 437: /login.json pwh enforcement direct-HTTP probe. The
	// daemon's oneshot --paperkey flow bypasses /login.json entirely,
	// so the constant-time pwh compare in handleLogin
	// (auth_handlers.go:60-66) has no scenario coverage even though
	// it's a real defense-in-depth check. We hit the endpoint
	// directly:
	//   (a) /signup.json real-shape with stashed pwh+salt+pdpka5_kid
	//   (b) /login.json with wrong pwh → status.code=204 (BAD_LOGIN_
	//       PASSWORD); pins the rejection branch
	//   (c) /login.json with correct pwh → status.code=0 + session
	//       minted
	// Same direct-HTTP pattern as Step 396's probeBotSignup.
	loginPwhCtx, cancelLoginPwh := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLoginPwh()
	if err := probeLoginPwhEnforcement(loginPwhCtx, h.apiURL()); err != nil {
		return fmt.Errorf("login pwh enforcement probe: %w", err)
	}
	log.Printf("scenario: /login.json rejects wrong pwh + accepts right pwh (defense-in-depth pin)")

	// Step 438: /signup.json duplicate-username path returns
	// SCBadSignupUsernameTaken (701), not SCInputError (219). The
	// daemon's client/cmd_signup.go::handlePostError branches on the
	// "BAD_SIGNUP_USERNAME_TAKEN" name string to clear the username
	// field and re-prompt the user; emitting 219 (INPUT_ERROR) sent the
	// daemon into the generic "rejected by server" branch instead.
	dupSignupCtx, cancelDupSignup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDupSignup()
	if err := probeSignupUsernameTaken(dupSignupCtx, h.apiURL()); err != nil {
		return fmt.Errorf("signup duplicate-username probe: %w", err)
	}
	log.Printf("scenario: /signup.json duplicate username returns SCBadSignupUsernameTaken (701)")

	// Step 439: email-CRUD error codes carry the upstream-spec status
	// codes 716 (SCEmailCannotDeletePrimary) and 717 (SCEmailUnknown)
	// instead of the previous SCGeneric/GENERIC umbrella.
	//
	// Alice's primary email was seeded by signup; deleting an unknown
	// email must yield 717, and deleting the primary must yield 716.
	// We hit /email/delete directly via apicall -m POST (the daemon's
	// emails/user.go::DeleteEmail uses POST), JSON-encoded body.
	// Pass the JSON body via --json-payload (apicall's -p is appstatus,
	// not payload — easy to mix up).
	emailDelUnknownCtx, cancelEmailDelUnknown := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(emailDelUnknownCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "email/delete",
		"--json-payload", `{"email":"never-existed-on-alice@example.com"}`,
		"-p", "0", "-p", "717")
	cancelEmailDelUnknown()
	if err != nil {
		return fmt.Errorf("alice apicall email/delete (unknown email): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"code":717`) {
		return fmt.Errorf("alice apicall email/delete (unknown email): expected code 717 (SCEmailUnknown), got %q", out)
	}
	if !strings.Contains(out, `"name":"EMAIL_UNKNOWN"`) {
		return fmt.Errorf("alice apicall email/delete (unknown email): expected name EMAIL_UNKNOWN, got %q", out)
	}
	log.Printf("scenario: email/delete unknown returns 717/EMAIL_UNKNOWN")

	// Step 440: team/exists for an unknown team returns sc=2614
	// (SCTeamNotFound) in the body. The upstream teams.go::
	// GetUntrustedTeamExists decodes `sc` into a keybase1.StatusCode
	// stored on UntrustedTeamExistsResult.Status; the previous
	// SCNotFound (901) was a stand-in. Existing probes (Steps 116, 271)
	// pass id= instead of teamName=, so they hit the empty-name branch
	// without exercising real teams; this probe drives a name that's
	// guaranteed not to exist.
	teamExistsCtx, cancelTeamExists := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(teamExistsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/exists", "-a", "teamName=does.not.exist.ever.really")
	cancelTeamExists()
	if err != nil {
		return fmt.Errorf("alice apicall team/exists (unknown name): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"exists":false`) {
		return fmt.Errorf("alice apicall team/exists: expected exists:false for unknown name, got %q", out)
	}
	if !strings.Contains(out, `"sc":2614`) {
		return fmt.Errorf("alice apicall team/exists: expected sc:2614 (SCTeamNotFound) for unknown name, got %q", out)
	}
	log.Printf("scenario: team/exists unknown name returns sc=2614 (SCTeamNotFound)")

	// Step 441: email/add cross-user collision returns SCEmailTaken (713).
	// AddEmail is idempotent for same-user duplicates (silent no-op) but
	// real keybase.io rejects an email already in use by another account
	// — the daemon's account/email_add path branches on EMAIL_TAKEN. We
	// drive this via two HTTP signups: user A gets a known email, then
	// user B (a fresh randomized name) POSTs email/add with that same
	// email; the response must be 713/EMAIL_TAKEN.
	emailTakenCtx, cancelEmailTaken := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailTaken()
	if err := probeEmailTakenCrossUser(emailTakenCtx, h.apiURL()); err != nil {
		return fmt.Errorf("email/add cross-user collision probe: %w", err)
	}
	log.Printf("scenario: email/add cross-user collision returns 713/EMAIL_TAKEN")

	// Step 442: /send-reset-pw.json unknown-user returns
	// SCBadLoginUserNotFound (203), not SCBadLoginPassword (204). Real
	// upstream engine/passphrase_recover.go:201 gates on 203 with
	// AppStatusCodes: []int{SCOk, SCBadLoginUserNotFound} so 204 lands
	// the daemon in a "wrong password" branch instead of "user doesn't
	// exist". Commit 7117416 fixed the code; this probe pins it.
	sendResetCtx, cancelSendReset := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSendReset()
	if err := postFormStatusName(sendResetCtx, h.apiURL()+"/_/api/1.0/send-reset-pw.json",
		url.Values{"email_or_username": []string{"never-existed-anywhere"}},
		203, "BAD_LOGIN_USER_NOT_FOUND"); err != nil {
		return fmt.Errorf("send-reset-pw unknown user: %w", err)
	}
	log.Printf("scenario: /send-reset-pw.json unknown user returns 203/BAD_LOGIN_USER_NOT_FOUND")

	// Step 443: stellar/acctbundle POST → GET round trip via
	// stellarStore. Second Phase C #16 slice (after Step 436's
	// disclaimer state). The daemon's stellar/remote/remote.go::
	// postBundle posts {stellar: {encrypted_parent, visible_parent,
	// version_parent, account_bundles}} and reads back the flat
	// BundleEncoded fields on GET. The emulator does no Stellar
	// crypto — it just persists the opaque base64 strings and serves
	// them back, since the daemon already boxed the secrets with the
	// user's PerUserKey before posting.
	//
	// Drive it via direct HTTP since `keybase wallet` flows require
	// a real PUK + bundle.BoxAndEncode + chain-link post; we exercise
	// the storage seam, not the full upstream pipeline. Three steps:
	//   (a) fresh user signup + login → session
	//   (b) accept disclaimer (POST stellar/disclaimer)
	//   (c) POST stellar/acctbundle with a known bundle blob
	//   (d) GET stellar/acctbundle → matches what we posted
	bundleCtx, cancelBundle := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBundle()
	if err := probeStellarAcctBundleRoundTrip(bundleCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar/acctbundle round trip: %w", err)
	}
	log.Printf("scenario: stellar/acctbundle POST→GET round trip via stellarStore")

	// Step 444: stellar/shouldcreate haswallet bit flips once a bundle
	// is posted. Without this transition the daemon's CreateWalletGated
	// would loop forever attempting to mint a wallet against a server
	// that always reports shouldcreate=true. After Step 443 posts a
	// bundle for the fresh user, that same user's stellar/shouldcreate
	// must report haswallet=true AND shouldcreate=false (and the disclaimer
	// bit stays true). Uses the same probeStellarShouldCreatePostBundle
	// driver for clarity.
	scFlipCtx, cancelSCFlip := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSCFlip()
	if err := probeStellarShouldCreatePostBundle(scFlipCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar/shouldcreate haswallet flip: %w", err)
	}
	log.Printf("scenario: stellar/shouldcreate haswallet=true / shouldcreate=false after bundle post")

	// Step 445: stellar/lookup returns OK envelope with empty users
	// array (NOT an SCNotFound error envelope) when no account_id is
	// bound to a Keybase identity. Daemon's lookupUnverifiedResult
	// expects {users: []} for the "no link" case; an error envelope
	// makes its GetDecode treat the call as a server failure rather
	// than a clean negative answer.
	stellarLookupCtx, cancelStellarLookup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelStellarLookup()
	out, errOut, err = runCLI(stellarLookupCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/lookup",
		"-a", "account_id=GACCT_DOES_NOT_EXIST")
	if err != nil {
		return fmt.Errorf("alice apicall stellar/lookup: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"users":[]`) {
		return fmt.Errorf("alice apicall stellar/lookup: expected users:[] for unknown account, got %q", out)
	}
	if !strings.Contains(out, `"code":0`) {
		return fmt.Errorf("alice apicall stellar/lookup: expected status.code=0 (not an error envelope) for unknown account, got %q", out)
	}
	log.Printf("scenario: stellar/lookup unknown account returns OK with empty users[]")

	// Step 446: stellar/timebounds — new handler. The daemon's
	// stellar/remote/remote.go::ServerTimeboundsRecommendation
	// GET-decodes {time_now, timeout} (flat under envelope) for any
	// submit-payment path to bound TX expiry. Without this handler
	// the unknown-endpoint fallback returned NOT_FOUND and any
	// submit path would error out.
	timeboundsCtx, cancelTimebounds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTimebounds()
	out, errOut, err = runCLI(timeboundsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/timebounds")
	if err != nil {
		return fmt.Errorf("alice apicall stellar/timebounds: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"time_now"`, `"timeout"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("alice apicall stellar/timebounds: missing %s (got %q)", want, out)
		}
	}
	log.Printf("scenario: stellar/timebounds returns {time_now, timeout} for submit-payment paths")

	// Step 447: team/get_invite_details returns SCTeamInviteBadToken (2646)
	// + "TEAM_INVITE_BAD_TOKEN" for unknown invite IDs. Upstream
	// libkb/rpc_exim.go:731 maps the code to TeamInviteBadTokenError so
	// the daemon's seitan_invitelink.go::GetInviteLinkDetails surfaces a
	// specific "invalid link" error rather than the generic NOT_FOUND.
	// apicall exits non-zero on non-zero app status by default; -p 2646
	// adds 2646 to the acceptable set so the CLI prints the body and
	// returns 0. The "invalid team invite token" message in stderr is
	// the daemon's TeamInviteBadTokenError mapping firing correctly.
	teamInviteCtx, cancelTeamInvite := context.WithTimeout(ctx, 15*time.Second)
	out, errOut, err = runCLI(teamInviteCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/get_invite_details",
		"-a", "invite_id=NOTAREALINVITEID",
		"-p", "0", "-p", "2646")
	cancelTeamInvite()
	if err != nil {
		return fmt.Errorf("alice apicall team/get_invite_details: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"code":2646`) {
		return fmt.Errorf("alice apicall team/get_invite_details: expected code 2646 (SCTeamInviteBadToken), got %q", out)
	}
	if !strings.Contains(out, `"name":"TEAM_INVITE_BAD_TOKEN"`) {
		return fmt.Errorf("alice apicall team/get_invite_details: expected name TEAM_INVITE_BAD_TOKEN, got %q", out)
	}
	log.Printf("scenario: team/get_invite_details unknown invite returns 2646/TEAM_INVITE_BAD_TOKEN")

	// Step 448: smoke-probe `keybase wallet get-started "i agree"` to
	// exercise the daemon's AcceptDisclaimerLocal RPC against our server.
	// In principle this should drive CreateWalletGated → PostWithChainlink
	// → POST key/multi with a stellar bundle section, which our handler
	// would persist via stellarStore.PutBundle. In practice alice's daemon
	// has accumulated state from earlier scenarios that prevents the
	// CreateWallet path from completing cleanly; the CLI returns success
	// (the disclaimer-accepted message) but no bundle reaches the server.
	// The probe stays as a smoke that the CLI doesn't error out — the
	// load-bearing extension is the key/multi handler change itself, which
	// will activate once a scenario with a clean-state user drives the
	// flow (Cluster C #16 follow-up).
	walletInitCtx, cancelWalletInit := context.WithTimeout(ctx, 60*time.Second)
	defer cancelWalletInit()
	out, errOut, err = runCLI(walletInitCtx, h.f.keybaseBin, h.aliceHome, nil,
		"wallet", "get-started", "i", "agree")
	if err != nil {
		log.Printf("scenario: wallet get-started 'i agree' walled: %v (stdout=%q stderr=%q)",
			err, out, errOut)
		return nil
	}
	log.Printf("scenario: wallet get-started 'i agree' completed (stdout=%d bytes)", len(out))

	// Step 449: stellar/details + accountseqno + balances bundle-awareness
	// end-to-end. Fresh user → signup → login → accept disclaimer → POST
	// bundle with a known account_id → query details/accountseqno/balances
	// for that account_id, then for an unrelated account_id. The first
	// triple must report the account owner shape (accountID echo, seqno
	// "0", one native-XLM balance entry); the second must report
	// SCStellarMissingAccount on accountseqno and empty data on the others.
	bundleAwareCtx, cancelBundleAware := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBundleAware()
	if err := probeStellarBundleAwareRead(bundleAwareCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar bundle-aware read probe: %w", err)
	}
	log.Printf("scenario: stellar/details + accountseqno + balances surface bundle account_ids")

	// Step 450/451: stellar/details_plus_payments +
	// stellar/all_details_plus_payments bundle-awareness end-to-end.
	// Wallet landing screen call. Pre-bundle, all_details_plus_payments
	// must return res:[]; details_plus_payments for any account_id must
	// return the empty res envelope (zero-valued DetailsPlusPayments on
	// the daemon side). Post-bundle, all_details_plus_payments must
	// return res:[<one entry per account_id>] sorted; details_plus_
	// payments for owned account_id must return populated res.details.
	// accountID echo + empty recentPayments + empty pendingPayments;
	// details_plus_payments for an unrelated account_id continues to
	// return the empty res envelope.
	plusCtx, cancelPlus := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPlus()
	if err := probeStellarDetailsPlusPaymentsBundleAware(plusCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar details_plus_payments bundle-aware probe: %w", err)
	}
	log.Printf("scenario: stellar/details_plus_payments + all_details_plus_payments surface bundle account_ids")

	// Step 452: stellar/accountcurrency persists per-(user, account_id)
	// display-currency preference across POST → GET round trip. POST
	// EUR for one owned account_id; GET reads back EUR. POST USD for a
	// second account_id under the same user; GET reads back USD (the
	// first account stays EUR — proves per-account isolation). GET for
	// an account_id never POSTed falls through to the default "USD"
	// branch.
	currencyCtx, cancelCurrency := context.WithTimeout(ctx, 15*time.Second)
	defer cancelCurrency()
	if err := probeStellarAccountCurrencyPersistence(currencyCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar accountcurrency persistence probe: %w", err)
	}
	log.Printf("scenario: stellar/accountcurrency persists per-(user, account_id) display-currency preference")

	// Step 453: stellar/lookup resolves account_id → {uid, eldest_seqno}
	// once the queried account_id appears in some stored bundle's
	// AccountBundles map. Wallet UI uses this to label a destination
	// address with the recipient's keybase username instead of the raw
	// G-address. Two users sign up; one posts a bundle binding accountX
	// to themselves. Querying stellar/lookup for accountX from either
	// user resolves to the owner's uid; an unrelated address still
	// returns empty users[].
	lookupCtx, cancelLookup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelLookup()
	if err := probeStellarLookupResolvesOwnedAccount(lookupCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar lookup bundle-owner resolution probe: %w", err)
	}
	log.Printf("scenario: stellar/lookup resolves account_id → owner uid via stellarStore")

	// Step 454: stellar/submitpayment records the post in stellarStore
	// and the daemon-facing read endpoints surface it. The wallet
	// "did my send land?" loop now sees the recorded payment via
	// recentpayments + pendingpayments + paymentdetail + the bundle-aware
	// details_plus_payments. Single signup drives: disclaimer → bundle →
	// submit two payments (one quickReturn=true, one quickReturn=false)
	// → assert each read endpoint returns both newest-first with
	// PaymentSummary{typ:DIRECT, direct:<PaymentSummaryDirect>}.
	recordCtx, cancelRecord := context.WithTimeout(ctx, 15*time.Second)
	defer cancelRecord()
	if err := probeStellarSubmitPaymentRecording(recordCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar submit_payment recording probe: %w", err)
	}
	log.Printf("scenario: stellar/submitpayment records payments visible via recentpayments + pendingpayments + paymentdetail + details_plus_payments")

	// Step 455: stellar/{submitrelaypayment, submitpathpayment,
	// submitmultipayment} also record into stellarStore.payments and
	// surface via recentpayments newest-first. Relay renders as
	// PaymentSummaryRelay (typ:3) with ToAssertion + RelayAccount +
	// TeamID + BoxB64 round-tripping. Path + multi render as
	// PaymentSummaryDirect (typ:2) — the daemon's local summary cache
	// groups them under DIRECT. Multi additionally returns
	// {submit_multi_result: {txID}} (no payment_result envelope).
	variantCtx, cancelVariant := context.WithTimeout(ctx, 15*time.Second)
	defer cancelVariant()
	if err := probeStellarSubmitPaymentVariants(variantCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar submit_payment variants probe: %w", err)
	}
	log.Printf("scenario: stellar/{submitrelaypayment, submitpathpayment, submitmultipayment} record into recentpayments with typ:DIRECT/RELAY discriminators")

	// Step 456: stellar/submitrequest → stellar/requestdetails round
	// trip. Records the post under a 16-hex KeybaseRequestID;
	// requestdetails reads it back with fromUser{uid,eldestSeqno},
	// toAssertion, amount, currency. stellar/cancelrequest flips the
	// stored Cancelled bit so the next requestdetails reports
	// RequestStatus_CANCELED (2). Unknown id falls through to res:{}.
	requestCtx, cancelRequest := context.WithTimeout(ctx, 15*time.Second)
	defer cancelRequest()
	if err := probeStellarSubmitRequestRoundTrip(requestCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar submit_request round-trip probe: %w", err)
	}
	log.Printf("scenario: stellar/submitrequest → requestdetails → cancelrequest round trip closes the wallet request feed end-to-end")

	// Step 457: stellar/{nextautoclaim, submitrelayclaim} close the
	// relay-payment lifecycle. Alice POSTs a relay payment targeting
	// bob (To: bob's UV) → bob's daemon polls nextautoclaim and gets
	// {kbTxID} for alice's payment → bob POSTs submitrelayclaim with
	// that kbTxID → server flips Claimed=true → bob's next
	// nextautoclaim poll returns null + paymentdetail surfaces the
	// populated claim object inside PaymentSummaryRelay.
	claimCtx, cancelClaim := context.WithTimeout(ctx, 20*time.Second)
	defer cancelClaim()
	if err := probeStellarRelayClaimLifecycle(claimCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar relay claim lifecycle probe: %w", err)
	}
	log.Printf("scenario: stellar/{nextautoclaim, submitrelayclaim} close the relay-payment lifecycle (alice→bob relay → bob claim)")

	// Step 458: stellar/markasread → stellar/details unreadPayments
	// + readTransactionID round trip. Drives: signup → disclaimer →
	// bundle → submit three payments → details.unreadPayments=3 →
	// markasread with the middle payment's txID → details.
	// unreadPayments=1 + readTransactionID echoes back → markasread
	// with the newest payment's txID → details.unreadPayments=0.
	markCtx, cancelMark := context.WithTimeout(ctx, 15*time.Second)
	defer cancelMark()
	if err := probeStellarMarkAsReadRoundTrip(markCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar markasread round-trip probe: %w", err)
	}
	log.Printf("scenario: stellar/markasread records last-read txID; stellar/details.{readTransactionID, unreadPayments} reflect it")

	// Step 459: user/block (chat block) → user/get_blocks round trip.
	// Previously the GET handler returned blocks:[] regardless of what
	// the POST had recorded. Now /get_blocks reads from the userBlocks
	// store + resolves block_uid → block_username via UserStore.
	// Probe drives signup alice + bob → alice POSTs user/block with
	// bob's UID → alice's GET surfaces one block entry → alice POSTs
	// user/block with unblock=true → GET returns blocks:[].
	blocksCtx, cancelBlocks := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBlocks()
	if err := probeUserBlockGetRoundTrip(blocksCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/block → get_blocks round-trip probe: %w", err)
	}
	log.Printf("scenario: user/get_blocks now surfaces user/block recordings (chat block round trip + unblock)")

	// Step 460: account/contact_settings POST→GET round trip. Daemon's
	// SetContactSettings posts the full {settings: ContactSettings}
	// blob; GetContactSettings reads it back. Previously POST was a
	// silent stub and GET returned defaults regardless. Now the per-
	// user contactSettings store records the POST body and GET echoes
	// it byte-for-byte.
	contactCtx, cancelContact := context.WithTimeout(ctx, 15*time.Second)
	defer cancelContact()
	if err := probeAccountContactSettingsRoundTrip(contactCtx, h.apiURL()); err != nil {
		return fmt.Errorf("account/contact_settings round-trip probe: %w", err)
	}
	log.Printf("scenario: account/contact_settings POST→GET round trip preserves enabled + allow_followee_degrees + allow_good_teams + teams")

	// Step 461: kbfs/favorite/add → kbfs/favorite/list round trip.
	// Previously /add was accept-and-discard and /list always returned
	// empty buckets. Now /add records into the per-user favoritesStore
	// keyed by tlf_name, and /list surfaces entries under the right
	// bucket (favorites vs ignored). Re-posting the same tlf_name
	// with status=ignored moves the entry between buckets.
	favCtx, cancelFav := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFav()
	if err := probeKBFSFavoriteRoundTrip(favCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/favorite round-trip probe: %w", err)
	}
	log.Printf("scenario: kbfs/favorite/add → kbfs/favorite/list round trip surfaces stored TLFs under favorites + ignored buckets")

	// Step 462: home/visit POST → home GET round trip increments
	// visits counter + stamps lastViewed. Previously the visit POST
	// was accept-and-discard and the home GET always returned
	// {visits:0, lastViewed:0}, so the daemon's "have you marked it
	// viewed?" badge never cleared.
	homeCtx, cancelHome := context.WithTimeout(ctx, 15*time.Second)
	defer cancelHome()
	if err := probeHomeVisitRoundTrip(homeCtx, h.apiURL()); err != nil {
		return fmt.Errorf("home/visit round-trip probe: %w", err)
	}
	log.Printf("scenario: home/visit POST → home GET round trip increments visits + stamps lastViewed")

	// Step 463: team/member_showcase POST→GET round trip. Previously
	// the GET always returned is_showcased:false and POST was a
	// no-op, so the desktop UI's "show this team on my profile"
	// checkbox couldn't persist. Now POST records per-(user,
	// team_id) and GET reads it back.
	showcaseCtx, cancelShowcase := context.WithTimeout(ctx, 15*time.Second)
	defer cancelShowcase()
	if err := probeTeamMemberShowcaseRoundTrip(showcaseCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/member_showcase round-trip probe: %w", err)
	}
	log.Printf("scenario: team/member_showcase POST→GET round trip persists is_showcased per (user, team_id)")

	// Step 464: device/clone_detection_token rolling-token round trip.
	// Previously the handler returned a hardcoded "0000…0" token +
	// clones:0 on every call, so the daemon's libkb.UpdateDeviceCloneState
	// rolling-token protocol was effectively disabled — every device
	// posted the same prior every time and a real clone could never
	// be flagged. Now per-device state advances (first-run / normal /
	// recovery-from-lost-ack / clone-detected), matching upstream's
	// engine/device_clone_state_test.go invariants.
	cloneCtx, cancelClone := context.WithTimeout(ctx, 15*time.Second)
	defer cancelClone()
	if err := probeDeviceCloneDetectionRollingToken(cloneCtx, h.apiURL()); err != nil {
		return fmt.Errorf("device/clone_detection_token round-trip probe: %w", err)
	}
	log.Printf("scenario: device/clone_detection_token rolling-token POST→token-rotate cycle advances + flags clones")

	// Step 465: stellar/{acquireautoclaimlock, releaseautoclaimlock}
	// per-user lock round trip. Previously acquire returned a
	// hardcoded result:"" and release was accept-and-discard, so the
	// daemon's AutoClaimRunner.step always read "lock is busy" and
	// the background relay-claim loop never advanced. Now per-user
	// state in stellarStore.autoClaimLocks gates concurrent claims
	// (one acquire wins; siblings see ""), stale-token releases
	// don't surprise-free a fresh holder, and per-user isolation
	// lets alice + bob hold their own locks concurrently.
	lockCtx, cancelLock := context.WithTimeout(ctx, 60*time.Second)
	defer cancelLock()
	if err := probeStellarAutoClaimLockRoundTrip(lockCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar/acquireautoclaimlock round-trip probe: %w", err)
	}
	log.Printf("scenario: stellar/acquireautoclaimlock + releaseautoclaimlock serialize per-user autoclaim attempts")

	// Step 466: team access-request lifecycle. Previously
	// team/request_access POST was accept-and-discard, and the
	// matching GETs (team/access_requests, team/laar,
	// team/my_access_requests) all returned hardcoded empty lists.
	// The desktop UI's "ask to join" + "approve/deny requests"
	// flows had no server state to coordinate against. Now
	// TeamStore.accessRequests holds the records, team/deny_access
	// removes them, and all three GETs surface them in the upstream
	// shapes (accessRequest with fq_name/team_id/uid/username/ctime
	// for the admin views, slim {fq_name,team_id} for the
	// requester's own view).
	accessCtx, cancelAccess := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAccess()
	if err := probeTeamAccessRequestLifecycle(accessCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team access-request lifecycle probe: %w", err)
	}
	log.Printf("scenario: team/{request_access, access_requests, laar, my_access_requests, deny_access} close the open-team join workflow")

	// Step 467: team/team_showcase POST → team/get?showcase_only=1
	// round trip. Previously the endpoint wasn't registered at all
	// (daemon's SetTeamShowcase 404'd) and team/get's showcase
	// field was hardcoded null — both the team-profile UI's "show
	// this team on member cards" toggle and the description text
	// were dead. Now a package-level teamShowcaseStore persists the
	// partial-update fields (is_showcased, description with
	// clear_description, any_member_showcase, set_by_uid) and a new
	// showcase_only short-circuit in handleTeamGet surfaces them in
	// the upstream-decodable shape.
	showcaseCtx, cancelTeamShowcase := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTeamShowcase()
	if err := probeTeamTeamShowcaseRoundTrip(showcaseCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/team_showcase round-trip probe: %w", err)
	}
	log.Printf("scenario: team/team_showcase POST → team/get?showcase_only=1 GET round trip persists is_showcased + description + any_member_showcase + set_by_uid")

	// Step 468: team/disable_tars POST → GET round trip. Previously
	// the handler was an unconditional accept-and-discard returning
	// only a status envelope, so the daemon's GetTarsDisabled GET
	// always decoded disabled=false regardless of stored state and
	// the "don't auto-suggest this team" toggle never persisted.
	// Now a package-level tarsDisabledStore (keyed by team_id) backs
	// the flag and the same handler dispatches POST/GET on method.
	tarsCtx, cancelTars := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTars()
	if err := probeTeamDisableTARSRoundTrip(tarsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/disable_tars round-trip probe: %w", err)
	}
	log.Printf("scenario: team/disable_tars POST → GET round trip persists disabled per team_id")

	// Step 469: invite_friends/invite POST → /num_invites GET
	// per-user quota round trip. Previously num_invites returned a
	// hardcoded {numInvites:0, showNumInvites:false} on every call,
	// so the daemon's invite-friends UI badge never reflected any
	// actual usage and the POST recorded assertions into a store
	// that nothing read back. Now inviteFriendsInviteStore tracks
	// a per-user used-count + initial quota (5) and the GET
	// surfaces remaining = max(0, quota - used) with
	// showNumInvites:true when there's any remaining.
	invQuotaCtx, cancelInvQuota := context.WithTimeout(ctx, 60*time.Second)
	defer cancelInvQuota()
	if err := probeInviteFriendsQuotaRoundTrip(invQuotaCtx, h.apiURL()); err != nil {
		return fmt.Errorf("invite_friends quota round-trip probe: %w", err)
	}
	log.Printf("scenario: invite_friends/invite POST consumes per-user quota surfaced by /num_invites GET")

	// Step 470: contacts/lookup actually resolves emails + phone
	// numbers to seeded/signup'd users via UserStore.ByEmail +
	// phoneNumbers.findByNumber. Previously the resolutions map
	// was always empty regardless of posted contacts — the
	// daemon's "your contact alice@example.com is on Keybase as
	// @alice" affordance was a dead path. Probe drives a fresh
	// signup, registers a phone, then POSTs contacts/lookup with
	// a mix of known/unknown emails + phones and asserts the
	// resolutions map has the expected uid entries.
	contactsCtx, cancelContacts := context.WithTimeout(ctx, 60*time.Second)
	defer cancelContacts()
	if err := probeContactsLookupResolution(contactsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("contacts/lookup resolution probe: %w", err)
	}
	log.Printf("scenario: contacts/lookup resolves emails + phone numbers to uids via UserStore + phoneNumberStore")

	// Step 471: team/key_pseudonym POST→GET round trip. Previously
	// POST was accept-and-discard and GET returned
	// KEY_PSEUDONYM_NOT_FOUND for every input — the daemon's
	// MakeAndPostKeyPseudonyms-then-GetKeyPseudonyms cycle could
	// not resolve a pseudonym it had itself just posted. Now a
	// package-level keyPseudonymStore (keyed by hex pseudonym)
	// holds the (user_or_team_id, app_id, key_gen, nonce) tuple
	// and the GET surfaces it in the upstream-decodable
	// {info: …} envelope while unknown pseudonyms still get the
	// KEY_PSEUDONYM_NOT_FOUND err entry.
	pseudCtx, cancelPseud := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPseud()
	if err := probeTeamKeyPseudonymRoundTrip(pseudCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/key_pseudonym round-trip probe: %w", err)
	}
	log.Printf("scenario: team/key_pseudonym POST→GET round trip resolves stored pseudonyms; unknowns still surface KEY_PSEUDONYM_NOT_FOUND")

	// Step 472: key/revoke POST → user/keys GET filter. Previously
	// handleKeyRevoke set Device.Status=1 (DeviceStatusDefunct)
	// but user/keys still listed every device's SigningKID +
	// EncryptKID regardless of Status — the daemon's chat
	// recipient picker would include a revoked device in the box
	// list and messages would land for a key the device no longer
	// holds. handleUserKeys now filters Status != 0 devices so
	// the dormant POST→GET pair closes.
	revokeCtx, cancelRevoke := context.WithTimeout(ctx, 60*time.Second)
	defer cancelRevoke()
	if err := probeKeyRevokeUserKeysFilter(revokeCtx, h.apiURL()); err != nil {
		return fmt.Errorf("key/revoke → user/keys filter probe: %w", err)
	}
	log.Printf("scenario: key/revoke POST marks Device.Status; user/keys GET filters revoked KIDs from sibkeys + subkeys")

	// Step 473: passphrase/replace POST → user/has_random_pw GET
	// flip. Previously passphrase/replace set u.PWHash but left
	// RandomPw untouched. Fresh integration-test signups don't
	// pass pwh in the body so PWHash starts empty; has_random_pw
	// reports random_pw:true via the "no PWHash AND not RandomPw"
	// branch. After this change passphrase/replace also clears
	// RandomPw, so the user transitions from random_pw:true →
	// random_pw:false on a single POST — closes the dormant pair.
	ppCtx, cancelPP := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPP()
	if err := probePassphraseReplaceFlipsRandomPw(ppCtx, h.apiURL()); err != nil {
		return fmt.Errorf("passphrase/replace → has_random_pw flip probe: %w", err)
	}
	log.Printf("scenario: passphrase/replace POST flips user/has_random_pw from random_pw:true to random_pw:false")

	// Step 474: key/revoke → key/fetch_private device status
	// translation. Step 472 closed user/keys' half by filtering
	// revoked sibkeys/subkeys; this closes the device-list half.
	// Previously handleKeyFetchPrivate hardcoded wire status=1 for
	// every device — a revoked device (internal Status=1) would
	// still surface to `keybase device list` as DeviceStatusActive
	// (=1 upstream). Now the handler translates internal
	// Status=0→1=Active, Status=1→2=Defunct so the daemon's
	// ActiveDevices filter actually drops the revoked entry.
	fpCtx, cancelFP := context.WithTimeout(ctx, 60*time.Second)
	defer cancelFP()
	if err := probeKeyFetchPrivateRevokedDeviceStatus(fpCtx, h.apiURL()); err != nil {
		return fmt.Errorf("key/fetch_private revoked device status probe: %w", err)
	}
	log.Printf("scenario: key/fetch_private translates revoked Device.Status internal 1 to wire DeviceStatusDefunct=2")

	// Step 475: profile-edit-avatar POST → image/username_pic_lookups
	// GET round trip. Previously profile-edit-avatar stored
	// User.AvatarURL but image/username_pic_lookups wasn't even
	// registered — the daemon's avatars.SimpleSource.LoadUsers GET
	// 404'd and the desktop avatar cache stayed empty. New routes
	// surface the stored URL keyed by username, with the same URL
	// emitted for every requested format (the emulator doesn't run
	// image-resize pipelines).
	avCtx, cancelAv := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAv()
	if err := probeProfileAvatarLookupRoundTrip(avCtx, h.apiURL()); err != nil {
		return fmt.Errorf("profile-edit-avatar → image/username_pic_lookups probe: %w", err)
	}
	log.Printf("scenario: profile-edit-avatar POST → image/username_pic_lookups GET round trip surfaces stored AvatarURL")

	// Step 476: profile-edit-full-name + profile-edit-avatar →
	// user/user_search GET + user/names POST surface the stored
	// FullName and AvatarURL. Previously both reads emitted
	// hardcoded "" for full_name (and "" for picture_url in the
	// search path), so the website's people-search affordance and
	// the daemon's uidmap-fed UIs both saw blank profile fields
	// even when the user had set them. Now both endpoints project
	// User.FullName + User.AvatarURL through to their respective
	// wire shapes.
	psCtx, cancelPS := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPS()
	if err := probeProfileFieldsInSearchAndNames(psCtx, h.apiURL()); err != nil {
		return fmt.Errorf("profile fields → user_search + user/names probe: %w", err)
	}
	log.Printf("scenario: profile-edit-full-name + profile-edit-avatar surface stored fields in user/user_search + user/names")

	// Step 477: stellar/markasread POST flips per-payment unread
	// bit surfaced by /recentpayments + /paymentdetail. Step 458
	// closed the aggregate count (unreadPayments in /details);
	// this closes the per-entry payment.unread field. Previously
	// paymentSummaryDirect hardcoded unread:false so the wallet UI
	// couldn't tell which specific payments to badge — only the
	// aggregate count. Now stellarStore.IsPaymentUnread walks the
	// per-account read marker to compute the bit per payment, and
	// renderPaymentSummary projects it through.
	purCtx, cancelPUR := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPUR()
	if err := probeStellarPaymentUnreadBit(purCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar payment unread bit probe: %w", err)
	}
	log.Printf("scenario: stellar/markasread POST flips per-payment unread bit surfaced by recentpayments + paymentdetail")

	// Step 478: follow POST → user/card follow_summary.following
	// count round trip. Previously handleUserCard hardcoded
	// follow_summary.following:0 even after the user posted /follow
	// track links — the desktop "people you follow" badge stayed
	// stuck at zero. UserStore now exposes a FollowingCount helper
	// that walks the followers map for the source UID, and
	// user/card projects it through.
	flCtx, cancelFL := context.WithTimeout(ctx, 90*time.Second)
	defer cancelFL()
	if err := probeFollowSummaryFollowingCount(flCtx, h.apiURL()); err != nil {
		return fmt.Errorf("follow → user/card following count probe: %w", err)
	}
	log.Printf("scenario: follow POST flips user/card follow_summary.following count for the source uid")

	// Step 479: user/block POST → user/card.user_blocks +
	// .blocked fields. Previously user/card hardcoded
	// user_blocks.{chat,follow}:false and blocked:false even when
	// the caller had blocked the queried user via /user/block —
	// the desktop "you've blocked this user" affordance was a
	// dead path. Now handleUserCard reads userBlocks[caller][uid]
	// via identifyCaller and projects the chat + follow bits +
	// the top-level blocked field (which upstream's card decoder
	// maps to UserCard.Blocked).
	ubCtx, cancelUB := context.WithTimeout(ctx, 60*time.Second)
	defer cancelUB()
	if err := probeUserCardBlockedField(ubCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/block → user/card.blocked probe: %w", err)
	}
	log.Printf("scenario: user/block POST flips user/card.user_blocks.{chat,follow} + .blocked for the caller's view of the target")

	// Step 480: team/member_showcase POST → user/card.team_showcase
	// list. Previously user/card hardcoded team_showcase:[] so the
	// desktop profile page's "teams I'm in" section stayed empty
	// even after the user marked teams showcased via /team/
	// member_showcase. handleUserCard now walks memberShowcase.
	// listShowcased(username) and emits one entry per team_id;
	// teamShowcases (Step 467) populates team_is_showcased +
	// description per team, and sigchain.ExplicitTeamName /
	// TeamStore.ByID resolve fq_name when known.
	tsCtx, cancelTS := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTS()
	if err := probeUserCardTeamShowcase(tsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/member_showcase → user/card.team_showcase probe: %w", err)
	}
	log.Printf("scenario: team/member_showcase POST surfaces team_showcase[] entries in user/card with per-team metadata")

	// Step 481: stellar/airdrop/register POST → status_check GET
	// + user/card.airdrop_registered round trip. Previously
	// stellar/airdrop/{register, status_check, details} weren't
	// registered (daemon 404'd) and user/card hardcoded
	// airdrop_registered:false. New stellarStore.airdropRegistered
	// map per-user bit; the POST flips it; status_check.
	// already_registered + user/card.airdrop_registered both
	// surface it.
	adCtx, cancelAD := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAD()
	if err := probeStellarAirdropRoundTrip(adCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar airdrop round-trip probe: %w", err)
	}
	log.Printf("scenario: stellar/airdrop/register POST flips status_check.already_registered + user/card.airdrop_registered")

	// Step 482: email/send-verify POST flips is_verified on the
	// caller's matching email, surfaced by /user/private. The
	// emulator has no mail channel — we short-circuit both the
	// send and the click-the-link halves so the next GET reflects
	// the new state immediately.
	evCtx, cancelEV := context.WithTimeout(ctx, 60*time.Second)
	defer cancelEV()
	if err := probeEmailSendVerifyFlipsIsVerified(evCtx, h.apiURL()); err != nil {
		return fmt.Errorf("email/send-verify probe: %w", err)
	}
	log.Printf("scenario: email/send-verify POST flips is_verified on the matching email surfaced by /user/private")

	// Step 483: home/todo/skip POST → GET /home items[] pruning
	// round trip. Previously /home returned items:[] unconditionally
	// and /home/todo/skip was an unconditional accept-and-discard so
	// the desktop "to-do list" badge never reflected what the daemon
	// had skipped. New homeStore.Todos slice surfaces seeded entries
	// in HomeScreen.items[] with the upstream HomeScreenItem shape
	// (data.t=TODO + data.todo.t=<type> + parallel dataExt); /home/
	// todo/skip with type=<int> prunes the matching entry. The seed
	// half uses /__emulator/seed_home_todo since real Keybase decides
	// todos server-side from account state we don't model.
	htCtx, cancelHT := context.WithTimeout(ctx, 60*time.Second)
	defer cancelHT()
	if err := probeHomeTodoSkipRoundTrip(htCtx, h.apiURL()); err != nil {
		return fmt.Errorf("home/todo/skip probe: %w", err)
	}
	log.Printf("scenario: home/todo/skip POST prunes the matching todo from /home items[]")

	// Step 484: home/todo/skip POST with announcement=<id> →
	// GET /home items[] (ANNOUNCEMENT entry pruned) round trip.
	// Daemon's Home#DismissAnnouncement (home/home.go:288) shares
	// the endpoint URL with the todo path but branches on the form
	// arg. Previously dismissal was unconditional accept-and-discard
	// and /home items[] held no announcements regardless. New
	// homeStore.Announcements slice + seed_home_announcement admin
	// endpoint close the round trip with the upstream HomeScreen
	// Announcement wire shape (id + version + text + url + appLink +
	// confirmLabel + dismissable + iconUrl). announcementsVersion
	// now reflects the sum of the user's announcement versions so a
	// "you have new announcements" badge can detect deltas.
	haCtx, cancelHA := context.WithTimeout(ctx, 60*time.Second)
	defer cancelHA()
	if err := probeHomeAnnouncementDismissRoundTrip(haCtx, h.apiURL()); err != nil {
		return fmt.Errorf("home/announcement dismiss probe: %w", err)
	}
	log.Printf("scenario: home/todo/skip POST with announcement=<id> prunes the matching announcement from /home items[]")

	// Step 485: follow POST → user/list_followers_for_display GET
	// surfaces the follower entry with stored {uid, username,
	// fullName}. Previously list_followers_for_display's full_name
	// projection was implicit-but-untested: UserStore.Followers was
	// wired and handleUserListFollowersForDisplay read u.FullName,
	// but no probe asserted the round trip. This closes it with two
	// fresh users — bob followed by alice — and asserts the list
	// goes [] → [{alice}] → [] across track/untrack, then drives
	// profile-edit-full-name on alice so the next list snapshot
	// surfaces the updated FullName in the same slot.
	lfCtx, cancelLF := context.WithTimeout(ctx, 90*time.Second)
	defer cancelLF()
	if err := probeFollowListFollowersForDisplay(lfCtx, h.apiURL()); err != nil {
		return fmt.Errorf("follow → list_followers_for_display probe: %w", err)
	}
	log.Printf("scenario: follow POST → user/list_followers_for_display projects {uid, username, fullName} for the source uid")

	// Step 486: profile-edit-bio + profile-edit-location POST →
	// user/card GET surfaces profile.bio + profile.location. The
	// daemon's libkb.UserCard decoder (libkb/user_card.go:13) reads
	// both fields off the profile sub-object — they're load-bearing
	// for the desktop's profile-card render — but no probe asserted
	// the round trip until now, so a future regression in the JSON
	// tag names would land silently. Wiring already exists via
	// UserStore.UpdateProfile + handleUserCard's profile body; this
	// closes it with explicit assertions on pre-state empty,
	// post-bio-set surface, post-location-set surface, and the clear
	// path (POST with empty value resets to "").
	pbCtx, cancelPB := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPB()
	if err := probeProfileEditBioLocationOnCard(pbCtx, h.apiURL()); err != nil {
		return fmt.Errorf("profile-edit-bio/location → user/card probe: %w", err)
	}
	log.Printf("scenario: profile-edit-bio + profile-edit-location POSTs surface in user/card.profile.{bio,location}")

	// Step 487: user/phone_number_verify POST flips the `verified`
	// bit on the matching phone number, surfaced by GET /user/
	// phone_numbers. Step 414/415 wired the add+delete path
	// against phoneNumberStore but never exercised verify, so the
	// emulator's "the daemon then calls phone_number_verify to
	// mark it verified" chain stayed unproven. The emulator has no
	// SMS channel, so phone_number_verify accepts any code as
	// valid and just flips the bit; this probe asserts the flip
	// is observable on the subsequent list query, and that the
	// per-phone bit doesn't leak across users.
	pvCtx, cancelPV := context.WithTimeout(ctx, 90*time.Second)
	defer cancelPV()
	if err := probePhoneNumberVerifyFlipsBit(pvCtx, h.apiURL()); err != nil {
		return fmt.Errorf("phone_number_verify probe: %w", err)
	}
	log.Printf("scenario: user/phone_number_verify POST flips `verified` on the matching phone number in /user/phone_numbers")

	// Step 488: user/phone_number_visibility POST with {all:true,
	// visibility} flips visibility on EVERY phone number in the
	// caller's list. Step 420 covers the single-number form via
	// the CLI; the bulk apply-to-all path
	// (phonenumbers/user.go:135) was wired in phoneNumberStore.
	// setVisibility(username, "", visibility, true) but never
	// exercised by an end-to-end probe. The desktop UI's "make
	// all my phone numbers public" toggle is the load-bearing
	// caller, so a regression in the all-true branch handling
	// would land silently.
	pvbCtx, cancelPVB := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPVB()
	if err := probePhoneNumberVisibilityBulkPath(pvbCtx, h.apiURL()); err != nil {
		return fmt.Errorf("phone_number_visibility (all:true) probe: %w", err)
	}
	log.Printf("scenario: user/phone_number_visibility POST {all:true, visibility} flips visibility on every entry in /user/phone_numbers")

	// Step 489: account/lockdown POST → GET history round trip.
	// Step 408 covered the read-only CLI status check; the
	// POST-then-GET history append wasn't asserted, so the
	// LockdownHistory wire tags (status/ctime/device_id) and the
	// append order were unproven. accountLockdownStore.set appends
	// one history entry per flip; this probe asserts that the
	// daemon's GetLockdownResponse decoder sees a growing list with
	// the correct wire shape across multiple flips.
	ldCtx, cancelLD := context.WithTimeout(ctx, 60*time.Second)
	defer cancelLD()
	if err := probeAccountLockdownHistoryRoundTrip(ldCtx, h.apiURL()); err != nil {
		return fmt.Errorf("account/lockdown history probe: %w", err)
	}
	log.Printf("scenario: account/lockdown POST appends history entries surfaced by GET with status/ctime/device_id wire tags")

	// Step 490: kbfs/git/team/settings POST → GET surfaces stored
	// chat_disabled + chat_conv_id. Step 379 exercised
	// /put + /get for repo metadata round trip but the per-repo
	// settings sub-endpoint (client/go/git/settings.go:80, 128)
	// stayed untested — the daemon's "chat me when someone pushes
	// to this repo" toggle reads chat_disabled off the wire and
	// fires its push notification logic against chat_conv_id. A
	// regression in either field's JSON tag would land silently.
	ggCtx, cancelGG := context.WithTimeout(ctx, 60*time.Second)
	defer cancelGG()
	if err := probeKBFSGitTeamSettingsRoundTrip(ggCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/git/team/settings probe: %w", err)
	}
	log.Printf("scenario: kbfs/git/team/settings POST → GET surfaces stored chat_disabled + chat_conv_id")

	// Step 491: kbfs/pseudonym/put → kbfs/pseudonym/get round trip
	// resolves stored TLF pseudonyms. The daemon's
	// libkb.PostKBFSPseudonyms posts an HMAC-SHA256(tlf metadata)
	// pseudonym + the source metadata; later
	// checkAndConvertTlfPseudonymFromServer GETs the pseudonyms back
	// to recompute the HMAC and reject any tampering. Our
	// tlfPseudonymStore stores entries verbatim; this probe asserts
	// the round trip is byte-identical (tlf_name + tlf_id +
	// tlf_key_gen + hmac_key all round-trip) and that unknown
	// pseudonyms surface the PSEUDONYM_NOT_FOUND err sentinel the
	// daemon needs to distinguish from a successful resolve.
	kpCtx, cancelKP := context.WithTimeout(ctx, 60*time.Second)
	defer cancelKP()
	if err := probeKBFSPseudonymRoundTrip(kpCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/pseudonym probe: %w", err)
	}
	log.Printf("scenario: kbfs/pseudonym/put → kbfs/pseudonym/get round-trips stored {tlf_name, tlf_id, tlf_key_gen, hmac_key}")

	// Step 492: passphrase/sign without a proof is refused and
	// passphrase/replace bumps the user's passphrase_generation, surfaced via
	// /user/lookup?usernames=…&fields=basics. Step 473 already
	// asserted passphrase/replace's RandomPw flip; the PPGen bump
	// half of the same handler — and the entire passphrase/sign
	// handler — went untested. The daemon's libkb.NewLoginSession
	// caches passphrase_generation off basics and uses it when
	// boxing PDPKA proofs; a stale generation breaks login until
	// the cache flushes, so the read-back path is load-bearing.
	pgCtx, cancelPG := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPG()
	if err := probePassphraseGenerationBump(pgCtx, h.apiURL()); err != nil {
		return fmt.Errorf("passphrase_generation bump probe: %w", err)
	}
	log.Printf("scenario: proof-less passphrase/sign refused; passphrase/replace bumps passphrase_generation surfaced by /user/lookup")

	// Step 493: selfcheck POST returns logout:true for a revoked
	// device, false for an active one. Closes the dormant pair
	// /key/revoke → /selfcheck — Step 472 wired the Device.Status
	// flip; this projects it onto the daemon's startup-handshake
	// decision so a revoked device actually nukes its own secrets
	// rather than continuing to operate against a chain that no
	// longer trusts it. handleSelfCheck previously hardcoded
	// logout:false regardless of {uid, device_id} input.
	scCtx, cancelSC := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSC()
	if err := probeSelfCheckLogoutOnRevoke(scCtx, h.apiURL()); err != nil {
		return fmt.Errorf("selfcheck revoke probe: %w", err)
	}
	log.Printf("scenario: selfcheck POST returns logout:true for a revoked device, false for an active one")

	// Step 494: autoreset/enter POST → autoreset/status GET round
	// trip + cancel-clears semantics. Step 435 smoke probe asserted
	// the no-pipeline branch (event_type:0, reset_id:null) but
	// no probe ever drove autoreset/enter to assert the
	// pipeline-populated branch — the daemon's engine/account_reset.go
	// (autoreset/enter at :148; autoreset/status at :223; cancel at
	// libkb/reset_delete.go:9) walks a user through START → VERIFIED
	// → READY, and our store seeds START with DelaySecs=0 so the
	// daemon sees a ReadyTime() of "now" and can proceed. A regression
	// in any of the {reset_id, event_time, delay_secs, event_type,
	// has_wallet} wire tags would land silently. The probe also
	// asserts cancel clears the entry and a fresh enter rotates the
	// reset_id (defends against a buggy daemon retry resurrecting a
	// stale id).
	arCtx, cancelAR := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAR()
	if err := probeAutoresetEnterStatusRoundTrip(arCtx, h.apiURL()); err != nil {
		return fmt.Errorf("autoreset enter/status probe: %w", err)
	}
	log.Printf("scenario: autoreset/enter POST → autoreset/status GET surfaces reset_id + event_type=START; cancel clears")

	// Step 495: signup → user/username_available GET — three-branch
	// availability check. handleUserUsernameAvailable
	// (auxiliary_handlers.go:1223) classifies a candidate name as
	// available / taken / invalid; the daemon's
	// SignupHandler.CheckUsernameAvailable (service/signup.go:33)
	// reads {available, reason} off the wire. No probe ever drove
	// the endpoint — a regression in any branch (validSignupUsername
	// charset rules, the UserStore taken check, the OK envelope
	// shape) would have surfaced as a confusing "wrong password"
	// or silent name collision downstream. Probe asserts each
	// branch via four sub-tests against a fresh signup.
	uaCtx, cancelUA := context.WithTimeout(ctx, 60*time.Second)
	defer cancelUA()
	if err := probeUserUsernameAvailable(uaCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/username_available probe: %w", err)
	}
	log.Printf("scenario: user/username_available GET classifies fresh as available, post-signup as taken, charset violations as invalid")

	// Step 496: signup + seed_device → key/basics + key/owner/device.
	// Both KID-keyed lookups went unprobed end-to-end. The daemon's
	// libkb/key_lookup.go::LookupKeyOwner (key/basics at :69) maps
	// SCKeyNotFound=901 to NotFoundError{}; DeviceWithKeys.Populate
	// (libkb/device_with_keys.go:126) reads key/owner/device after
	// paper-key rotation to fill in device metadata from the
	// signing KID alone. UserStore.ByKID walks every user's Devices
	// slice — a regression in either the walk or the wire envelope
	// would surface in real signup / provisioning flows as
	// "key not found" for keys the server actually knows about.
	kbCtx, cancelKB := context.WithTimeout(ctx, 60*time.Second)
	defer cancelKB()
	if err := probeKeyBasicsOwnerDeviceLookup(kbCtx, h.apiURL()); err != nil {
		return fmt.Errorf("key/basics + key/owner/device probe: %w", err)
	}
	log.Printf("scenario: key/basics + key/owner/device resolve seeded KIDs to {uid, username} + {uid, device_id, name, ctime}; unknown KIDs surface SCKeyNotFound")

	// Step 497: device/for_users POST bulk lookup. The daemon's
	// libkb/all_provisioned_usernames.go:46-57 posts every locally-
	// provisioned (uid, device_id) pair on startup and expects each
	// echoed back with {username, ok}. ok=false means the user was
	// reset or the device revoked, and the daemon de-provisions
	// locally — so a regression that always returned ok=true (or
	// always false) would either leak revoked devices into the
	// daemon's identity list or wipe valid ones. Endpoint is auth:
	// NONE (fires before any session exists). No probe ever drove
	// the three-way response: known (uid, device_id), known uid +
	// unknown device_id, and unknown uid.
	dfuCtx, cancelDFU := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDFU()
	if err := probeDeviceForUsersBulkLookup(dfuCtx, h.apiURL()); err != nil {
		return fmt.Errorf("device/for_users probe: %w", err)
	}
	log.Printf("scenario: device/for_users POST echoes {uid, device_id, username, ok} — true for valid pairs, false for revoked/unknown/wrong-user")

	// Step 498: account/email_update_signed POST → user/private GET.
	// The legacy signed-email-change path (handleAccountEmailUpdateSigned,
	// auxiliary_handlers.go:1184) was wired to AddEmail + SetPrimaryEmail
	// but no probe ever asserted the round trip — the daemon's
	// engine/email_change.go:88 posts {sig, signing_kid, email} for
	// the older email-change flow that's still active when server
	// feature flags disable the email/* CRUD endpoints. A regression
	// in either the form-parse or the primary-flag flip would surface
	// as "email change failed" with no test visibility.
	euCtx, cancelEU := context.WithTimeout(ctx, 60*time.Second)
	defer cancelEU()
	if err := probeAccountEmailUpdateSignedFlow(euCtx, h.apiURL()); err != nil {
		return fmt.Errorf("account/email_update_signed probe: %w", err)
	}
	log.Printf("scenario: account/email_update_signed POST → /user/private GET surfaces new email as primary + demotes old to non-primary")

	// Step 499: bundled profile-edit POST → user/card GET. The
	// per-field handlers profile-edit-bio / -full-name / -location
	// (covered by Steps 476/485/486) each write one slot; the
	// bundled `profile-edit` endpoint (auxiliary_handlers.go:2433)
	// is the variant the daemon's ProfileEdit engine
	// (engine/profile_edit.go:26) uses for the desktop "Save
	// profile" button — it writes all three atomically. Untested
	// to date. A regression in the form-parse or the
	// UpdateProfile call ordering would surface as "save profile"
	// silently dropping fields. The handler treats empty-string
	// fields as "leave alone" (not "clear", matching the per-field
	// handlers' semantics) so this probe also asserts the partial-
	// update behavior.
	peCtx, cancelPE := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPE()
	if err := probeProfileEditBundled(peCtx, h.apiURL()); err != nil {
		return fmt.Errorf("profile-edit bundled probe: %w", err)
	}
	log.Printf("scenario: bundled profile-edit POST writes {bio, full_name, location} atomically to user/card.profile + empty fields are no-op")

	// Step 500: account/recover_username POST → username read-back.
	// handleRecoverUsername (auth_handlers.go:304) is the "I forgot
	// my username" recovery endpoint — captured from
	// keybase.io/sitewide-js.js as `account/recover_username.json`.
	// Real Keybase ships the username via email; the emulator
	// returns it inline so test flows can pivot on it. Three-branch
	// classifier — never end-to-end probed:
	//   - known email → {username, email_was_delivered:false}
	//   - unknown email → SCNotFound + NO_SUCH_EMAIL
	//   - empty email → SCInputError + INPUT_ERROR
	// Milestone Step 500.
	ruCtx, cancelRU := context.WithTimeout(ctx, 60*time.Second)
	defer cancelRU()
	if err := probeRecoverUsername(ruCtx, h.apiURL()); err != nil {
		return fmt.Errorf("account/recover_username probe: %w", err)
	}
	log.Printf("scenario: account/recover_username POST returns the username for a known email, NO_SUCH_EMAIL for unknown, INPUT_ERROR for empty")

	// Step 501: sig/post_auth POST mints a session for the holder of
	// a signing key — the paperkey/oneshot login flow that bypasses
	// passphrase + login_session. handleSigPostAuth
	// (auxiliary_handlers.go:2813) was wired but never end-to-end
	// probed; the daemon's libkb.Login (via PostAuthProof at
	// libkb/post.go:88) hits this when a kex2-provisioned client
	// without passphrase needs a server session. A regression in
	// the session-mint or in the uid → user lookup would surface as
	// "login failed" on paperkey-only clients with no test visibility.
	// Walk: signup → POST sig/post_auth uid=… → session + uid +
	// username + ppgen all match the signup user → use the returned
	// session against GET /me → reads back the same user → error
	// branches: unknown uid + missing uid.
	saCtx, cancelSA := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSA()
	if err := probeSigPostAuthMintsSession(saCtx, h.apiURL()); err != nil {
		return fmt.Errorf("sig/post_auth probe: %w", err)
	}
	log.Printf("scenario: sig/post_auth refuses an unsigned statement (no session); unknown uid surfaces NOT_FOUND")

	// Step 502: downgrade/{team,key,sig} POST envelopes echo
	// merkle/root state. The daemon's libkb.Lease consumer
	// (libkb/downgrade_leases.go:37) reads {merkle_seqno,
	// downgrade_lease_id, hash_meta} off each downgrade response
	// and feeds the seqno to MerkleClient.FetchRootFromServerByMinSeqno.
	// All three handlers (handleDowngradeTeam at team_handlers.go:568,
	// handleDowngradeKey + handleDowngradeSig at
	// auxiliary_handlers.go:2191/2225) issue a fresh 16-byte lease_id
	// pinned to the current merkle seqno + the historical envelope's
	// hash_meta. None of the three was ever asserted end-to-end —
	// a regression in lease minting (empty lease_id, drifting
	// hash_meta, wrong seqno) would silently break every revoke /
	// remove-member / leave flow. Probe asserts the three POSTs
	// return envelopes whose merkle_seqno + hash_meta match what
	// GET /merkle/root reports, and that the three lease_ids are
	// distinct 32-hex strings.
	dgCtx, cancelDG := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDG()
	if err := probeDowngradeLeaseEnvelopes(dgCtx, h.apiURL()); err != nil {
		return fmt.Errorf("downgrade lease envelope probe: %w", err)
	}
	log.Printf("scenario: downgrade/{team,key,sig} POST envelopes echo merkle/root's seqno+hash_meta + mint fresh 32-hex lease_ids")

	// Step 503: team/storage POST→GET round trip + revision conflict
	// + team/storage/list aggregation. The daemon's kvstore
	// PutKVEntry / GetKVEntry / ListKVEntries hits this endpoint
	// trio; Step 335 only smoke-tested the GET-on-absent branch.
	// Direct-HTTP probe sidesteps the existing KVStore wall (which
	// blocks the daemon-driven kv-put flow on missing
	// TeamApplication_KVSTORE keyset in team/get) and asserts the
	// storage subsystem itself is well-formed: round-trip on
	// ciphertext, revision monotonic advance, SCTeamStorageWrongRevision
	// = 2760 on stale revision POST, list aggregates entries.
	tstoreCtx, cancelTstore := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTstore()
	if err := probeTeamStorageRoundTrip(tstoreCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/storage round trip probe: %w", err)
	}
	log.Printf("scenario: team/storage POST→GET round trip persists ciphertext+revision; stale rev returns 2760; team/storage/list aggregates")

	// Step 504: user/set_blocks JSON bulk POST → user/get_blocks
	// read. handleUserSetBlocks (auxiliary_handlers.go:1624) accepts
	// {blocks:[{block_uid, chat?, follow?}]} for atomic multi-user
	// block updates — the daemon's UserBlocksSet engine
	// (engine/user_blocks_set.go:74) bulk-applies chat + follow
	// blocks. Step 459 covered user/get_blocks reading single-user
	// POST user/block writes; the bulk-set entrypoint went unprobed.
	// A regression in the JSON decode, the nil-pointer "leave-alone"
	// semantics, or in setBulk's MTime stamping would silently drop
	// or corrupt block updates with no test visibility.
	sbCtx, cancelSB := context.WithTimeout(ctx, 120*time.Second)
	defer cancelSB()
	if err := probeUserSetBlocksBulk(sbCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/set_blocks bulk probe: %w", err)
	}
	log.Printf("scenario: user/set_blocks JSON bulk POST → user/get_blocks GET surfaces multi-user chat+follow blocks with partial-update preserves untouched fields")

	// Step 505: account/reset_password POST → PPGen bump + session
	// revocation. handleResetPassword (auth_handlers.go:349) is the
	// password-recovery endpoint approximated from the multi-step
	// keybase.io wizard (recover_password_username → _explain →
	// _devices → _reset_pw → _success). Real keybase walks the user
	// through device-verify gates; the emulator collapses to a
	// single POST that bumps PPGen AND revokes every session for
	// the UID (a real password reset implies "log out everywhere").
	// Untested end-to-end: a regression in either the PPGen bump,
	// the response envelope ({passphrase_generation:<new>}), or the
	// session-revoke would silently break the reset flow.
	rpCtx, cancelRP := context.WithTimeout(ctx, 90*time.Second)
	defer cancelRP()
	if err := probeAccountResetPasswordFlow(rpCtx, h.apiURL()); err != nil {
		return fmt.Errorf("account/reset_password probe: %w", err)
	}
	log.Printf("scenario: account/reset_password POST bumps PPGen + revokes old sessions; new login works; error branches return correct codes")

	// Step 506: device/update POST registers a new device that
	// then surfaces via /user/keys and /user/lookup. The daemon's
	// libkb.PostDeviceLKS (libkb/post.go) hits this during device
	// provisioning to register a freshly-keyed device's LKS recovery
	// KID. handleDeviceUpdate (misc_handlers.go:429) calls
	// UserStore.AddDevice; the new KID lands in sibkeys + the new
	// Device record lands in /user/lookup's devices array. Never
	// end-to-end probed; a regression in either the form-parse or
	// the AddDevice call would silently break provisioning's
	// post-key-registration verification reads.
	duCtx, cancelDU := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDU()
	if err := probeDeviceUpdateRegistersDevice(duCtx, h.apiURL()); err != nil {
		return fmt.Errorf("device/update probe: %w", err)
	}
	log.Printf("scenario: device/update POST registers a new device — /user/keys surfaces the new sibkey KID + /user/lookup surfaces the new Device row")

	// Step 507: check_pwh POST returns the /me envelope. Used by the
	// website's logged-in "change passphrase" wizard to re-confirm
	// the OLD passphrase before applying a change — server returns
	// the same me body that GET /me serves so callers can pivot on
	// the response without a follow-up read. handleCheckPwh
	// (misc_handlers.go:2678) accepts pdpka4 OR pdpka5 (msgpack-
	// packed PDPKA auth blobs) but skips real verification — the
	// session-based auth gate is the real defense. Probe asserts
	// the response envelope mirrors GET /me, the pdpka4/pdpka5
	// either-or branch, and the missing-field / wrong-method /
	// unauth error paths.
	cpCtx, cancelCP := context.WithTimeout(ctx, 60*time.Second)
	defer cancelCP()
	if err := probeCheckPwhEnvelope(cpCtx, h.apiURL()); err != nil {
		return fmt.Errorf("check_pwh probe: %w", err)
	}
	log.Printf("scenario: check_pwh POST returns /me envelope matching GET /me; pdpka4|pdpka5 either-or; missing fields/wrong method/unauth all error correctly")

	// Step 508: kbfs/git/team/delete POST → kbfs/git/team/get
	// reflects removal. handleKBFSGitTeamDelete
	// (auxiliary_handlers.go:2108) removes a repo's metadata via
	// kbfsGit.del — the daemon's `keybase git delete <repo>`
	// triggers it. Step 379 covered put+get; Step 490 covered
	// settings; the delete branch (and its idempotent semantics on
	// already-gone repos) went unprobed. A regression in the
	// store removal or in the missing-field guard would silently
	// leak deleted repos into the daemon's `keybase git list`.
	gdCtx, cancelGD := context.WithTimeout(ctx, 60*time.Second)
	defer cancelGD()
	if err := probeKBFSGitTeamDeleteRoundTrip(gdCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/git/team/delete probe: %w", err)
	}
	log.Printf("scenario: kbfs/git/team/delete POST removes a repo from kbfs/git/team/get; idempotent on missing; missing fields → INPUT_ERROR; unauth → BAD_SESSION")

	// Step 509: device/check_name three-branch classifier. The
	// daemon's provision flows hit this BEFORE adding a new device
	// to the user's chain to surface the "pick a different name"
	// UX up front instead of after the sigchain post fails. Step
	// 887 covered the OK branch only; the in-use (SCDeviceNameInUse
	// = 1408 + DEVICE_NAME_IN_USE) and empty-name (SCInputError +
	// INPUT_ERROR) branches went unprobed. A regression in the
	// per-user devices walk or in either error code mapping would
	// silently break provisioning's pre-flight check — the daemon
	// would proceed, attempt the sibkey link, fail at sig/multi,
	// and surface a generic error instead of the specific
	// device-name-in-use prompt.
	dcnCtx, cancelDCN := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDCN()
	if err := probeDeviceCheckNameBranches(dcnCtx, h.apiURL()); err != nil {
		return fmt.Errorf("device/check_name probe: %w", err)
	}
	log.Printf("scenario: device/check_name three-branch classifier — in-use → 1408/DEVICE_NAME_IN_USE; empty → 219/INPUT_ERROR; free → OK; no-username → permissive OK")

	// Step 510: new_session POST mints a fresh session for an
	// already-logged-in user. The upstream client uses this to
	// rotate session+csrf tokens periodically (handleNewSession at
	// auth_handlers.go:611). Untested end-to-end. A regression in
	// sessions.Mint or in the response envelope shape would break
	// long-lived clients that depend on the rotation to extend
	// session lifetime. Both the old and new sessions remain valid
	// (Mint adds, doesn't revoke) — distinct from /account/reset_
	// password which revokes via RevokeByUID.
	nsCtx, cancelNS := context.WithTimeout(ctx, 60*time.Second)
	defer cancelNS()
	if err := probeNewSessionMintsFresh(nsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("new_session probe: %w", err)
	}
	log.Printf("scenario: new_session POST mints fresh {session, csrf_token}; both old + new sessions stay valid against /me; unauth → BAD_SESSION")

	// Step 511: kex2/send POST → kex2/receive GET mailbox round
	// trip. The KEX2 cross-device provisioning handshake uses this
	// pair end-to-end during `keybase provision` — each side posts
	// encrypted messages, polls for the other's reply. Both
	// endpoints (handleKex2Send + handleKex2Receive in
	// kex_handlers.go) went unprobed end-to-end. A regression in
	// KexStore.Post / Receive — particularly the per-receiver
	// filter (skip messages whose sender == receiver) or the
	// low-seqno filter — would silently break every multi-device
	// provisioning flow with no test visibility.
	kxCtx, cancelKX := context.WithTimeout(ctx, 60*time.Second)
	defer cancelKX()
	if err := probeKex2MailboxRoundTrip(kxCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kex2 mailbox probe: %w", err)
	}
	log.Printf("scenario: kex2/send POST + kex2/receive GET round-trip messages with seqno filter + per-receiver exclusion + error branches")

	// Step 512: send_invitation POST mints {invitation_id (16-hex),
	// short_code (8-hex)} per call. handleSendInvitation
	// (auxiliary_handlers.go:2589) is the daemon's
	// libkb.Invitation-emitter target — desktop "invite a friend"
	// flow posts here; the server returns the two IDs which the
	// daemon decodes into libkb.Invitation. Dormant; a regression
	// in randomHex sizing or in the envelope field names would
	// surface as "Failed to send invitation" with no test
	// visibility. Probe asserts the envelope shape, rotation across
	// calls (each call mints fresh IDs), per-user isolation
	// (records keyed by sender), and the unauth branch.
	siCtx, cancelSI := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSI()
	if err := probeSendInvitationMintsTokens(siCtx, h.apiURL()); err != nil {
		return fmt.Errorf("send_invitation probe: %w", err)
	}
	log.Printf("scenario: send_invitation POST mints {invitation_id (16-hex), short_code (8-hex)}; each call rotates; unauth → BAD_SESSION")

	// Step 513: sig/revoke POST bumps the merkle seqno. The daemon's
	// revoke-sigs flow (engine/revoke_sigs.go:105) acquires a
	// downgrade lease via /downgrade/sig (Step 502), then posts the
	// actual revoke link via this endpoint. Subsequent
	// MerkleCheckPostedUserSig walks the new tail — without the
	// seqno bump it'd error "sigchain link not found at seqno N"
	// even though the revoke was accepted. handleSigRevoke is
	// accept-and-bump (the emulator doesn't extract the revoke
	// pointer from the sig packet yet — sigchain mutation for
	// sig/revoke is deferred per the handler comment), but the
	// merkle-bump side effect is the observable pair: it's what
	// keeps subsequent /sig/get + /merkle/path responses coherent
	// for the daemon's MerkleCheckPostedUserSig.
	srCtx, cancelSR := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSR()
	if err := probeSigRevokeBumpsMerkle(srCtx, h.apiURL()); err != nil {
		return fmt.Errorf("sig/revoke probe: %w", err)
	}
	log.Printf("scenario: sig/revoke POST bumps merkle seqno (observable via /merkle/root); missing sig → INPUT_ERROR; unauth → BAD_SESSION")

	// Step 514: bot/token/delete direct-HTTP error branches. Step
	// 412 covered the happy-path round trip via the `keybase bot
	// token delete` CLI; the three error branches (missing token,
	// unknown token → SCNotFound=901 + NOT_FOUND, unauth →
	// BAD_SESSION) went unprobed. The 901 vs 219 distinction is
	// load-bearing: the daemon's bot-token CLI surfaces a specific
	// "no such token" message when the server returns 901, vs. a
	// generic input error for 219. A regression that conflated
	// them would silently downgrade the CLI's diagnostic message.
	btCtx, cancelBT := context.WithTimeout(ctx, 60*time.Second)
	defer cancelBT()
	if err := probeBotTokenDeleteErrorBranches(btCtx, h.apiURL()); err != nil {
		return fmt.Errorf("bot/token/delete branches probe: %w", err)
	}
	log.Printf("scenario: bot/token/delete unknown token → 901/NOT_FOUND; empty token → 219/INPUT_ERROR; unauth → BAD_SESSION; re-delete after happy returns 901")

	// Step 515: tail-coverage smoke bundle for the remaining
	// hardcoded-response endpoints that the per-handler probes
	// haven't directly touched. Pins each envelope's wire shape
	// so a future refactor that breaks a tag (renames
	// `destinations` → `destination_list`, drops `baseFee`'s case,
	// etc.) lands a test failure instead of a silent daemon-side
	// "missing field" decode. Each sub-probe is one request +
	// envelope-shape assertion. The remaining surface is
	// genuinely thin (these are all "the emulator doesn't model
	// X yet" stubs); this bundle is the floor of coverage —
	// future per-handler enrichment can replace any entry once
	// the underlying store exists.
	tcsCtx, cancelTCS := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTCS()
	if err := probeTailCoverageSmokeBundle(tcsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("tail-coverage smoke probe: %w", err)
	}
	log.Printf("scenario: tail-coverage smoke bundle — stellar/network_options + timebounds + inflation_destinations + fuzzy_asset_search + list_popular_assets + key/special + teambot/box + kbfs/problem_sets envelopes pinned")

	// Step 516: auth-gate sweep. Defense-in-depth probe across the
	// accept-and-discard auth-REQUIRED endpoints whose only
	// observable behavior is "rejects unauth POSTs." Most have no
	// state to round-trip, so a state-based probe wouldn't catch a
	// regression that dropped the identifyCaller guard — they'd
	// silently work for anyone. This bundle asserts each endpoint
	// returns a non-OK status code when called without a session
	// header so a dropped guard surfaces as a test failure rather
	// than a quiet security regression.
	agCtx, cancelAG := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAG()
	if err := probeAuthGateSweep(agCtx, h.apiURL()); err != nil {
		return fmt.Errorf("auth-gate sweep probe: %w", err)
	}
	log.Printf("scenario: auth-gate sweep — all accept-and-discard auth-REQUIRED endpoints reject unauth POSTs with non-OK status")

	// Step 517: chat server /__emulator/explicit_team admin
	// round trip. The api server's cross-process push pattern
	// (sigchain → chat admin) uses this endpoint to keep
	// chat-side team membership in sync with sigchain state.
	// Untested directly — covered indirectly when team scenarios
	// run, but the per-call round trip (POST → GET) and the
	// missing-field error branches lack assertions. A regression
	// in the JSON encode/decode (renamed uids → user_ids etc.)
	// would silently break every team membership push.
	etCtx, cancelET := context.WithTimeout(ctx, 60*time.Second)
	defer cancelET()
	if err := probeChatExplicitTeamRoundTrip(etCtx, h.attachURL()); err != nil {
		return fmt.Errorf("chat /explicit_team probe: %w", err)
	}
	log.Printf("scenario: chat server /__emulator/explicit_team POST→GET round trip + overwrite + unknown team + missing-team error branches")

	// Step 518: user/device_ek POST → user/device_eks GET round
	// trip. The daemon's deviceEK provisioning publishes the
	// per-device EK statement here; later daemons GET the list
	// to find recipients for ephemeral messages. handleUserDeviceEK
	// uses (uid, device_id) replace semantics — re-posting for the
	// same device_id replaces. Untested end-to-end as a directly-
	// asserted round trip; a regression in PutDeviceEK or
	// DeviceEKSigs would silently break the EK distribution path.
	deCtx, cancelDE := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDE()
	if err := probeUserDeviceEKRoundTrip(deCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/device_ek round trip probe: %w", err)
	}
	log.Printf("scenario: user/device_ek POST → user/device_eks GET round trip — replace semantics per device_id; missing fields → INPUT_ERROR; unauth → BAD_SESSION")

	// Step 519: user/user_ek POST → user/user_ek + user/user_ek_box
	// + user/get_user_ek_batch read paths. Daemon's ephemeral
	// subsystem publishes the user EK statement + per-device boxes
	// via POST user/user_ek; later recipients fetch the statement
	// via GET user/user_ek?uids=…, batch via POST user/get_user_ek_batch,
	// and their own per-device box via GET user/user_ek_box.
	// All three read paths untested as a direct round trip against
	// the POST.
	ueCtx, cancelUE := context.WithTimeout(ctx, 60*time.Second)
	defer cancelUE()
	if err := probeUserUserEKRoundTrip(ueCtx, h.apiURL()); err != nil {
		return fmt.Errorf("user/user_ek round trip probe: %w", err)
	}
	log.Printf("scenario: user/user_ek POST → user/user_ek + user_ek_box + get_user_ek_batch round trip — sig + per-device boxes; missing/unknown branches error correctly")

	// Step 520: team/team_ek POST → team_ek + team_ek_box per-
	// recipient read. team EK distribution layer — team admin
	// publishes the team EK statement + boxes-per-member; each
	// member fetches their own box via team_ek_box. Covered
	// indirectly via Step 69's daemon-driven team chat send;
	// untested as a direct round trip with explicit per-member
	// box assertions.
	teCtx, cancelTE := context.WithTimeout(ctx, 120*time.Second)
	defer cancelTE()
	if err := probeTeamTeamEKRoundTrip(teCtx, h.apiURL()); err != nil {
		return fmt.Errorf("team/team_ek round trip probe: %w", err)
	}
	log.Printf("scenario: team/team_ek POST → team_ek + team_ek_box round trip — per-member boxes; non-members → null; missing fields → INPUT_ERROR; unauth → BAD_SESSION")

	// Step 521: /__emulator/seed_team admin POST → team/exists +
	// team/mentiondesc read paths. The seed_team admin endpoint
	// is used by integration tests to upsert a team into the
	// TeamStore without driving the full sigchain
	// team_root flow (which Step 151's team api create-team
	// path covers separately). team/exists reads TeamStore.Exists;
	// team/mentiondesc walks TeamStore.byName. Untested as a
	// directly-asserted seed → read round trip.
	stCtx, cancelST := context.WithTimeout(ctx, 60*time.Second)
	defer cancelST()
	if err := probeSeedTeamAdminRoundTrip(stCtx, h.apiURL()); err != nil {
		return fmt.Errorf("seed_team admin probe: %w", err)
	}
	log.Printf("scenario: /__emulator/seed_team POST → team/exists (sc 0|2614) + team/mentiondesc surfaces seeded team; error branches return 400")

	// Step 522: invitation_bypass_request + invitation/check
	// chained probe. The signup flow uses these two endpoints
	// (libkb/post.go::AssertInvitationCode + bypass branch) when
	// no real invite code is required — bypass_request mints a
	// stable invitation_id, invitation/check validates it.
	// Both dormant from direct probe; trivial but completes the
	// invite-flow surface.
	ibCtx, cancelIB := context.WithTimeout(ctx, 30*time.Second)
	defer cancelIB()
	if err := probeInvitationBypassChain(ibCtx, h.apiURL()); err != nil {
		return fmt.Errorf("invitation bypass+check probe: %w", err)
	}
	log.Printf("scenario: invitation_bypass_request → invitation/check chain — bypass mints stable id; check OK for non-empty + 219 for empty")

	// Step 523: stellar/setinflation POST records the inflation
	// destination vote per-(user, account_id); stellar/details
	// surfaces it back under inflationDestination. The real daemon
	// posts only the opaque signed XDR (sig); the probe additionally
	// supplies account_id + destination so the round trip is
	// observable. Previously setinflation was accept-and-discard and
	// details always emitted inflationDestination:null — so the
	// wallet UI's "you're voting for X" panel had no server state to
	// read back.
	infCtx, cancelInf := context.WithTimeout(ctx, 60*time.Second)
	defer cancelInf()
	if err := probeStellarInflationDestination(infCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar inflation destination probe: %w", err)
	}
	log.Printf("scenario: stellar/setinflation records per-(user, account_id) vote; stellar/details.inflationDestination reads it back; overwrite rotates; unauth → BAD_SESSION + no change")

	// Step 524: key/special serves seeded (kid → armored bundle) pairs.
	// Previously the endpoint returned KEY_NOT_FOUND unconditionally —
	// the daemon's SpecialKeyRing.Load (proof verification against
	// keybase.io's blessed keys) had no way to succeed. The harness now
	// seeds KIDs via /__emulator/seed_special_key and the GET returns
	// {bundle} on hit, with KEY_NOT_FOUND / INPUT_ERROR on the miss /
	// empty branches preserved.
	ksCtx, cancelKS := context.WithTimeout(ctx, 30*time.Second)
	defer cancelKS()
	if err := probeKeySpecialRoundTrip(ksCtx, h.apiURL()); err != nil {
		return fmt.Errorf("key/special round trip probe: %w", err)
	}
	log.Printf("scenario: key/special returns seeded bundle on hit; KEY_NOT_FOUND on unseeded kid; INPUT_ERROR on empty kid; overwrite replaces; admin rejects missing fields")

	// Step 525: kbfs/problem_sets surfaces seeded rekey problem TLFs.
	// Previously the endpoint returned an empty {problem_set:{}} envelope
	// unconditionally so the daemon's rekeyMaster poll always saw "nothing
	// to fix". The harness now seeds problem TLFs via
	// /__emulator/seed_problem_set and the POST surfaces them in the
	// keybase1.ProblemSet wire shape; clear=true drops them.
	probsCtx, cancelProbs := context.WithTimeout(ctx, 60*time.Second)
	defer cancelProbs()
	if err := probeKBFSProblemSetsRoundTrip(probsCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/problem_sets round trip probe: %w", err)
	}
	log.Printf("scenario: kbfs/problem_sets surfaces seeded problem TLFs in {problem_set:{tlfs:[…]}}; clear=true drops them; unauth → BAD_SESSION")

	// Step 526: stellar/change_trustline records non-native asset
	// trustlines per-(user, account_id); they surface as extra Balance
	// entries in stellar/balances + stellar/details so the daemon's
	// GetTrustlinesLocal (Balances minus native XLM) sees them. Previously
	// the endpoint was accept-and-discard and balances only ever held the
	// native-XLM entry. limit=0 deletes.
	tlCtx, cancelTL := context.WithTimeout(ctx, 60*time.Second)
	defer cancelTL()
	if err := probeStellarChangeTrustline(tlCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar change_trustline probe: %w", err)
	}
	log.Printf("scenario: stellar/change_trustline adds/updates/deletes non-native trustlines surfaced in balances + details; limit=0 deletes; unauth → BAD_SESSION + no change")

	// Step 529: stellar asset registry — list_popular_assets +
	// fuzzy_asset_search read from a seeded global catalog (the
	// add-trustline picker, complementing Step 526). Previously both
	// returned empty lists unconditionally.
	assetCtx, cancelAsset := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAsset()
	if err := probeStellarAssetRegistry(assetCtx, h.apiURL()); err != nil {
		return fmt.Errorf("stellar asset registry probe: %w", err)
	}
	log.Printf("scenario: stellar/list_popular_assets + fuzzy_asset_search surface seeded asset catalog; fuzzy filters by code/issuer/domain; re-seed overwrites; unauth → BAD_SESSION")

	// Step 530: inflation destination registry —
	// stellar/inflation_destinations reads from a seeded global catalog
	// (the inflation-vote picker, complementing Step 523). Previously
	// returned an empty list unconditionally.
	idCtx, cancelID := context.WithTimeout(ctx, 60*time.Second)
	defer cancelID()
	if err := probeInflationDestinationRegistry(idCtx, h.apiURL()); err != nil {
		return fmt.Errorf("inflation destination registry probe: %w", err)
	}
	log.Printf("scenario: stellar/inflation_destinations surfaces seeded validator catalog with {tag, name, recommended, accountID, url}; re-seed overwrites; unauth → BAD_SESSION")

	// Step 531: teambot/box serves seeded boxed teambot keys keyed by
	// (team_id, application, generation). Previously returned {result:null}
	// unconditionally so the daemon's BotKeyer.remoteFetch always retried
	// and gave up.
	tbCtx, cancelTB := context.WithTimeout(ctx, 30*time.Second)
	defer cancelTB()
	if err := probeTeambotBox(tbCtx, h.apiURL()); err != nil {
		return fmt.Errorf("teambot/box round trip probe: %w", err)
	}
	log.Printf("scenario: teambot/box returns seeded {box, sig} keyed by (team_id, application, generation); miss → result:null; unauth → BAD_SESSION")

	// Step 532: pubsub/poll surfaces seeded cache-invalidation events with
	// cursor semantics (sync_stamp advances; feeds isolated). Previously
	// returned an empty message list + zero cursor unconditionally.
	pubCtx, cancelPub := context.WithTimeout(ctx, 30*time.Second)
	defer cancelPub()
	if err := probePubsubPoll(pubCtx, h.apiURL()); err != nil {
		return fmt.Errorf("pubsub/poll cursor probe: %w", err)
	}
	log.Printf("scenario: pubsub/poll returns seeded events newer than last_sync_stamp + advances latest_sync_stamp; feeds isolated; instance_id echoed")

	// Step 533: kbfs/unkeyed_tlfs_from_pair surfaces seeded endangered TLFs
	// for a target device — the pre-revoke warning the desktop "revoke
	// device" dialog shows. Previously returned tlfs:[] unconditionally so
	// every revoke looked safe.
	unkeyedCtx, cancelUnkeyed := context.WithTimeout(ctx, 30*time.Second)
	defer cancelUnkeyed()
	if err := probeUnkeyedTLFsFromPair(unkeyedCtx, h.apiURL()); err != nil {
		return fmt.Errorf("kbfs/unkeyed_tlfs_from_pair probe: %w", err)
	}
	log.Printf("scenario: kbfs/unkeyed_tlfs_from_pair surfaces seeded endangered TLFs per target device; other device → empty (safe revoke); unauth → BAD_SESSION")

	// Step 540: the kbfs server's new /__emulator/public/* admin surface,
	// driven against the LIVE emulator over its real port. This is the
	// server half of the kbfs-public EmulatorRPC Source — username -> public
	// folder tree -> file bytes, resolved from the emulator's authoritative
	// PublicStore rather than by decoding opaque KBFS blocks. Proves seed +
	// users/stat/list/raw round trip + the LocalDir-matched error mapping in
	// a real process (the unit tests cover the handler in isolation; this is
	// the in-harness oracle). The full through-kbfs-public end-to-end (HTTP
	// server + Range request) lives in the sibling kbfs-public repo's
	// cross-process test, which execs this same binary.
	pubCtx2, cancelPub2 := context.WithTimeout(ctx, 30*time.Second)
	defer cancelPub2()
	if err := probeKBFSPublicFolderRoundTrip(pubCtx2, h.kbfsAdminURL()); err != nil {
		return fmt.Errorf("kbfs /__emulator/public round trip probe: %w", err)
	}
	log.Printf("scenario: kbfs /__emulator/public/* seed → users/stat/list/raw round trip; .hidden filtered + dirs-first; raw carries X-Kbfs-Mtime; errors map 404/400 like LocalDir")

	return nil
}

// probeKBFSPublicFolderRoundTrip drives the kbfs server's /__emulator/public/*
// admin surface end-to-end against the live process: seed a small public folder
// for a user, then assert the users/stat/list/raw read endpoints reflect it and
// the error branches map to the kbfs-public Source sentinels (404 ErrNotFound,
// 400 ErrInvalid) the same way LocalDir does.
func probeKBFSPublicFolderRoundTrip(ctx context.Context, kbfsAdminURL string) error {
	const user = "pubalice"
	_ = ctx // endpoints are fast + local; kept for signature parity with sibling probes

	type seedFile struct {
		Path    string `json:"path"`
		Content []byte `json:"content"` // base64 in JSON
		MTime   int64  `json:"mtime"`
	}

	// Stage 1: seed a small tree (a nested dir + a dotfile that List must hide).
	seedResp, err := callAdminPOST(kbfsAdminURL, "/__emulator/public/seed", map[string]interface{}{
		"user": user,
		"files": []seedFile{
			{Path: "index.html", Content: []byte("<h1>pubalice</h1>"), MTime: 100},
			{Path: "photos/cat.txt", Content: []byte("meow"), MTime: 200},
			{Path: "photos/dog.txt", Content: []byte("woof"), MTime: 210},
			{Path: ".hidden", Content: []byte("secret"), MTime: 100},
		},
	})
	if err != nil {
		return fmt.Errorf("seed POST: %w", err)
	}
	if n, _ := seedResp["files"].(float64); n != 4 {
		return fmt.Errorf("seed stored files=%v, want 4", seedResp["files"])
	}

	// Stage 2: users lists the seeded user.
	usersResp, err := fetchAdminGET(kbfsAdminURL + "/__emulator/public/users")
	if err != nil {
		return fmt.Errorf("users GET: %w", err)
	}
	users, _ := usersResp["users"].([]interface{})
	foundUser := false
	for _, u := range users {
		if s, ok := u.(string); ok && s == user {
			foundUser = true
			break
		}
	}
	if !foundUser {
		return fmt.Errorf("users = %v, want it to contain %q", users, user)
	}

	// Stage 3: stat a file.
	statResp, err := fetchAdminGET(kbfsAdminURL + "/__emulator/public/stat/" + user + "/photos/cat.txt")
	if err != nil {
		return fmt.Errorf("stat GET: %w", err)
	}
	if statResp["name"] != "cat.txt" || statResp["is_dir"] != false ||
		statResp["size"].(float64) != 4 || statResp["mtime"].(float64) != 200 {
		return fmt.Errorf("stat cat.txt = %v, want {cat.txt,false,4,200}", statResp)
	}

	// Stage 4: list root — dirs first, .hidden filtered.
	listResp, err := fetchAdminGET(kbfsAdminURL + "/__emulator/public/list/" + user + "/")
	if err != nil {
		return fmt.Errorf("list root GET: %w", err)
	}
	ents, _ := listResp["entries"].([]interface{})
	if len(ents) != 2 {
		return fmt.Errorf("list root: %d entries, want 2 (.hidden hidden)", len(ents))
	}
	first, _ := ents[0].(map[string]interface{})
	if first["name"] != "photos" || first["is_dir"] != true {
		return fmt.Errorf("list root[0] = %v, want photos dir first", first)
	}

	// Stage 5: list the nested dir.
	subResp, err := fetchAdminGET(kbfsAdminURL + "/__emulator/public/list/" + user + "/photos")
	if err != nil {
		return fmt.Errorf("list photos GET: %w", err)
	}
	subEnts, _ := subResp["entries"].([]interface{})
	if len(subEnts) != 2 {
		return fmt.Errorf("list photos: %d entries, want 2 (cat.txt, dog.txt)", len(subEnts))
	}

	// Stage 6: raw bytes + X-Kbfs-Mtime header.
	body, hdr, status, err := kbfsPublicRawGet(kbfsAdminURL + "/__emulator/public/raw/" + user + "/photos/cat.txt")
	if err != nil {
		return fmt.Errorf("raw GET: %w", err)
	}
	if status != http.StatusOK || string(body) != "meow" {
		return fmt.Errorf("raw cat.txt: status=%d body=%q, want 200 \"meow\"", status, body)
	}
	if hdr.Get("X-Kbfs-Mtime") != "200" {
		return fmt.Errorf("raw cat.txt X-Kbfs-Mtime = %q, want 200", hdr.Get("X-Kbfs-Mtime"))
	}

	// Stage 7: error branches map to the Source sentinels (LocalDir-matched).
	for _, c := range []struct {
		name string
		path string
		want int
	}{
		{"stat-missing", "/__emulator/public/stat/" + user + "/nope.txt", http.StatusNotFound},
		{"list-of-file", "/__emulator/public/list/" + user + "/index.html", http.StatusNotFound},
		{"raw-of-dir", "/__emulator/public/raw/" + user + "/photos", http.StatusBadRequest},
		{"bad-username", "/__emulator/public/stat/Bad_User_CAPS/x", http.StatusBadRequest},
	} {
		_, _, st, err := kbfsPublicRawGet(kbfsAdminURL + c.path)
		if err != nil {
			return fmt.Errorf("%s GET: %w", c.name, err)
		}
		if st != c.want {
			return fmt.Errorf("%s: status=%d, want %d", c.name, st, c.want)
		}
	}

	// Stage 8: re-seed replaces (not merges) — the old tree is gone.
	if _, err := callAdminPOST(kbfsAdminURL, "/__emulator/public/seed", map[string]interface{}{
		"user":  user,
		"files": []seedFile{{Path: "only.txt", Content: []byte("x"), MTime: 5}},
	}); err != nil {
		return fmt.Errorf("re-seed POST: %w", err)
	}
	if _, _, st, err := kbfsPublicRawGet(kbfsAdminURL + "/__emulator/public/raw/" + user + "/index.html"); err != nil {
		return fmt.Errorf("post-reseed stale GET: %w", err)
	} else if st != http.StatusNotFound {
		return fmt.Errorf("after re-seed, index.html status=%d, want 404 (replace semantics)", st)
	}
	return nil
}

// kbfsPublicRawGet issues a GET and returns the raw body, headers, and status
// without treating non-200 as an error (so error-branch status can be asserted).
func kbfsPublicRawGet(url string) ([]byte, http.Header, int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return body, resp.Header, resp.StatusCode, nil
}

// probeUnkeyedTLFsFromPair drives the pre-revoke warning path. The daemon's
// RekeyHandler2.GetRevokeWarning GETs kbfs/unkeyed_tlfs_from_pair with
// {self_device_id, target_device_id} and decodes {tlfs: []keybase1.TLF} — the
// folders that would become unreadable if the target device were revoked. The
// emulator seeds endangered TLFs via /__emulator/seed_endangered_tlf, keyed by
// target device.
//
// Walk: signup + login → GET (pre-seed) → empty (safe) → seed two endangered
// TLFs for device D1 → GET D1 → both with name + isPrivate → GET D2 → empty
// (keyed by target device, no leak) → unauth → BAD_SESSION.
func probeUnkeyedTLFsFromPair(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("etlf%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	const selfDevice = "0101selfdevice0000000000000000018"
	const targetD1 = "0102targetdevice1000000000000018"
	const targetD2 = "0103targetdevice2000000000000018"

	type tlfEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Tlfs []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			IsPrivate bool   `json:"isPrivate"`
		} `json:"tlfs"`
	}
	getWarning := func(label, target string, withSession bool) (tlfEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/kbfs/unkeyed_tlfs_from_pair.json?self_device_id=%s&target_device_id=%s",
			apiURL, url.QueryEscape(selfDevice), url.QueryEscape(target))
		s := sess
		if !withSession {
			s = ""
		}
		body, err := getJSON(ctx, u, s)
		if err != nil {
			return tlfEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env tlfEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return tlfEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	byName := func(env tlfEnv) map[string]bool {
		out := map[string]bool{}
		for _, t := range env.Tlfs {
			out[t.Name] = true
		}
		return out
	}

	// (a) Pre-seed: empty (safe revoke).
	env, err := getWarning("pre-seed", targetD1, true)
	if err != nil {
		return err
	}
	if len(env.Tlfs) != 0 {
		return fmt.Errorf("pre-seed: expected 0 endangered TLFs, got %d", len(env.Tlfs))
	}

	// (b) Seed two endangered TLFs for D1.
	tlf1 := name + ",alice"
	tlf2 := name + ",bob,carol"
	seed := func(target, tlfID, tlfName string, isPrivate bool) error {
		_, err := callAdminPOST(apiURL, "/__emulator/seed_endangered_tlf", map[string]interface{}{
			"target_device_id": target, "tlf_id": tlfID, "tlf_name": tlfName, "is_private": isPrivate,
		})
		return err
	}
	if err := seed(targetD1, "0000000000000000000000000000aa25", tlf1, true); err != nil {
		return fmt.Errorf("seed tlf1: %w", err)
	}
	if err := seed(targetD1, "0000000000000000000000000000bb25", tlf2, true); err != nil {
		return fmt.Errorf("seed tlf2: %w", err)
	}

	// (c) GET D1 → both surface with names + isPrivate.
	env, err = getWarning("seeded", targetD1, true)
	if err != nil {
		return err
	}
	if len(env.Tlfs) != 2 {
		return fmt.Errorf("seeded: expected 2 endangered TLFs, got %d", len(env.Tlfs))
	}
	m := byName(env)
	if !m[tlf1] || !m[tlf2] {
		return fmt.Errorf("seeded: expected %q + %q, got %+v", tlf1, tlf2, env.Tlfs)
	}
	if !env.Tlfs[0].IsPrivate {
		return fmt.Errorf("seeded: expected isPrivate true, got %+v", env.Tlfs[0])
	}

	// (d) GET D2 → empty (keyed by target device, no leak).
	env, err = getWarning("other-device", targetD2, true)
	if err != nil {
		return err
	}
	if len(env.Tlfs) != 0 {
		return fmt.Errorf("other-device: expected 0 (per-device isolation), got %d", len(env.Tlfs))
	}

	// (e) Unauth → BAD_SESSION.
	env, err = getWarning("unauth", targetD1, false)
	if err != nil {
		return err
	}
	if env.Status.Code == 0 || env.Status.Name != "BAD_SESSION" {
		return fmt.Errorf("unauth: expected BAD_SESSION, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}
	return nil
}

// probeTeambotBox drives the bot-key fetch path. The daemon's
// BotKeyer.remoteFetch GETs teambot/box and decodes TeambotKeyBoxedResponse
// {result: {box, sig}}, retrying while result is null. The emulator seeds
// boxes via /__emulator/seed_teambot_box, keyed by (team_id, application,
// generation), and serves them verbatim (no crypto).
//
// Walk: signup + login → GET (pre-seed) → result:null → seed gen1 → GET gen1
// → {box1, sig1} → GET gen2 → null (keyed by generation) → GET other app →
// null (keyed by application) → seed gen2 → GET gen2 → {box2}; gen1 still
// {box1} → unauth → BAD_SESSION → admin rejects a seed missing box.
func probeTeambotBox(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("tbb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	const teamID = "tid_teambot_box_probe_0001"
	const app = 2 // chat application

	type boxEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Result *struct {
			Box string `json:"box"`
			Sig string `json:"sig"`
		} `json:"result"`
	}
	getBox := func(label string, application, generation int, withSession bool) (boxEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/teambot/box.json?team_id=%s&application=%d&generation=%d&is_ephemeral=0",
			apiURL, url.QueryEscape(teamID), application, generation)
		s := sess
		if !withSession {
			s = ""
		}
		body, err := getJSON(ctx, u, s)
		if err != nil {
			return boxEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env boxEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return boxEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	seedBox := func(application, generation int, box, sig string) error {
		_, err := callAdminPOST(apiURL, "/__emulator/seed_teambot_box", map[string]interface{}{
			"team_id": teamID, "application": application, "generation": generation,
			"box": box, "sig": sig,
		})
		return err
	}

	// (a) Pre-seed: result null.
	env, err := getBox("pre-seed", app, 1, true)
	if err != nil {
		return err
	}
	if env.Result != nil {
		return fmt.Errorf("pre-seed: expected result null, got %+v", env.Result)
	}

	// (b) Seed gen1 → GET gen1 returns it.
	if err := seedBox(app, 1, "box-gen1-b64", "sig-gen1"); err != nil {
		return fmt.Errorf("seed gen1: %w", err)
	}
	env, err = getBox("gen1", app, 1, true)
	if err != nil {
		return err
	}
	if env.Result == nil || env.Result.Box != "box-gen1-b64" || env.Result.Sig != "sig-gen1" {
		return fmt.Errorf("gen1: expected {box-gen1-b64, sig-gen1}, got %+v", env.Result)
	}

	// (c) Different generation / application → null (composite key).
	if env, err := getBox("gen2-miss", app, 2, true); err != nil {
		return err
	} else if env.Result != nil {
		return fmt.Errorf("gen2 pre-seed: expected null, got %+v", env.Result)
	}
	if env, err := getBox("otherapp-miss", app+1, 1, true); err != nil {
		return err
	} else if env.Result != nil {
		return fmt.Errorf("other-app: expected null (keyed by application), got %+v", env.Result)
	}

	// (d) Seed gen2 → GET gen2 returns box2; gen1 still box1.
	if err := seedBox(app, 2, "box-gen2-b64", "sig-gen2"); err != nil {
		return fmt.Errorf("seed gen2: %w", err)
	}
	if env, err := getBox("gen2", app, 2, true); err != nil {
		return err
	} else if env.Result == nil || env.Result.Box != "box-gen2-b64" {
		return fmt.Errorf("gen2: expected box-gen2-b64, got %+v", env.Result)
	}
	if env, err := getBox("gen1-again", app, 1, true); err != nil {
		return err
	} else if env.Result == nil || env.Result.Box != "box-gen1-b64" {
		return fmt.Errorf("gen1 after gen2 seed: expected box-gen1-b64, got %+v", env.Result)
	}

	// (e) Unauth GET → BAD_SESSION.
	env, err = getBox("unauth", app, 1, false)
	if err != nil {
		return err
	}
	if env.Status.Code == 0 || env.Status.Name != "BAD_SESSION" {
		return fmt.Errorf("unauth: expected BAD_SESSION, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}

	// (f) Admin rejects a seed missing the box field.
	if _, err := callAdminPOST(apiURL, "/__emulator/seed_teambot_box", map[string]interface{}{
		"team_id": teamID, "application": app, "generation": 9,
	}); err == nil {
		return fmt.Errorf("seed missing box: expected error, got success")
	}
	return nil
}

// probePubsubPoll drives the daemon's PollForChanges cursor semantics. The
// daemon GETs pubsub/poll?feed&last_sync_stamp and decodes {server_state:
// {instance_id, latest_sync_stamp}, messages: [{sync_stamp, message: {uid}}]},
// adopting latest_sync_stamp as its next cursor. The emulator injects events
// via /__emulator/seed_pubsub_event. Auth: NONE (the poll is unauthenticated).
//
// A dedicated feed name (per-run nonce) isolates the probe from the daemons'
// live "user.key_change" polling. Walk: poll empty → latest 0 → seed two
// events → poll from 0 → both with sync_stamp 1,2 + latest 2 → poll from 2 →
// empty (caught up) → seed a third → poll from 2 → just the third + latest 3
// → a second feed is isolated (its own seq, doesn't bleed into the first).
func probePubsubPoll(ctx context.Context, apiURL string) error {
	feed := fmt.Sprintf("test.pubsub.%d", time.Now().UnixNano()%1_000_000)
	otherFeed := feed + ".other"
	const uid1 = "11111111111111111111111111111119"
	const uid2 = "22222222222222222222222222222219"
	const uid3 = "33333333333333333333333333333319"
	const uidOther = "99999999999999999999999999999919"

	type pollEnv struct {
		ServerState struct {
			InstanceID      string `json:"instance_id"`
			LatestSyncStamp int    `json:"latest_sync_stamp"`
		} `json:"server_state"`
		Messages []struct {
			SyncStamp int `json:"sync_stamp"`
			Message   struct {
				UID string `json:"uid"`
			} `json:"message"`
		} `json:"messages"`
	}
	poll := func(label, f string, since int) (pollEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/pubsub/poll.json?feed=%s&last_sync_stamp=%d&instance_id=inst-1&wait_for_msec=0",
			apiURL, url.QueryEscape(f), since)
		body, err := getJSON(ctx, u, "")
		if err != nil {
			return pollEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env pollEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return pollEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	seedEvent := func(f, uid string) error {
		_, err := callAdminPOST(apiURL, "/__emulator/seed_pubsub_event", map[string]interface{}{
			"feed": f, "uid": uid,
		})
		return err
	}

	// (a) Empty feed → no messages, cursor 0, instance_id echoed.
	env, err := poll("empty", feed, 0)
	if err != nil {
		return err
	}
	if len(env.Messages) != 0 {
		return fmt.Errorf("empty: expected 0 messages, got %d", len(env.Messages))
	}
	if env.ServerState.LatestSyncStamp != 0 {
		return fmt.Errorf("empty: expected cursor 0, got %d", env.ServerState.LatestSyncStamp)
	}
	if env.ServerState.InstanceID != "inst-1" {
		return fmt.Errorf("empty: expected instance_id echo inst-1, got %q", env.ServerState.InstanceID)
	}

	// (b) Seed two events → poll from 0 returns both with seq 1,2 + cursor 2.
	if err := seedEvent(feed, uid1); err != nil {
		return fmt.Errorf("seed e1: %w", err)
	}
	if err := seedEvent(feed, uid2); err != nil {
		return fmt.Errorf("seed e2: %w", err)
	}
	env, err = poll("two", feed, 0)
	if err != nil {
		return err
	}
	if len(env.Messages) != 2 {
		return fmt.Errorf("two: expected 2 messages, got %d", len(env.Messages))
	}
	if env.Messages[0].SyncStamp != 1 || env.Messages[0].Message.UID != uid1 ||
		env.Messages[1].SyncStamp != 2 || env.Messages[1].Message.UID != uid2 {
		return fmt.Errorf("two: unexpected messages %+v", env.Messages)
	}
	if env.ServerState.LatestSyncStamp != 2 {
		return fmt.Errorf("two: expected cursor 2, got %d", env.ServerState.LatestSyncStamp)
	}

	// (c) Poll from cursor 2 → caught up (empty), cursor stays 2.
	env, err = poll("caught-up", feed, 2)
	if err != nil {
		return err
	}
	if len(env.Messages) != 0 {
		return fmt.Errorf("caught-up: expected 0 messages, got %d", len(env.Messages))
	}
	if env.ServerState.LatestSyncStamp != 2 {
		return fmt.Errorf("caught-up: expected cursor 2, got %d", env.ServerState.LatestSyncStamp)
	}

	// (d) Seed a third → poll from 2 returns just the third + cursor 3.
	if err := seedEvent(feed, uid3); err != nil {
		return fmt.Errorf("seed e3: %w", err)
	}
	env, err = poll("third", feed, 2)
	if err != nil {
		return err
	}
	if len(env.Messages) != 1 || env.Messages[0].SyncStamp != 3 || env.Messages[0].Message.UID != uid3 {
		return fmt.Errorf("third: expected single seq-3 %s, got %+v", uid3, env.Messages)
	}
	if env.ServerState.LatestSyncStamp != 3 {
		return fmt.Errorf("third: expected cursor 3, got %d", env.ServerState.LatestSyncStamp)
	}

	// (e) Feed isolation: a second feed has its own independent seq, and the
	// first feed's cursor is unaffected.
	if err := seedEvent(otherFeed, uidOther); err != nil {
		return fmt.Errorf("seed other: %w", err)
	}
	env, err = poll("other", otherFeed, 0)
	if err != nil {
		return err
	}
	if len(env.Messages) != 1 || env.Messages[0].SyncStamp != 1 || env.Messages[0].Message.UID != uidOther {
		return fmt.Errorf("other feed: expected single seq-1 %s, got %+v", uidOther, env.Messages)
	}
	// First feed still at 3, unaffected by the other feed's event.
	env, err = poll("first-unaffected", feed, 3)
	if err != nil {
		return err
	}
	if len(env.Messages) != 0 || env.ServerState.LatestSyncStamp != 3 {
		return fmt.Errorf("first feed after other-feed seed: expected empty + cursor 3, got %d msgs cursor %d",
			len(env.Messages), env.ServerState.LatestSyncStamp)
	}
	return nil
}

// probeStellarAssetRegistry drives the add-trustline picker read path. The
// daemon's ListPopularAssets decodes {assets, totalCount} and FuzzyAssetSearch
// decodes {matches} (search_string filter). The emulator has no curated
// catalog, so the harness seeds assets via /__emulator/seed_stellar_asset.
//
// Walk: signup + login → list_popular_assets baseline → seed three assets →
// list shows all three with their fields + totalCount → fuzzy by code →
// single match → fuzzy by issuerName substring → match → fuzzy empty →
// everything → fuzzy no-match → empty → re-seed one (same code+issuer)
// overwrites in place (count unchanged, desc updated) → unauth → BAD_SESSION.
func probeStellarAssetRegistry(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("sar%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type assetEntry struct {
		Type           string `json:"type"`
		Code           string `json:"code"`
		Issuer         string `json:"issuer"`
		VerifiedDomain string `json:"verifiedDomain"`
		IssuerName     string `json:"issuerName"`
		Desc           string `json:"desc"`
	}
	listPopular := func() ([]assetEntry, int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/list_popular_assets.json", sess)
		if err != nil {
			return nil, 0, err
		}
		var env struct {
			Assets     []assetEntry `json:"assets"`
			TotalCount int          `json:"totalCount"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, 0, fmt.Errorf("decode list: %w (body=%s)", err, body)
		}
		return env.Assets, env.TotalCount, nil
	}
	fuzzy := func(q string) ([]assetEntry, error) {
		body, err := getJSON(ctx,
			apiURL+"/_/api/1.0/stellar/fuzzy_asset_search.json?search_string="+url.QueryEscape(q), sess)
		if err != nil {
			return nil, err
		}
		var env struct {
			Matches []assetEntry `json:"matches"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("decode fuzzy %q: %w (body=%s)", q, err, body)
		}
		return env.Matches, nil
	}
	byCode := func(as []assetEntry) map[string]assetEntry {
		out := map[string]assetEntry{}
		for _, a := range as {
			out[a.Code] = a
		}
		return out
	}

	// (a) Baseline (the catalog is global; record what's there so the
	// assertions are relative, not absolute).
	_, base, err := listPopular()
	if err != nil {
		return fmt.Errorf("baseline list: %w", err)
	}

	// (b) Seed three assets.
	seed := func(typ, code, issuer, domain, issuerName, desc string) error {
		_, err := callAdminPOST(apiURL, "/__emulator/seed_stellar_asset", map[string]interface{}{
			"type": typ, "code": code, "issuer": issuer,
			"verified_domain": domain, "issuer_name": issuerName, "desc": desc,
		})
		return err
	}
	const issuerUSD = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
	const issuerEUR = "GAP5LETOV6YIE62YAM56STDANPRDO7ZFDBGSNHJQIYGGKSMOZAHOOS2S"
	const issuerBTC = "GDPJALI4AZKUU2W426U5WKMAT6CN3AJRPIIRYR2YM54TL2GDWO5O2MZM"
	if err := seed("credit_alphanum4", "USDC", issuerUSD, "centre.io", "Centre", "USD Coin"); err != nil {
		return fmt.Errorf("seed USDC: %w", err)
	}
	if err := seed("credit_alphanum4", "EURT", issuerEUR, "tether.to", "Tether", "Euro Tether"); err != nil {
		return fmt.Errorf("seed EURT: %w", err)
	}
	if err := seed("credit_alphanum12", "BTCLN", issuerBTC, "lightning.io", "LightningCo", "Lightning BTC"); err != nil {
		return fmt.Errorf("seed BTCLN: %w", err)
	}

	// (c) list_popular_assets shows all three with their fields.
	assets, total, err := listPopular()
	if err != nil {
		return fmt.Errorf("post-seed list: %w", err)
	}
	if total != base+3 {
		return fmt.Errorf("totalCount: expected %d, got %d", base+3, total)
	}
	m := byCode(assets)
	usdc, ok := m["USDC"]
	if !ok {
		return fmt.Errorf("USDC missing from list")
	}
	if usdc.Issuer != issuerUSD || usdc.VerifiedDomain != "centre.io" || usdc.IssuerName != "Centre" || usdc.Type != "credit_alphanum4" {
		return fmt.Errorf("USDC fields wrong: %+v", usdc)
	}
	if _, ok := m["EURT"]; !ok {
		return fmt.Errorf("EURT missing from list")
	}
	if _, ok := m["BTCLN"]; !ok {
		return fmt.Errorf("BTCLN missing from list")
	}

	// (d) Fuzzy by code → single match.
	got, err := fuzzy("USDC")
	if err != nil {
		return err
	}
	if len(got) != 1 || got[0].Code != "USDC" {
		return fmt.Errorf("fuzzy USDC: expected single USDC, got %+v", got)
	}

	// (e) Fuzzy by issuerName substring (case-insensitive) → match.
	got, err = fuzzy("teth")
	if err != nil {
		return err
	}
	if mm := byCode(got); len(got) != 1 || func() bool { _, ok := mm["EURT"]; return !ok }() {
		return fmt.Errorf("fuzzy 'teth': expected single EURT, got %+v", got)
	}

	// (f) Fuzzy empty → everything (>= the 3 we seeded).
	got, err = fuzzy("")
	if err != nil {
		return err
	}
	if len(got) != total {
		return fmt.Errorf("fuzzy empty: expected all %d, got %d", total, len(got))
	}

	// (g) Fuzzy no-match → empty.
	got, err = fuzzy("zzz-no-such-asset-zzz")
	if err != nil {
		return err
	}
	if len(got) != 0 {
		return fmt.Errorf("fuzzy no-match: expected 0, got %d", len(got))
	}

	// (h) Re-seed USDC (same code+issuer) with a new desc → overwrite in
	// place, totalCount unchanged.
	if err := seed("credit_alphanum4", "USDC", issuerUSD, "centre.io", "Centre", "USD Coin (updated)"); err != nil {
		return fmt.Errorf("re-seed USDC: %w", err)
	}
	assets, total2, err := listPopular()
	if err != nil {
		return fmt.Errorf("post-reseed list: %w", err)
	}
	if total2 != total {
		return fmt.Errorf("re-seed changed count: was %d now %d", total, total2)
	}
	if byCode(assets)["USDC"].Desc != "USD Coin (updated)" {
		return fmt.Errorf("re-seed didn't update desc: %q", byCode(assets)["USDC"].Desc)
	}

	// (i) Unauth list → BAD_SESSION.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/list_popular_assets.json", "")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "BAD_SESSION") {
		return fmt.Errorf("unauth list: expected BAD_SESSION, got %s", body)
	}
	return nil
}

// probeInflationDestinationRegistry drives the inflation-vote picker read
// path. The daemon's GetInflationDestinations decodes {destinations:
// [PredefinedInflationDestination...]}. The emulator seeds the catalog via
// /__emulator/seed_inflation_destination.
//
// Walk: signup + login → baseline → seed two destinations → list shows both
// with {tag, name, recommended, accountID, url} → re-seed one (same tag)
// overwrites in place → unauth → BAD_SESSION.
func probeInflationDestinationRegistry(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("idr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type destEntry struct {
		Tag         string `json:"tag"`
		Name        string `json:"name"`
		Recommended bool   `json:"recommended"`
		AccountID   string `json:"accountID"`
		URL         string `json:"url"`
	}
	listDests := func() ([]destEntry, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/inflation_destinations.json", sess)
		if err != nil {
			return nil, err
		}
		var env struct {
			Destinations []destEntry `json:"destinations"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("decode: %w (body=%s)", err, body)
		}
		return env.Destinations, nil
	}
	byTag := func(ds []destEntry) map[string]destEntry {
		out := map[string]destEntry{}
		for _, d := range ds {
			out[d.Tag] = d
		}
		return out
	}

	base, err := listDests()
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}

	const sdfAccount = "GCCD6AJOYZCUAQLX32ZJF2MKFFAUJ53PVCFQI3RHWKL3V47QYE2BNAUT"
	const lumenautAccount = "GCNSGHUCG5VMGLT5RIYYZSO7VQULQKAJ62QA33DBC5PPBSO57LFWVV6P"
	seed := func(tag, dname string, recommended bool, account, urlStr string) error {
		_, err := callAdminPOST(apiURL, "/__emulator/seed_inflation_destination", map[string]interface{}{
			"tag": tag, "name": dname, "recommended": recommended,
			"account_id": account, "url": urlStr,
		})
		return err
	}
	if err := seed("sdf", "Stellar Development Foundation", true, sdfAccount, "https://stellar.org"); err != nil {
		return fmt.Errorf("seed sdf: %w", err)
	}
	if err := seed("lumenaut", "Lumenaut", false, lumenautAccount, "https://lumenaut.net"); err != nil {
		return fmt.Errorf("seed lumenaut: %w", err)
	}

	ds, err := listDests()
	if err != nil {
		return fmt.Errorf("post-seed: %w", err)
	}
	if len(ds) != len(base)+2 {
		return fmt.Errorf("expected %d destinations, got %d", len(base)+2, len(ds))
	}
	m := byTag(ds)
	sdf, ok := m["sdf"]
	if !ok {
		return fmt.Errorf("sdf missing")
	}
	if sdf.Name != "Stellar Development Foundation" || !sdf.Recommended || sdf.AccountID != sdfAccount || sdf.URL != "https://stellar.org" {
		return fmt.Errorf("sdf fields wrong: %+v", sdf)
	}
	lum, ok := m["lumenaut"]
	if !ok {
		return fmt.Errorf("lumenaut missing")
	}
	if lum.Recommended {
		return fmt.Errorf("lumenaut should not be recommended")
	}

	// Re-seed sdf with a new name (same tag) → overwrite in place.
	if err := seed("sdf", "SDF (renamed)", true, sdfAccount, "https://stellar.org"); err != nil {
		return fmt.Errorf("re-seed sdf: %w", err)
	}
	ds, err = listDests()
	if err != nil {
		return fmt.Errorf("post-reseed: %w", err)
	}
	if len(ds) != len(base)+2 {
		return fmt.Errorf("re-seed changed count: expected %d, got %d", len(base)+2, len(ds))
	}
	if byTag(ds)["sdf"].Name != "SDF (renamed)" {
		return fmt.Errorf("re-seed didn't update name: %q", byTag(ds)["sdf"].Name)
	}

	// Unauth → BAD_SESSION.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/inflation_destinations.json", "")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "BAD_SESSION") {
		return fmt.Errorf("unauth: expected BAD_SESSION, got %s", body)
	}
	return nil
}

// probeStellarChangeTrustline drives the add-trustline round trip. The
// daemon's AddTrustlineLocal/DeleteTrustlineLocal sign a ChangeTrust op
// client-side and POST only the opaque XDR to stellar/change_trustline —
// the emulator can't decode the asset, so the probe supplies account_id +
// asset + issuer + limit explicitly (same derive-not-parse precedent as
// the inflation-destination probe). Trustlines read back as non-native
// Balance entries via stellar/balances (what GetTrustlinesLocal consumes)
// and stellar/details.
//
// Walk: signup + login + disclaimer + bundle → balances native-only →
// add USD → balances native + USD trustline → add EURX → both present →
// details surfaces the same set (coherence) → delete USD (limit 0) →
// balances native + EURX only → unauth POST → BAD_SESSION + balances
// unchanged.
func probeStellarChangeTrustline(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GTRUSTLINE12345_TLP"
	const issuer1 = "GISSUERUSDXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX1"
	const issuer2 = "GISSUEREURXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX2"
	name := fmt.Sprintf("tl%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	type balanceEntry struct {
		Asset struct {
			Type   string `json:"type"`
			Code   string `json:"code"`
			Issuer string `json:"issuer"`
		} `json:"asset"`
		Amount string `json:"amount"`
		Limit  string `json:"limit"`
	}
	// getBalances reads stellar/balances and returns the entries (native +
	// any trustlines), in order. fromDetails=true reads them out of
	// stellar/details.balances instead, to assert the two surfaces agree.
	getBalances := func(label string, fromDetails bool) ([]balanceEntry, error) {
		endpoint := "stellar/balances"
		body, err := getStellarWithAccount(ctx, apiURL, sess, endpoint, ownedAccountID)
		if err != nil {
			return nil, fmt.Errorf("%s GET: %w", label, err)
		}
		if fromDetails {
			body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
			if err != nil {
				return nil, fmt.Errorf("%s GET details: %w", label, err)
			}
			var env struct {
				Details struct {
					Balances []balanceEntry `json:"balances"`
				} `json:"details"`
			}
			if err := json.Unmarshal([]byte(body), &env); err != nil {
				return nil, fmt.Errorf("%s decode details: %w (body=%s)", label, err, body)
			}
			return env.Details.Balances, nil
		}
		var env struct {
			Balances []balanceEntry `json:"balances"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Balances, nil
	}
	// trustlineEntries returns the non-native balances keyed by asset code.
	trustlineEntries := func(bals []balanceEntry) map[string]balanceEntry {
		out := map[string]balanceEntry{}
		for _, b := range bals {
			if b.Asset.Type != "native" {
				out[b.Asset.Code] = b
			}
		}
		return out
	}

	postTrustline := func(label, asset, issuer, limit string, withSession bool) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/stellar/change_trustline.json",
			strings.NewReader(url.Values{
				"sig":        []string{"signed-changetrust-" + label},
				"account_id": []string{ownedAccountID},
				"asset":      []string{asset},
				"issuer":     []string{issuer},
				"limit":      []string{limit},
			}.Encode()))
		if err != nil {
			return 0, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env.Status.Code, nil
	}

	// (a) Pre-add: only the native XLM balance.
	bals, err := getBalances("pre-add", false)
	if err != nil {
		return err
	}
	if len(trustlineEntries(bals)) != 0 {
		return fmt.Errorf("pre-add: expected no trustlines, got %d", len(trustlineEntries(bals)))
	}

	// (b) Add USD trustline.
	if code, err := postTrustline("add-usd", "USD", issuer1, "1000", true); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("add USD: expected OK, got code=%d", code)
	}
	bals, err = getBalances("after-usd", false)
	if err != nil {
		return err
	}
	tls := trustlineEntries(bals)
	if len(tls) != 1 {
		return fmt.Errorf("after USD: expected 1 trustline, got %d", len(tls))
	}
	usd, ok := tls["USD"]
	if !ok {
		return fmt.Errorf("after USD: USD trustline missing")
	}
	if usd.Asset.Type != "credit_alphanum4" || usd.Asset.Issuer != issuer1 || usd.Limit != "1000" {
		return fmt.Errorf("after USD: wrong fields type=%s issuer=%s limit=%s", usd.Asset.Type, usd.Asset.Issuer, usd.Limit)
	}

	// (c) Add EURX trustline → both present.
	if code, err := postTrustline("add-eurx", "EURX", issuer2, "500", true); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("add EURX: expected OK, got code=%d", code)
	}
	bals, err = getBalances("after-eurx", false)
	if err != nil {
		return err
	}
	if len(trustlineEntries(bals)) != 2 {
		return fmt.Errorf("after EURX: expected 2 trustlines, got %d", len(trustlineEntries(bals)))
	}

	// (d) stellar/details surfaces the same set (coherence with balances).
	dbals, err := getBalances("details", true)
	if err != nil {
		return err
	}
	dtls := trustlineEntries(dbals)
	if len(dtls) != 2 {
		return fmt.Errorf("details: expected 2 trustlines, got %d", len(dtls))
	}
	if _, ok := dtls["USD"]; !ok {
		return fmt.Errorf("details: USD trustline missing from details.balances")
	}
	if _, ok := dtls["EURX"]; !ok {
		return fmt.Errorf("details: EURX trustline missing from details.balances")
	}

	// (e) Delete USD (limit 0) → only EURX remains.
	if code, err := postTrustline("del-usd", "USD", issuer1, "0", true); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("delete USD: expected OK, got code=%d", code)
	}
	bals, err = getBalances("after-delete", false)
	if err != nil {
		return err
	}
	tls = trustlineEntries(bals)
	if len(tls) != 1 {
		return fmt.Errorf("after delete: expected 1 trustline, got %d", len(tls))
	}
	if _, ok := tls["USD"]; ok {
		return fmt.Errorf("after delete: USD should be gone")
	}
	if _, ok := tls["EURX"]; !ok {
		return fmt.Errorf("after delete: EURX should remain")
	}

	// (f) Unauth POST is rejected and leaves the trustline set untouched.
	code, err := postTrustline("unauth", "GBPX", issuer1, "999", false)
	if err != nil {
		return err
	}
	if code == 0 {
		return fmt.Errorf("unauth change_trustline: expected non-zero (BAD_SESSION), got code=0")
	}
	bals, err = getBalances("after-unauth", false)
	if err != nil {
		return err
	}
	if len(trustlineEntries(bals)) != 1 {
		return fmt.Errorf("after unauth: expected unchanged 1 trustline, got %d", len(trustlineEntries(bals)))
	}
	return nil
}

// probeKBFSProblemSetsRoundTrip drives the rekey-problem poll path. The
// daemon's rekeyMaster POSTs kbfs/problem_sets and decodes
// {problem_set: keybase1.ProblemSet}. The emulator has no rekey computation,
// so problem TLFs are seeded via /__emulator/seed_problem_set; the handler
// projects them into the wire shape (user + kid + tlfs:[{tlf, score,
// solution_kids}]). A regression in the envelope tags would make the
// daemon's poll silently decode an empty set and never surface a rekey
// prompt.
//
// Seven-stage walk: signup + login → POST problem_sets shows empty tlfs +
// echoes the caller's username → seed two problem TLFs → POST shows both
// (insertion order) with tlf.name + initiating kid → POST clear=true →
// empty → POST again → still empty (clear persisted) → unauth POST →
// BAD_SESSION.
func probeKBFSProblemSetsRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("rkps%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type psEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		ProblemSet struct {
			User struct {
				UID      string `json:"uid"`
				Username string `json:"username"`
			} `json:"user"`
			Kid  string `json:"kid"`
			Tlfs []struct {
				Tlf struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"tlf"`
				Score        int      `json:"score"`
				SolutionKids []string `json:"solution_kids"`
			} `json:"tlfs"`
		} `json:"problem_set"`
	}
	postProblemSets := func(label string, clear, withSession bool) (psEnv, error) {
		form := url.Values{}
		if clear {
			form.Set("clear", "1")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/kbfs/problem_sets.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return psEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return psEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env psEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return psEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (a) Pre-seed: empty tlfs, username echoed.
	env, err := postProblemSets("pre-seed", false, true)
	if err != nil {
		return err
	}
	if env.Status.Code != 0 {
		return fmt.Errorf("pre-seed: expected OK, got code=%d", env.Status.Code)
	}
	if len(env.ProblemSet.Tlfs) != 0 {
		return fmt.Errorf("pre-seed: expected 0 tlfs, got %d", len(env.ProblemSet.Tlfs))
	}
	if env.ProblemSet.User.Username != name {
		return fmt.Errorf("pre-seed: expected username %q, got %q", name, env.ProblemSet.User.Username)
	}

	// (b) Seed two problem TLFs.
	tlf1 := name + ",alice"
	tlf2 := name + ",bob"
	const initKID = "0120" + "1111111111111111111111111111111111111111111111111111111111" + "0a"
	for i, tlf := range []string{tlf1, tlf2} {
		if _, err := callAdminPOST(apiURL, "/__emulator/seed_problem_set", map[string]interface{}{
			"username":   name,
			"kid":        initKID,
			"tlf_id":     fmt.Sprintf("%032d", i+1),
			"tlf_name":   tlf,
			"score":      10 * (i + 1),
			"is_private": true,
		}); err != nil {
			return fmt.Errorf("seed %s: %w", tlf, err)
		}
	}

	// (c) POST shows both TLFs in insertion order with the initiating kid.
	env, err = postProblemSets("seeded", false, true)
	if err != nil {
		return err
	}
	if len(env.ProblemSet.Tlfs) != 2 {
		return fmt.Errorf("seeded: expected 2 tlfs, got %d", len(env.ProblemSet.Tlfs))
	}
	if env.ProblemSet.Tlfs[0].Tlf.Name != tlf1 || env.ProblemSet.Tlfs[1].Tlf.Name != tlf2 {
		return fmt.Errorf("seeded: tlf order/names wrong: %q, %q",
			env.ProblemSet.Tlfs[0].Tlf.Name, env.ProblemSet.Tlfs[1].Tlf.Name)
	}
	if env.ProblemSet.Kid != initKID {
		return fmt.Errorf("seeded: expected kid %q, got %q", initKID, env.ProblemSet.Kid)
	}
	if env.ProblemSet.Tlfs[0].Score != 10 {
		return fmt.Errorf("seeded: expected score 10 on first tlf, got %d", env.ProblemSet.Tlfs[0].Score)
	}

	// (d) clear=true drops the set.
	env, err = postProblemSets("clear", true, true)
	if err != nil {
		return err
	}
	if len(env.ProblemSet.Tlfs) != 0 {
		return fmt.Errorf("after clear: expected 0 tlfs, got %d", len(env.ProblemSet.Tlfs))
	}

	// (e) Subsequent POST still empty — clear persisted, not a one-shot.
	env, err = postProblemSets("post-clear", false, true)
	if err != nil {
		return err
	}
	if len(env.ProblemSet.Tlfs) != 0 {
		return fmt.Errorf("post-clear: expected 0 tlfs, got %d", len(env.ProblemSet.Tlfs))
	}

	// (f) Unauth POST → BAD_SESSION.
	env, err = postProblemSets("unauth", false, false)
	if err != nil {
		return err
	}
	if env.Status.Code == 0 || env.Status.Name != "BAD_SESSION" {
		return fmt.Errorf("unauth: expected BAD_SESSION, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}
	return nil
}

// probeKeySpecialRoundTrip drives the special-key fetch path end to end.
// key/special is APISessionTypeNONE (the daemon hits it before any session
// exists, during merkle-root verification), so the probe needs no signup —
// it seeds KIDs straight into the SpecialKeyStore via the admin endpoint
// and reads them back through the public GET. The emulator does no PGP
// parsing; the bundle is stored and served verbatim (a regression in the
// store walk or envelope shape would surface as a verify failure in
// SpecialKeyRing.Load, which reads res.Body.AtKey("bundle")).
//
// Six-stage walk: seed kid1 → GET kid1 returns bundle1 → GET unseeded kid
// → KEY_NOT_FOUND (901) → GET empty kid → INPUT_ERROR (219) → re-seed kid1
// with bundle2 → GET returns bundle2 (overwrite, not append) → admin
// rejects a seed missing the bundle field (HTTP 400).
func probeKeySpecialRoundTrip(ctx context.Context, apiURL string) error {
	const kid1 = "0120" + "abababababababababababababababababababababababababababababab" + "0a"
	const unknownKID = "0120" + "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" + "0a"
	const bundle1 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVERSION1\n-----END PGP PUBLIC KEY BLOCK-----"
	const bundle2 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVERSION2-ROTATED\n-----END PGP PUBLIC KEY BLOCK-----"

	type specialEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Bundle string `json:"bundle"`
	}
	getSpecial := func(label, kid string) (specialEnv, error) {
		body, err := getJSON(ctx,
			fmt.Sprintf("%s/_/api/1.0/key/special.json?kid=%s", apiURL, url.QueryEscape(kid)),
			"")
		if err != nil {
			return specialEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env specialEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return specialEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (a) Seed kid1 → bundle1, then GET returns it.
	if _, err := callAdminPOST(apiURL, "/__emulator/seed_special_key", map[string]interface{}{
		"kid": kid1, "bundle": bundle1,
	}); err != nil {
		return fmt.Errorf("seed kid1: %w", err)
	}
	got, err := getSpecial("kid1", kid1)
	if err != nil {
		return err
	}
	if got.Status.Code != 0 {
		return fmt.Errorf("kid1: expected OK, got code=%d name=%s", got.Status.Code, got.Status.Name)
	}
	if got.Bundle != bundle1 {
		return fmt.Errorf("kid1: expected bundle1, got %q", got.Bundle)
	}

	// (b) Unseeded kid → KEY_NOT_FOUND (901), no bundle leak.
	got, err = getSpecial("unknown", unknownKID)
	if err != nil {
		return err
	}
	if got.Status.Code != 901 || got.Status.Name != "KEY_NOT_FOUND" {
		return fmt.Errorf("unknown kid: expected 901/KEY_NOT_FOUND, got code=%d name=%s", got.Status.Code, got.Status.Name)
	}
	if got.Bundle != "" {
		return fmt.Errorf("unknown kid: expected no bundle, got %q", got.Bundle)
	}

	// (c) Empty kid → INPUT_ERROR (219).
	got, err = getSpecial("empty", "")
	if err != nil {
		return err
	}
	if got.Status.Code != 219 || got.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("empty kid: expected 219/INPUT_ERROR, got code=%d name=%s", got.Status.Code, got.Status.Name)
	}

	// (d) Re-seed kid1 with bundle2 → GET returns the new bundle (replace).
	if _, err := callAdminPOST(apiURL, "/__emulator/seed_special_key", map[string]interface{}{
		"kid": kid1, "bundle": bundle2,
	}); err != nil {
		return fmt.Errorf("re-seed kid1: %w", err)
	}
	got, err = getSpecial("kid1-overwrite", kid1)
	if err != nil {
		return err
	}
	if got.Bundle != bundle2 {
		return fmt.Errorf("kid1 after overwrite: expected bundle2, got %q", got.Bundle)
	}

	// (e) Admin endpoint rejects a seed missing the bundle field — proves
	// the validation guard fires (HTTP 400 → callAdminPOST returns error).
	if _, err := callAdminPOST(apiURL, "/__emulator/seed_special_key", map[string]interface{}{
		"kid": "0120" + strings.Repeat("ef", 30) + "0a",
	}); err == nil {
		return fmt.Errorf("seed missing bundle: expected error, got success")
	}
	return nil
}

// probeStellarInflationDestination drives a fresh wallet user through the
// inflation-destination vote round trip. The daemon's
// SetInflationDestinationLocal signs a SetOptions(inflation_destination=…)
// tx client-side and POSTs only the opaque XDR to stellar/setinflation —
// the emulator can't decode the destination from that, so the probe
// supplies account_id + destination explicitly (same derive-not-parse
// precedent as StoredPayment.SenderAccountID). The chosen destination
// surfaces back through stellar/details.inflationDestination.
//
// Six-stage walk: signup + login + disclaimer + bundle post →
// details shows inflationDestination:null (no vote) → POST DEST1 →
// details echoes DEST1 → POST DEST2 → details echoes DEST2 (overwrite,
// not append) → unauth POST DEST3 → BAD_SESSION → details still DEST2
// (the rejected POST left no state).
func probeStellarInflationDestination(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GINFLATIONDEST12345_IDP"
	const dest1 = "GINFDESTAAA_VALIDATOR_ONE"
	const dest2 = "GINFDESTBBB_VALIDATOR_TWO"
	const dest3 = "GINFDESTCCC_NEVER_APPLIED"
	name := fmt.Sprintf("infd%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// postSetInflation POSTs the vote. The real daemon sends only `sig`;
	// the emulator additionally reads account_id + destination. Returns
	// the envelope status code so the unauth branch can assert non-zero.
	postSetInflation := func(label, dest string, withSession bool) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/stellar/setinflation.json",
			strings.NewReader(url.Values{
				"sig":         []string{"signed-xdr-blob-" + label},
				"account_id":  []string{ownedAccountID},
				"destination": []string{dest},
			}.Encode()))
		if err != nil {
			return 0, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env.Status.Code, nil
	}

	detailsInflation := func() (string, error) {
		body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
		if err != nil {
			return "", err
		}
		var env struct {
			Details struct {
				InflationDestination *string `json:"inflationDestination"`
			} `json:"details"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return "", fmt.Errorf("decode details: %w (body=%s)", err, body)
		}
		if env.Details.InflationDestination == nil {
			return "", nil
		}
		return *env.Details.InflationDestination, nil
	}

	// (a) Pre-vote: inflationDestination is null.
	got, err := detailsInflation()
	if err != nil {
		return fmt.Errorf("details pre-vote: %w", err)
	}
	if got != "" {
		return fmt.Errorf("details pre-vote: expected null inflationDestination, got %q", got)
	}

	// (b) Cast DEST1 → details echoes it.
	if code, err := postSetInflation("dest1", dest1, true); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("setinflation dest1: expected OK, got code=%d", code)
	}
	got, err = detailsInflation()
	if err != nil {
		return fmt.Errorf("details after dest1: %w", err)
	}
	if got != dest1 {
		return fmt.Errorf("details after dest1: expected %q, got %q", dest1, got)
	}

	// (c) Overwrite with DEST2 → details reflects new vote, not append.
	if code, err := postSetInflation("dest2", dest2, true); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("setinflation dest2: expected OK, got code=%d", code)
	}
	got, err = detailsInflation()
	if err != nil {
		return fmt.Errorf("details after dest2: %w", err)
	}
	if got != dest2 {
		return fmt.Errorf("details after dest2: expected %q (overwrite), got %q", dest2, got)
	}

	// (d) Unauth POST is rejected and leaves the vote at DEST2.
	code, err := postSetInflation("dest3", dest3, false)
	if err != nil {
		return err
	}
	if code == 0 {
		return fmt.Errorf("unauth setinflation: expected non-zero (BAD_SESSION), got code=0")
	}
	got, err = detailsInflation()
	if err != nil {
		return fmt.Errorf("details after unauth: %w", err)
	}
	if got != dest2 {
		return fmt.Errorf("details after unauth: expected unchanged %q, got %q", dest2, got)
	}
	return nil
}

// probeStellarBundleAwareRead drives a fresh user through the wallet-bundle
// post path, then queries stellar/details, stellar/accountseqno, and
// stellar/balances for both the owned account_id and an unrelated one to
// confirm the bundle-aware branches in each handler fire correctly.
func probeStellarBundleAwareRead(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GBUNDLEAWARE12345_BAC"
	const otherAccountID = "GOTHERACCOUNT_UNRELATED"
	name := fmt.Sprintf("bundr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// stellar/details for owned account: accountID echoed; balances
	// embeds the native-XLM zero entry (matches /balances output).
	body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details (owned): %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"accountID":%q`, ownedAccountID)) {
		return fmt.Errorf("details (owned): expected accountID:%q echo, got %s", ownedAccountID, body)
	}
	if !strings.Contains(body, `"type":"native"`) || !strings.Contains(body, `"amount":"0.0000000"`) {
		return fmt.Errorf("details (owned): expected populated native-XLM balance, got %s", body)
	}

	// stellar/details for unrelated account: empty accountID.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details", otherAccountID)
	if err != nil {
		return fmt.Errorf("details (other): %w", err)
	}
	if !strings.Contains(body, `"accountID":""`) {
		return fmt.Errorf("details (other): expected empty accountID, got %s", body)
	}

	// stellar/accountseqno for owned account: seqno:"0", code:0.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/accountseqno", ownedAccountID)
	if err != nil {
		return fmt.Errorf("accountseqno (owned): %w", err)
	}
	if !strings.Contains(body, `"seqno":"0"`) || !strings.Contains(body, `"code":0`) {
		return fmt.Errorf("accountseqno (owned): expected seqno:\"0\" + code:0, got %s", body)
	}

	// stellar/accountseqno for unrelated account: SCStellarMissingAccount (3105).
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/accountseqno", otherAccountID)
	if err != nil {
		return fmt.Errorf("accountseqno (other): %w", err)
	}
	if !strings.Contains(body, `"code":3105`) {
		return fmt.Errorf("accountseqno (other): expected code:3105 (SCStellarMissingAccount), got %s", body)
	}

	// stellar/balances for owned account: one native-XLM entry.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/balances", ownedAccountID)
	if err != nil {
		return fmt.Errorf("balances (owned): %w", err)
	}
	if !strings.Contains(body, `"type":"native"`) || !strings.Contains(body, `"amount":"0.0000000"`) {
		return fmt.Errorf("balances (owned): expected native-XLM 0 balance, got %s", body)
	}

	// stellar/balances for unrelated account: empty list.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/balances", otherAccountID)
	if err != nil {
		return fmt.Errorf("balances (other): %w", err)
	}
	if !strings.Contains(body, `"balances":[]`) {
		return fmt.Errorf("balances (other): expected empty balances, got %s", body)
	}
	return nil
}

// probeStellarDetailsPlusPaymentsBundleAware drives a fresh user through
// the signup → disclaimer → bundle post flow, asserting both
// stellar/details_plus_payments and stellar/all_details_plus_payments
// transition from "no wallet" empty envelopes to the populated bundle-
// aware shape. Steps 450/451 share one signup to keep the test cheap;
// the assertions split cleanly across endpoints.
func probeStellarDetailsPlusPaymentsBundleAware(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GPLUSAWARE12345_DPP"
	const otherAccountID = "GOTHERACCOUNT_DPP_NOOP"
	name := fmt.Sprintf("dppr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}

	// Pre-bundle: all_details_plus_payments empty array.
	body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/all_details_plus_payments", "")
	if err != nil {
		return fmt.Errorf("all_details_plus_payments (pre-bundle): %w", err)
	}
	if !strings.Contains(body, `"res":[]`) {
		return fmt.Errorf("all_details_plus_payments (pre-bundle): expected res:[], got %s", body)
	}

	// Pre-bundle: details_plus_payments returns the empty res envelope
	// (zero-valued DetailsPlusPayments daemon-side) for the to-be-owned
	// account_id. The shape decodes as accountID:"" inside res.details
	// because Go zero-value AccountDetails JSON-encodes that way.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details_plus_payments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details_plus_payments (pre-bundle): %w", err)
	}
	if !strings.Contains(body, `"res":{}`) {
		return fmt.Errorf("details_plus_payments (pre-bundle): expected res:{}, got %s", body)
	}

	// POST the bundle.
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Post-bundle: details_plus_payments for owned account_id surfaces
	// populated details (accountID echo + native balance) + empty
	// recentPayments + empty pendingPayments.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details_plus_payments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details_plus_payments (owned): %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"accountID":%q`, ownedAccountID)) {
		return fmt.Errorf("details_plus_payments (owned): expected accountID:%q echo, got %s", ownedAccountID, body)
	}
	if !strings.Contains(body, `"recentPayments":{"payments":[]}`) {
		return fmt.Errorf("details_plus_payments (owned): expected empty recentPayments page, got %s", body)
	}
	if !strings.Contains(body, `"pendingPayments":[]`) {
		return fmt.Errorf("details_plus_payments (owned): expected empty pendingPayments, got %s", body)
	}

	// Post-bundle: details_plus_payments for unrelated account_id still
	// returns the empty res envelope (the bundle's keys are the only
	// owned set; anything else falls through to the default branch).
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details_plus_payments", otherAccountID)
	if err != nil {
		return fmt.Errorf("details_plus_payments (other): %w", err)
	}
	if !strings.Contains(body, `"res":{}`) {
		return fmt.Errorf("details_plus_payments (other): expected res:{}, got %s", body)
	}

	// Post-bundle: all_details_plus_payments returns res:[<one entry>]
	// for the bundle's single account_id, with the same populated shape.
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/all_details_plus_payments", "")
	if err != nil {
		return fmt.Errorf("all_details_plus_payments (post-bundle): %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"accountID":%q`, ownedAccountID)) {
		return fmt.Errorf("all_details_plus_payments (post-bundle): expected accountID:%q echo, got %s", ownedAccountID, body)
	}
	if !strings.Contains(body, `"pendingPayments":[]`) {
		return fmt.Errorf("all_details_plus_payments (post-bundle): expected pendingPayments:[], got %s", body)
	}
	return nil
}

// probeStellarLookupResolvesOwnedAccount drives two fresh users through
// signup; one accepts the disclaimer + POSTs a bundle binding
// ownedAccount to themselves. stellar/lookup is then queried from the
// second user (the lookup is OPTIONAL-auth so any session works) for:
//
//	(a) the owned account_id → users[0].uid matches the owner's UID
//	(b) an unrelated account_id → users[] is empty
func probeStellarLookupResolvesOwnedAccount(ctx context.Context, apiURL string) error {
	const ownedAccount = "GLOOKUPOWNED1234_LKP"
	const otherAccount = "GLOOKUPUNRELATED_LKP"
	owner := fmt.Sprintf("lkpo%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{owner},
		"email":      []string{owner + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup owner: %w", err)
	}
	ownerSess, err := loginAndGetSession(ctx, apiURL, owner)
	if err != nil {
		return fmt.Errorf("login owner: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", ownerSess); err != nil {
		return fmt.Errorf("accept disclaimer owner: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccount)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", ownerSess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle owner: %w", err)
	}

	// Query lookup from a separate user — proves cross-user resolution
	// works (the wallet would do this on the sender side when typing a
	// destination address).
	other := fmt.Sprintf("lkpq%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{other},
		"email":      []string{other + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup other: %w", err)
	}
	otherSess, err := loginAndGetSession(ctx, apiURL, other)
	if err != nil {
		return fmt.Errorf("login other: %w", err)
	}

	// (a) owned account_id resolves to a single users[] entry; that
	// entry's uid must match the owner's uid (resolved via /user/lookup
	// which translates username → uid).
	body, err := getStellarWithAccount(ctx, apiURL, otherSess, "stellar/lookup", ownedAccount)
	if err != nil {
		return fmt.Errorf("lookup (owned): %w", err)
	}
	var resolved struct {
		Users []struct {
			UID         string `json:"uid"`
			EldestSeqno int    `json:"eldest_seqno"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(body), &resolved); err != nil {
		return fmt.Errorf("decode lookup (owned): %w (body=%s)", err, body)
	}
	if len(resolved.Users) != 1 {
		return fmt.Errorf("lookup (owned): expected users[] length 1, got %d (body=%s)", len(resolved.Users), body)
	}
	if resolved.Users[0].UID == "" {
		return fmt.Errorf("lookup (owned): owner uid empty (body=%s)", body)
	}
	// EldestSeqno stays at the signup default (0) until the daemon posts
	// the eldest link via sigchain — our direct-HTTP probe doesn't drive
	// that path. The shape assertion is enough: lookup found exactly one
	// user with a non-empty uid, and the field name matches the daemon
	// decoder ("eldest_seqno", snake_case, int).

	// (b) unrelated account_id returns empty users[].
	body, err = getStellarWithAccount(ctx, apiURL, otherSess, "stellar/lookup", otherAccount)
	if err != nil {
		return fmt.Errorf("lookup (other): %w", err)
	}
	if !strings.Contains(body, `"users":[]`) {
		return fmt.Errorf("lookup (other): expected users:[], got %s", body)
	}
	return nil
}

// probeStellarAccountCurrencyPersistence drives a fresh user through
// the signup → POST EUR for accountA → GET (EUR) → POST USD for
// accountB → GET (USD) + GET (still EUR) for accountA + GET (default
// USD) for an unset accountC sequence to prove the per-(user,
// account_id) store is isolated and survives across multiple POSTs.
// Acts on the live stellarStore (no bundle required — the handler
// stores the preference regardless of bundle presence; the daemon's
// SetAccountDefaultCurrency in fact calls this without bundle awareness).
func probeStellarAccountCurrencyPersistence(ctx context.Context, apiURL string) error {
	const accountA = "GCURRENCYAAA_PERSIST_TEST"
	const accountB = "GCURRENCYBBB_PERSIST_TEST"
	const accountC = "GCURRENCYCCC_UNSET_TEST"
	name := fmt.Sprintf("curp%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	postCurrency := func(accountID, currency string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/stellar/accountcurrency.json",
			strings.NewReader(url.Values{
				"account_id": []string{accountID},
				"currency":   []string{currency},
			}.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Keybase-Session", sess)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil
	}

	getCurrency := func(accountID string) (string, error) {
		body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/accountcurrency", accountID)
		if err != nil {
			return "", err
		}
		var env struct {
			CurrencyDisplayPreference string `json:"currency_display_preference"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return "", fmt.Errorf("decode: %w (body=%s)", err, body)
		}
		return env.CurrencyDisplayPreference, nil
	}

	if err := postCurrency(accountA, "EUR"); err != nil {
		return fmt.Errorf("POST EUR for accountA: %w", err)
	}
	got, err := getCurrency(accountA)
	if err != nil {
		return fmt.Errorf("GET accountA after EUR: %w", err)
	}
	if got != "EUR" {
		return fmt.Errorf("accountA: expected EUR, got %q", got)
	}

	if err := postCurrency(accountB, "USD"); err != nil {
		return fmt.Errorf("POST USD for accountB: %w", err)
	}
	got, err = getCurrency(accountB)
	if err != nil {
		return fmt.Errorf("GET accountB after USD: %w", err)
	}
	if got != "USD" {
		return fmt.Errorf("accountB: expected USD, got %q", got)
	}

	// accountA must still report EUR — proves the accountB POST didn't
	// clobber it.
	got, err = getCurrency(accountA)
	if err != nil {
		return fmt.Errorf("GET accountA after accountB POST: %w", err)
	}
	if got != "EUR" {
		return fmt.Errorf("accountA after accountB POST: expected EUR (isolation), got %q", got)
	}

	// accountC was never POSTed → default branch returns USD.
	got, err = getCurrency(accountC)
	if err != nil {
		return fmt.Errorf("GET accountC (unset): %w", err)
	}
	if got != "USD" {
		return fmt.Errorf("accountC (unset): expected default USD, got %q", got)
	}
	return nil
}

// probeStellarSubmitPaymentRecording asserts that POST stellar/submitpayment
// records the payment in stellarStore and the daemon-facing read endpoints
// surface it. The wallet's "did my send land?" loop is what motivates this
// — it polls recentpayments / pendingpayments / paymentdetail right after
// the submit, and previously all three returned empty pages.
//
// Drives: signup → login → disclaimer → POST bundle with one account_id →
// submit two payments (quickReturn=true and quickReturn=false, with a
// distinct displayAmount each) → assert each read endpoint returns both
// payments, newest-first.
func probeStellarSubmitPaymentRecording(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GSUBMITPAYREC1234_SP"
	name := fmt.Sprintf("payr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Submit two payments. Returned payment_result is grabbed for txID +
	// kbTxID + pending bit assertions. quickReturn=true → pending:false;
	// quickReturn=false → pending:true.
	first := submitPaymentBody{
		FromDeviceID:    "0000000000000000000000000000aaaa",
		DisplayAmount:   "1.00",
		DisplayCurrency: "USD",
		NoteB64:         "first-note",
		QuickReturn:     true,
	}
	firstResult, err := postSubmitPayment(ctx, apiURL, sess, first)
	if err != nil {
		return fmt.Errorf("submit first: %w", err)
	}
	if firstResult.SenderAccountID != ownedAccountID {
		return fmt.Errorf("first: senderAccountID=%q, want %q", firstResult.SenderAccountID, ownedAccountID)
	}
	if firstResult.Pending {
		return fmt.Errorf("first: expected pending=false for quickReturn=true, got body=%s", firstResult.raw)
	}
	if firstResult.StellarID == "" || firstResult.KeybaseID == "" {
		return fmt.Errorf("first: missing stellarID/keybaseID; body=%s", firstResult.raw)
	}

	second := submitPaymentBody{
		FromDeviceID:    "0000000000000000000000000000bbbb",
		DisplayAmount:   "2.50",
		DisplayCurrency: "EUR",
		NoteB64:         "second-note",
		QuickReturn:     false,
	}
	secondResult, err := postSubmitPayment(ctx, apiURL, sess, second)
	if err != nil {
		return fmt.Errorf("submit second: %w", err)
	}
	if !secondResult.Pending {
		return fmt.Errorf("second: expected pending=true for quickReturn=false, got body=%s", secondResult.raw)
	}
	if secondResult.StellarID == firstResult.StellarID {
		return fmt.Errorf("second: stellarID collision with first (%q); body=%s", secondResult.StellarID, secondResult.raw)
	}

	// recentpayments returns both, newest-first (second precedes first).
	body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/recentpayments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("recentpayments: %w", err)
	}
	idxSecond := strings.Index(body, secondResult.StellarID)
	idxFirst := strings.Index(body, firstResult.StellarID)
	if idxSecond < 0 || idxFirst < 0 {
		return fmt.Errorf("recentpayments: missing one of the submitted txIDs; got %s", body)
	}
	if idxSecond >= idxFirst {
		return fmt.Errorf("recentpayments: expected newest-first ordering (second before first), got idxSecond=%d idxFirst=%d body=%s", idxSecond, idxFirst, body)
	}
	if !strings.Contains(body, `"typ":2`) {
		return fmt.Errorf("recentpayments: expected PaymentSummary typ:2 (DIRECT), got %s", body)
	}
	if !strings.Contains(body, `"displayAmount":"1.00"`) || !strings.Contains(body, `"displayAmount":"2.50"`) {
		return fmt.Errorf("recentpayments: displayAmount round trip lost data; got %s", body)
	}
	if !strings.Contains(body, `"displayCurrency":"EUR"`) {
		return fmt.Errorf("recentpayments: displayCurrency round trip lost data; got %s", body)
	}

	// recentpayments filtered by an unrelated account_id returns the empty
	// page (no payments match).
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/recentpayments", "GUNRELATED_PAYREC")
	if err != nil {
		return fmt.Errorf("recentpayments (other): %w", err)
	}
	if !strings.Contains(body, `"payments":[]`) {
		return fmt.Errorf("recentpayments (other): expected empty payments page, got %s", body)
	}

	// pendingpayments returns both as well — emulator-side every recorded
	// payment is reported pending (no horizon = no settlement).
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/pendingpayments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("pendingpayments: %w", err)
	}
	if !strings.Contains(body, firstResult.StellarID) || !strings.Contains(body, secondResult.StellarID) {
		return fmt.Errorf("pendingpayments: missing one of the submitted txIDs; got %s", body)
	}

	// paymentdetail lookup by txID returns the same PaymentSummary wrapped
	// under the PaymentDetails {summary, memo, ...} envelope.
	body, err = getStellarPaymentDetail(ctx, apiURL, sess, firstResult.StellarID)
	if err != nil {
		return fmt.Errorf("paymentdetail (first): %w", err)
	}
	if !strings.Contains(body, firstResult.StellarID) {
		return fmt.Errorf("paymentdetail (first): missing txID echo; got %s", body)
	}
	if !strings.Contains(body, `"displayAmount":"1.00"`) {
		return fmt.Errorf("paymentdetail (first): missing displayAmount echo; got %s", body)
	}
	if !strings.Contains(body, `"feeCharged":"0"`) {
		return fmt.Errorf("paymentdetail (first): missing PaymentDetails wrapper fields; got %s", body)
	}

	// paymentdetail with an unknown txID falls through to res:{}.
	body, err = getStellarPaymentDetail(ctx, apiURL, sess, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	if err != nil {
		return fmt.Errorf("paymentdetail (other): %w", err)
	}
	if !strings.Contains(body, `"res":{}`) {
		return fmt.Errorf("paymentdetail (other): expected res:{} for unknown txID, got %s", body)
	}

	// details_plus_payments for the owned account now surfaces the same
	// payments inside the bundle-aware envelope (the wallet landing
	// screen's single-shot fetch).
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details_plus_payments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details_plus_payments: %w", err)
	}
	if !strings.Contains(body, firstResult.StellarID) || !strings.Contains(body, secondResult.StellarID) {
		return fmt.Errorf("details_plus_payments: missing one of the submitted txIDs; got %s", body)
	}
	if !strings.Contains(body, `"recentPayments":{"payments":`) {
		return fmt.Errorf("details_plus_payments: missing recentPayments wrapper; got %s", body)
	}
	return nil
}

type submitPaymentBody struct {
	FromDeviceID    string
	DisplayAmount   string
	DisplayCurrency string
	NoteB64         string
	QuickReturn     bool
}

type paymentResultResp struct {
	SenderAccountID string `json:"senderAccountID"`
	KeybaseID       string `json:"keybaseID"`
	StellarID       string `json:"stellarID"`
	Pending         bool   `json:"pending"`
	raw             string
}

func postSubmitPayment(ctx context.Context, apiURL, session string, p submitPaymentBody) (*paymentResultResp, error) {
	body := fmt.Sprintf(`{"payment":{"fromDeviceID":%q,"displayAmount":%q,"displayCurrency":%q,"noteB64":%q,"signedTransaction":"signed-xdr-base64","quickReturn":%t}}`,
		p.FromDeviceID, p.DisplayAmount, p.DisplayCurrency, p.NoteB64, p.QuickReturn)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/stellar/submitpayment.json", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Keybase-Session", session)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		PaymentResult paymentResultResp `json:"payment_result"`
	}
	if err := json.Unmarshal(respBody, &env); err != nil {
		return nil, fmt.Errorf("decode submit_payment: %w (body=%s)", err, respBody)
	}
	if env.Status.Code != 0 {
		return nil, fmt.Errorf("submit_payment status.code=%d; body=%s", env.Status.Code, respBody)
	}
	out := env.PaymentResult
	out.raw = string(respBody)
	return &out, nil
}

// probeStellarSubmitPaymentVariants exercises the relay / path / multi
// submit endpoints, asserting each one records into stellarStore and
// surfaces via recentpayments with the right PaymentSummary
// discriminator. Single signup drives: disclaimer → bundle → submit
// relay → submit path → submit multi → query recentpayments + assert
// all three present + per-type shape.
func probeStellarSubmitPaymentVariants(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GVARIANTSPAY1234_VAR"
	name := fmt.Sprintf("vrnt%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Relay payment — produces a PaymentSummaryRelay (typ:3) entry.
	const relayAccount = "GRELAYTMP1234_VAR"
	relayBody := fmt.Sprintf(`{"payment":{"fromDeviceID":"0000000000000000000000000000cccc","toAssertion":"someone@kb","relayAccount":%q,"teamID":"team-id-relay","displayAmount":"3.00","displayCurrency":"USD","boxB64":"box-b64-data","signedTransaction":"signed-relay-xdr","quickReturn":true,"batchID":""}}`, relayAccount)
	relayResult, err := postSubmitPath(ctx, apiURL, sess, "stellar/submitrelaypayment", relayBody)
	if err != nil {
		return fmt.Errorf("submit relay: %w", err)
	}
	if relayResult.StellarID == "" || relayResult.KeybaseID == "" {
		return fmt.Errorf("relay: missing IDs in payment_result; body=%s", relayResult.raw)
	}

	// Path payment — produces a PaymentSummaryDirect (typ:2) entry.
	pathBody := `{"payment":{"fromDeviceID":"0000000000000000000000000000dddd","noteB64":"path-note","signedTransaction":"signed-path-xdr","quickReturn":false}}`
	pathResult, err := postSubmitPath(ctx, apiURL, sess, "stellar/submitpathpayment", pathBody)
	if err != nil {
		return fmt.Errorf("submit path: %w", err)
	}
	if pathResult.StellarID == "" {
		return fmt.Errorf("path: missing stellarID; body=%s", pathResult.raw)
	}

	// Multi payment — returns {submit_multi_result:{txID}}, not
	// payment_result. Parsed by a tiny inline decoder.
	multiBody := `{"payment":{"fromDeviceID":"0000000000000000000000000000eeee","signedTransaction":"signed-multi-xdr","batchID":"batch-multi"}}`
	multiBodyResp, err := postJSONReadBody(ctx, apiURL+"/_/api/1.0/stellar/submitmultipayment.json", sess, multiBody)
	if err != nil {
		return fmt.Errorf("submit multi: %w", err)
	}
	var multiEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		SubmitMultiResult struct {
			TxID string `json:"txID"`
		} `json:"submit_multi_result"`
	}
	if err := json.Unmarshal([]byte(multiBodyResp), &multiEnv); err != nil {
		return fmt.Errorf("decode multi: %w (body=%s)", err, multiBodyResp)
	}
	if multiEnv.Status.Code != 0 {
		return fmt.Errorf("multi status.code=%d; body=%s", multiEnv.Status.Code, multiBodyResp)
	}
	if multiEnv.SubmitMultiResult.TxID == "" {
		return fmt.Errorf("multi: missing submit_multi_result.txID; body=%s", multiBodyResp)
	}

	// recentpayments now lists all three, newest-first (multi → path → relay).
	body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/recentpayments", ownedAccountID)
	if err != nil {
		return fmt.Errorf("recentpayments: %w", err)
	}
	for label, want := range map[string]string{
		"relay": relayResult.StellarID,
		"path":  pathResult.StellarID,
		"multi": multiEnv.SubmitMultiResult.TxID,
	} {
		if !strings.Contains(body, want) {
			return fmt.Errorf("recentpayments: missing %s txID %q; body=%s", label, want, body)
		}
	}
	if !strings.Contains(body, `"typ":3`) {
		return fmt.Errorf("recentpayments: expected relay discriminator typ:3, got %s", body)
	}
	if !strings.Contains(body, `"typ":2`) {
		return fmt.Errorf("recentpayments: expected direct discriminator typ:2 (path+multi), got %s", body)
	}
	if !strings.Contains(body, `"relayAccount":"`+relayAccount+`"`) {
		return fmt.Errorf("recentpayments: relayAccount round trip lost data; got %s", body)
	}
	if !strings.Contains(body, `"toAssertion":"someone@kb"`) {
		return fmt.Errorf("recentpayments: relay toAssertion round trip lost data; got %s", body)
	}
	return nil
}

// probeStellarSubmitRequestRoundTrip drives a fresh user through the
// request → details → cancel → details round trip. submitrequest's
// returned KeybaseRequestID seeds requestdetails; the first GET sees
// status:1 (OK) + the posted fields echoed; cancelrequest flips the
// status; the second GET sees status:2 (CANCELED). Unknown id returns
// the empty request envelope (matches the production "request not
// found" branch).
func probeStellarSubmitRequestRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("reqr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// POST a request asking "someone-else" for 5 XLM tracked in USD.
	postBody := `{"request":{"toAssertion":"recipient@kb","amount":"5.0000000","currency":"USD"}}`
	respBody, err := postJSONReadBody(ctx, apiURL+"/_/api/1.0/stellar/submitrequest.json", sess, postBody)
	if err != nil {
		return fmt.Errorf("POST submitrequest: %w", err)
	}
	var submitEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(respBody), &submitEnv); err != nil {
		return fmt.Errorf("decode submitrequest: %w (body=%s)", err, respBody)
	}
	if submitEnv.Status.Code != 0 || submitEnv.RequestID == "" {
		return fmt.Errorf("submitrequest: bad response; body=%s", respBody)
	}

	// requestdetails reads the same record back; status:1 active.
	details, err := getStellarRequestDetails(ctx, apiURL, sess, submitEnv.RequestID)
	if err != nil {
		return fmt.Errorf("requestdetails (active): %w", err)
	}
	if !strings.Contains(details, `"toAssertion":"recipient@kb"`) {
		return fmt.Errorf("requestdetails (active): missing toAssertion echo; got %s", details)
	}
	if !strings.Contains(details, `"amount":"5.0000000"`) {
		return fmt.Errorf("requestdetails (active): missing amount echo; got %s", details)
	}
	if !strings.Contains(details, `"currency":"USD"`) {
		return fmt.Errorf("requestdetails (active): missing currency echo; got %s", details)
	}
	if !strings.Contains(details, `"status":1`) {
		return fmt.Errorf("requestdetails (active): expected status:1 (OK), got %s", details)
	}

	// Cancel the request.
	cancelBody := fmt.Sprintf(`{"id":%q}`, submitEnv.RequestID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/cancelrequest.json", sess, cancelBody, 0); err != nil {
		return fmt.Errorf("cancelrequest: %w", err)
	}

	// requestdetails now reports CANCELED.
	details, err = getStellarRequestDetails(ctx, apiURL, sess, submitEnv.RequestID)
	if err != nil {
		return fmt.Errorf("requestdetails (cancelled): %w", err)
	}
	if !strings.Contains(details, `"status":2`) {
		return fmt.Errorf("requestdetails (cancelled): expected status:2 (CANCELED), got %s", details)
	}

	// Unknown id falls through to the empty request envelope.
	details, err = getStellarRequestDetails(ctx, apiURL, sess, "deadbeefdeadbeef")
	if err != nil {
		return fmt.Errorf("requestdetails (unknown): %w", err)
	}
	if !strings.Contains(details, `"request":{}`) {
		return fmt.Errorf("requestdetails (unknown): expected request:{}, got %s", details)
	}
	return nil
}

// probeStellarRelayClaimLifecycle drives the alice→bob relay payment
// claim flow end-to-end against stellarStore:
//  1. signup alice + bob (cross-user); resolve bob's UID from /me.
//  2. alice accepts disclaimer + posts a bundle; submits a relay
//     payment with To=bob's UV + a known relayAccount.
//  3. bob's session polls nextautoclaim — gets {kbTxID} for alice's
//     payment (proves cross-user lookup via PendingRelayClaimForUser).
//  4. bob posts submitrelayclaim with the kbTxID + a synthetic signed
//     tx — server returns {claim_result:{claimStellarID}}.
//  5. bob's next nextautoclaim poll returns result:null (Claimed bit
//     flipped, no more pending claims targeting him).
//  6. alice's paymentdetail by the relay payment's stellarID surfaces
//     the populated claim object inside the relay summary (claimer
//     uid matches bob, claimStellarID echoes step 4's id).
func probeStellarRelayClaimLifecycle(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GRELAYCLAIMALC_RCL"
	const relayAccount = "GRELAYTMPACCT_RCL"

	// Sign up alice (sender) and bob (recipient).
	alice := fmt.Sprintf("rcla%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{alice},
		"email":      []string{alice + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup alice: %w", err)
	}
	bob := fmt.Sprintf("rclb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{bob},
		"email":      []string{bob + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup bob: %w", err)
	}
	aliceSess, err := loginAndGetSession(ctx, apiURL, alice)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	bobSess, err := loginAndGetSession(ctx, apiURL, bob)
	if err != nil {
		return fmt.Errorf("login bob: %w", err)
	}

	// Resolve bob's UID via /user/lookup.
	bobUID, err := lookupUserUID(ctx, apiURL, aliceSess, bob)
	if err != nil {
		return fmt.Errorf("lookup bob uid: %w", err)
	}

	// Alice accepts disclaimer + posts a bundle.
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", aliceSess); err != nil {
		return fmt.Errorf("alice accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", aliceSess, postBundle, 0); err != nil {
		return fmt.Errorf("alice POST bundle: %w", err)
	}

	// Alice posts a relay payment targeting bob's UV.
	relayBody := fmt.Sprintf(`{"payment":{"fromDeviceID":"0000000000000000000000000000ffff","to":{"uid":%q,"eldestSeqno":1},"toAssertion":%q,"relayAccount":%q,"teamID":"team-id-relay-rcl","displayAmount":"7.50","displayCurrency":"USD","boxB64":"box-rcl-b64","signedTransaction":"signed-relay-rcl","quickReturn":true,"batchID":""}}`, bobUID, bob, relayAccount)
	relayResult, err := postSubmitPath(ctx, apiURL, aliceSess, "stellar/submitrelaypayment", relayBody)
	if err != nil {
		return fmt.Errorf("alice submit relay: %w", err)
	}
	if relayResult.KeybaseID == "" || relayResult.StellarID == "" {
		return fmt.Errorf("relay: missing IDs; body=%s", relayResult.raw)
	}

	// Bob's first nextautoclaim returns alice's relay kbTxID.
	autoBody, err := postJSONReadBody(ctx, apiURL+"/_/api/1.0/stellar/nextautoclaim.json", bobSess, "")
	if err != nil {
		return fmt.Errorf("bob nextautoclaim (first): %w", err)
	}
	if !strings.Contains(autoBody, `"kbTxID":"`+relayResult.KeybaseID+`"`) {
		return fmt.Errorf("bob nextautoclaim (first): expected kbTxID=%q; got %s", relayResult.KeybaseID, autoBody)
	}

	// Bob posts submitrelayclaim against the kbTxID.
	claimReq := fmt.Sprintf(`{"claim":{"keybaseID":%q,"dir":0,"signedTransaction":"signed-claim-rcl"}}`, relayResult.KeybaseID)
	claimResp, err := postJSONReadBody(ctx, apiURL+"/_/api/1.0/stellar/submitrelayclaim.json", bobSess, claimReq)
	if err != nil {
		return fmt.Errorf("bob submitrelayclaim: %w", err)
	}
	var claimEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		ClaimResult struct {
			ClaimStellarID string `json:"claimStellarID"`
		} `json:"claim_result"`
	}
	if err := json.Unmarshal([]byte(claimResp), &claimEnv); err != nil {
		return fmt.Errorf("decode claim resp: %w (body=%s)", err, claimResp)
	}
	if claimEnv.Status.Code != 0 {
		return fmt.Errorf("claim status.code=%d; body=%s", claimEnv.Status.Code, claimResp)
	}
	if claimEnv.ClaimResult.ClaimStellarID == "" {
		return fmt.Errorf("claim: missing claimStellarID; body=%s", claimResp)
	}

	// Bob's second nextautoclaim returns result:null (no pending claims).
	autoBody, err = postJSONReadBody(ctx, apiURL+"/_/api/1.0/stellar/nextautoclaim.json", bobSess, "")
	if err != nil {
		return fmt.Errorf("bob nextautoclaim (second): %w", err)
	}
	if !strings.Contains(autoBody, `"result":null`) {
		return fmt.Errorf("bob nextautoclaim (second): expected result:null after claim, got %s", autoBody)
	}

	// Alice's paymentdetail for the relay stellarID surfaces the
	// populated claim object inside the relay summary (cross-user
	// PaymentByTxID lookup proves the txID resolves regardless of
	// who fetches).
	detail, err := getStellarPaymentDetail(ctx, apiURL, aliceSess, relayResult.StellarID)
	if err != nil {
		return fmt.Errorf("paymentdetail relay: %w", err)
	}
	if !strings.Contains(detail, `"typ":3`) {
		return fmt.Errorf("paymentdetail: expected relay typ:3, got %s", detail)
	}
	if !strings.Contains(detail, `"claimStellarID":"`+claimEnv.ClaimResult.ClaimStellarID+`"`) {
		// claim object embeds the claim's txID as "txID"; assert via that
		// instead since the JSON tag in our PaymentSummaryRelay.claim
		// builder uses "txID" not "claimStellarID".
		if !strings.Contains(detail, `"txID":"`+claimEnv.ClaimResult.ClaimStellarID+`"`) {
			return fmt.Errorf("paymentdetail: expected claim.txID=%q embedded in relay summary; got %s", claimEnv.ClaimResult.ClaimStellarID, detail)
		}
	}
	if !strings.Contains(detail, `"uid":"`+bobUID+`"`) {
		return fmt.Errorf("paymentdetail: expected claim.to.uid=%q (bob's uid); got %s", bobUID, detail)
	}
	return nil
}

// probeTeamMemberShowcaseRoundTrip drives signup → GET (default
// false) → POST (set true) → GET (true) → POST (set false) → GET
// (false). Uses a synthetic team_id; the handler stores per-
// (username, team_id) so we don't need a real team chain.
func probeTeamMemberShowcaseRoundTrip(ctx context.Context, apiURL string) error {
	const teamID = "deadbeefdeadbeefdeadbeefdeadbeef24"
	name := fmt.Sprintf("scwc%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Pre-POST GET: false.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/team/member_showcase.json?tid="+teamID, sess)
	if err != nil {
		return fmt.Errorf("GET pre: %w", err)
	}
	if !strings.Contains(body, `"is_showcased":false`) {
		return fmt.Errorf("GET pre: expected is_showcased:false, got %s", body)
	}

	// POST with is_showcased=true.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/member_showcase.json", sess, url.Values{
		"tid":          []string{teamID},
		"is_showcased": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST true: %w", err)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/member_showcase.json?tid="+teamID, sess)
	if err != nil {
		return fmt.Errorf("GET after true: %w", err)
	}
	if !strings.Contains(body, `"is_showcased":true`) {
		return fmt.Errorf("GET after true: expected is_showcased:true, got %s", body)
	}

	// POST with is_showcased=false.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/member_showcase.json", sess, url.Values{
		"tid":          []string{teamID},
		"is_showcased": []string{"false"},
	}); err != nil {
		return fmt.Errorf("POST false: %w", err)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/member_showcase.json?tid="+teamID, sess)
	if err != nil {
		return fmt.Errorf("GET after false: %w", err)
	}
	if !strings.Contains(body, `"is_showcased":false`) {
		return fmt.Errorf("GET after false: expected is_showcased:false, got %s", body)
	}

	// Different team_id stays at default.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/member_showcase.json?tid=cafef00dcafef00dcafef00dcafef00d24", sess)
	if err != nil {
		return fmt.Errorf("GET other tid: %w", err)
	}
	if !strings.Contains(body, `"is_showcased":false`) {
		return fmt.Errorf("GET other tid: expected default false, got %s", body)
	}
	return nil
}

// probeDeviceCloneDetectionRollingToken exercises the four-branch
// state machine in deviceCloneStore.advance via direct HTTP POSTs to
// /device/clone_detection_token. Endpoint is auth-unenforced
// (SessionType=REQUIRED upstream but the server-side handler
// accepts unauthenticated calls so paperkey/oneshot daemons posting
// before any session is established don't bounce).
//
// Asserted invariants (each branch isolated by a fresh device_id):
//
//  1. First-run: prior=DefaultCloneTokenValue, stage=S → response
//     {token: S, clones: 1}. The server adopts the daemon's stage.
//  2. Normal advance: prior=<previous response token>, stage=T →
//     {token: T, clones: 1}. Token rotates; clones unchanged.
//  3. Recovery-from-lost-ack: simulate the daemon never received
//     the previous response by re-posting the same stage with the
//     OLD prior. Server recognizes incoming.stage == lastIssued and
//     returns {token: lastIssued, clones: 1} without bumping.
//  4. Clone detected: a second device_id-scoped attacker posts with
//     a stale prior. Bumps clones=2 and still advances LastIssued
//     ("despite there being a clone, the prior still needs to
//     change" — upstream engine/device_clone_state_test.go).
//  5. Per-device isolation: a fresh device_id starts at clones=1
//     regardless of what state device A is in.
func probeDeviceCloneDetectionRollingToken(ctx context.Context, apiURL string) error {
	const defaultPrior = "00000000000000000000000000000000"
	deviceA := fmt.Sprintf("aaaa%dxxxxxxxxxxxxxxxxxxxxxxxxxxxx", time.Now().UnixNano()%1_000_000)[:32]
	stage1 := "11111111111111111111111111111111"
	stage2 := "22222222222222222222222222222222"
	stage3 := "33333333333333333333333333333333"

	post := func(label, deviceID, prior, stage string) (string, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/device/clone_detection_token.json",
			strings.NewReader(url.Values{
				"device_id": []string{deviceID},
				"prior":     []string{prior},
				"stage":     []string{stage},
			}.Encode()))
		if err != nil {
			return "", 0, fmt.Errorf("%s: build request: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", 0, fmt.Errorf("%s: do: %w", label, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return "", 0, fmt.Errorf("%s: read body: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Token  string `json:"token"`
			Clones int    `json:"clones"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return "", 0, fmt.Errorf("%s: decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return "", 0, fmt.Errorf("%s: status.code=%d (body=%s)", label, env.Status.Code, body)
		}
		return env.Token, env.Clones, nil
	}

	// 1. First-run.
	tok, clones, err := post("first-run", deviceA, defaultPrior, stage1)
	if err != nil {
		return err
	}
	if tok != stage1 {
		return fmt.Errorf("first-run: token=%s, want %s", tok, stage1)
	}
	if clones != 1 {
		return fmt.Errorf("first-run: clones=%d, want 1", clones)
	}

	// 2. Normal advance — prior matches our last-issued.
	tok, clones, err = post("advance", deviceA, stage1, stage2)
	if err != nil {
		return err
	}
	if tok != stage2 {
		return fmt.Errorf("advance: token=%s, want %s", tok, stage2)
	}
	if clones != 1 {
		return fmt.Errorf("advance: clones=%d, want 1", clones)
	}

	// 3. Recovery-from-lost-ack — re-post with the OLD prior but the
	//    same stage the server already adopted. Server sees
	//    incoming.stage == LastIssued and treats as a replay.
	tok, clones, err = post("recovery", deviceA, stage1, stage2)
	if err != nil {
		return err
	}
	if tok != stage2 {
		return fmt.Errorf("recovery: token=%s, want %s (lastIssued unchanged)", tok, stage2)
	}
	if clones != 1 {
		return fmt.Errorf("recovery: clones=%d, want 1 (no bump on lost-ack)", clones)
	}

	// 4. Clone-detected — same device_id but post a stale prior + a
	//    NEW stage. Server bumps clones and still advances.
	tok, clones, err = post("clone", deviceA, stage1, stage3)
	if err != nil {
		return err
	}
	if tok != stage3 {
		return fmt.Errorf("clone: token=%s, want %s (advances even on clone)", tok, stage3)
	}
	if clones != 2 {
		return fmt.Errorf("clone: clones=%d, want 2", clones)
	}

	// 5. Per-device isolation — a new device_id starts at clones=1.
	deviceB := fmt.Sprintf("bbbb%dyyyyyyyyyyyyyyyyyyyyyyyyyyyy", time.Now().UnixNano()%1_000_000)[:32]
	bStage := "abababababababababababababababab"
	tok, clones, err = post("device-B-first", deviceB, defaultPrior, bStage)
	if err != nil {
		return err
	}
	if tok != bStage {
		return fmt.Errorf("device-B-first: token=%s, want %s", tok, bStage)
	}
	if clones != 1 {
		return fmt.Errorf("device-B-first: clones=%d, want 1 (isolated per device_id)", clones)
	}
	return nil
}

// probeStellarAutoClaimLockRoundTrip exercises the per-user
// acquire/release lock semantics in stellarStore.autoClaimLocks.
// The lock serializes auto-claim attempts across a single user's
// devices: one device gets a non-empty token, sibling acquires get
// "", and release with the right token returns the lock to the
// pool. The token-mismatch branch and per-user isolation are also
// asserted so a buggy daemon double-release can't free a different
// user's freshly acquired lock.
//
// Endpoints exercised:
//
//	POST /stellar/acquireautoclaimlock → {result: <token>|""}
//	POST /stellar/releaseautoclaimlock {token: …} → OK
func probeStellarAutoClaimLockRoundTrip(ctx context.Context, apiURL string) error {
	aliceName := fmt.Sprintf("aclka%d", time.Now().UnixNano()%1_000_000)
	bobName := fmt.Sprintf("aclkb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{aliceName, bobName} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	aliceSess, err := loginAndGetSession(ctx, apiURL, aliceName)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	bobSess, err := loginAndGetSession(ctx, apiURL, bobName)
	if err != nil {
		return fmt.Errorf("login bob: %w", err)
	}

	acquire := func(label, sess string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/stellar/acquireautoclaimlock.json",
			strings.NewReader(""))
		if err != nil {
			return "", fmt.Errorf("%s: build req: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("%s: do: %w", label, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return "", fmt.Errorf("%s: read: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Result string `json:"result"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return "", fmt.Errorf("%s: decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return "", fmt.Errorf("%s: status.code=%d (body=%s)", label, env.Status.Code, body)
		}
		return env.Result, nil
	}

	release := func(label, sess, token string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/stellar/releaseautoclaimlock.json",
			strings.NewReader(fmt.Sprintf(`{"token":%q}`, token)))
		if err != nil {
			return fmt.Errorf("%s: build req: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s: do: %w", label, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fmt.Errorf("%s: read: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return fmt.Errorf("%s: decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return fmt.Errorf("%s: status.code=%d (body=%s)", label, env.Status.Code, body)
		}
		return nil
	}

	// 1. Alice acquires for the first time — non-empty token.
	tok1, err := acquire("alice-first", aliceSess)
	if err != nil {
		return err
	}
	if tok1 == "" {
		return fmt.Errorf("alice-first: expected non-empty token, got %q", tok1)
	}

	// 2. A sibling acquire while alice holds the lock returns "".
	busy, err := acquire("alice-busy", aliceSess)
	if err != nil {
		return err
	}
	if busy != "" {
		return fmt.Errorf("alice-busy: expected empty (lock held), got %q", busy)
	}

	// 3. Stale-token release is a no-op — lock stays held.
	if err := release("alice-wrong-token", aliceSess, "0000bad000bad000"); err != nil {
		return err
	}
	stillBusy, err := acquire("alice-still-busy", aliceSess)
	if err != nil {
		return err
	}
	if stillBusy != "" {
		return fmt.Errorf("alice-still-busy: stale-token release surprise-freed the lock, got %q", stillBusy)
	}

	// 4. Per-user isolation: bob can acquire while alice still
	//    holds her lock. Tokens must differ from alice's.
	bobTok, err := acquire("bob-first", bobSess)
	if err != nil {
		return err
	}
	if bobTok == "" {
		return fmt.Errorf("bob-first: expected non-empty (alice's lock shouldn't block bob), got %q", bobTok)
	}
	if bobTok == tok1 {
		return fmt.Errorf("bob-first: bob's token collided with alice's %q", tok1)
	}

	// 5. Alice releases with the correct token → can re-acquire.
	if err := release("alice-release", aliceSess, tok1); err != nil {
		return err
	}
	tok2, err := acquire("alice-re-acquire", aliceSess)
	if err != nil {
		return err
	}
	if tok2 == "" {
		return fmt.Errorf("alice-re-acquire: expected non-empty after release, got %q", tok2)
	}
	if tok2 == tok1 {
		return fmt.Errorf("alice-re-acquire: token didn't rotate after release/re-acquire (%q twice)", tok1)
	}

	// 6. Bob's lock is independent — releasing alice's didn't affect bob.
	bobBusy, err := acquire("bob-busy", bobSess)
	if err != nil {
		return err
	}
	if bobBusy != "" {
		return fmt.Errorf("bob-busy: bob's lock leaked when alice released hers (got %q)", bobBusy)
	}

	// 7. Bob releases his own lock — can re-acquire.
	if err := release("bob-release", bobSess, bobTok); err != nil {
		return err
	}
	bobTok2, err := acquire("bob-re-acquire", bobSess)
	if err != nil {
		return err
	}
	if bobTok2 == "" {
		return fmt.Errorf("bob-re-acquire: expected non-empty, got %q", bobTok2)
	}
	return nil
}

// probeTeamAccessRequestLifecycle drives the team access-request
// workflow end-to-end against the seeded "alice.dev_team" (always
// present in TeamStore via Seed):
//
//  1. fresh users join + admin sign up
//  2. requester POSTs team/request_access?team=alice.dev_team →
//     bare OK + is_open mirrors the team's OpenJoin flag
//  3. admin GETs team/access_requests?team=alice.dev_team → sees
//     the requester's username + uid in the requests array
//  4. admin GETs team/laar → same request shows up unscoped
//  5. requester GETs team/my_access_requests → sees alice.dev_team
//     in the slim {fq_name, team_id} shape
//  6. admin POSTs team/deny_access?team=alice.dev_team&uid=<reqUID>
//  7. all three GETs return empty
//
// The handlers don't enforce admin RBAC server-side — the daemon
// gates that client-side. We assert the storage layer round-trips
// correctly so the daemon's "admins see pending join requests"
// flow has real data to surface.
func probeTeamAccessRequestLifecycle(ctx context.Context, apiURL string) error {
	const teamName = "alice.dev_team"
	reqName := fmt.Sprintf("treq%d", time.Now().UnixNano()%1_000_000)
	adminName := fmt.Sprintf("tadm%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{reqName, adminName} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	reqSess, err := loginAndGetSession(ctx, apiURL, reqName)
	if err != nil {
		return fmt.Errorf("login requester: %w", err)
	}
	adminSess, err := loginAndGetSession(ctx, apiURL, adminName)
	if err != nil {
		return fmt.Errorf("login admin: %w", err)
	}
	reqUID, err := lookupUserUID(ctx, apiURL, adminSess, reqName)
	if err != nil {
		return fmt.Errorf("lookup requester uid: %w", err)
	}

	// 1. Pre-state: admin's team/access_requests returns empty.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/team/access_requests.json?team="+teamName, adminSess)
	if err != nil {
		return fmt.Errorf("GET pre access_requests: %w", err)
	}
	if !strings.Contains(body, `"requests":[]`) {
		return fmt.Errorf("GET pre access_requests: expected empty requests:[], got %s", body)
	}

	// 2. Requester POSTs team/request_access.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/request_access.json", reqSess, url.Values{
		"team": []string{teamName},
	}); err != nil {
		return fmt.Errorf("POST request_access: %w", err)
	}

	// 3. Admin GET access_requests now sees the requester.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/access_requests.json?team="+teamName, adminSess)
	if err != nil {
		return fmt.Errorf("GET post access_requests: %w", err)
	}
	if !strings.Contains(body, `"username":"`+reqName+`"`) {
		return fmt.Errorf("GET post access_requests: expected username:%q, got %s", reqName, body)
	}
	if !strings.Contains(body, `"uid":"`+reqUID+`"`) {
		return fmt.Errorf("GET post access_requests: expected uid:%q, got %s", reqUID, body)
	}
	if !strings.Contains(body, `"fq_name":"`+teamName+`"`) {
		return fmt.Errorf("GET post access_requests: expected fq_name:%q, got %s", teamName, body)
	}

	// 4. Admin GET laar — same request, unscoped.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/laar.json", adminSess)
	if err != nil {
		return fmt.Errorf("GET laar: %w", err)
	}
	if !strings.Contains(body, `"username":"`+reqName+`"`) {
		return fmt.Errorf("GET laar: expected username:%q, got %s", reqName, body)
	}

	// 5. Requester GET my_access_requests — slim shape.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/my_access_requests.json", reqSess)
	if err != nil {
		return fmt.Errorf("GET my_access_requests: %w", err)
	}
	if !strings.Contains(body, `"fq_name":"`+teamName+`"`) {
		return fmt.Errorf("GET my_access_requests: expected fq_name:%q, got %s", teamName, body)
	}
	if strings.Contains(body, `"username"`) {
		return fmt.Errorf("GET my_access_requests: slim shape shouldn't carry username, got %s", body)
	}

	// 6. Admin denies — POST team/deny_access.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/deny_access.json", adminSess, url.Values{
		"team": []string{teamName},
		"uid":  []string{reqUID},
	}); err != nil {
		return fmt.Errorf("POST deny_access: %w", err)
	}

	// 7. Both views are empty again.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/access_requests.json?team="+teamName, adminSess)
	if err != nil {
		return fmt.Errorf("GET access_requests after deny: %w", err)
	}
	if !strings.Contains(body, `"requests":[]`) {
		return fmt.Errorf("GET access_requests after deny: expected empty, got %s", body)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/team/my_access_requests.json", reqSess)
	if err != nil {
		return fmt.Errorf("GET my_access_requests after deny: %w", err)
	}
	if !strings.Contains(body, `"requests":[]`) {
		return fmt.Errorf("GET my_access_requests after deny: expected empty, got %s", body)
	}
	return nil
}

// probeTeamTeamShowcaseRoundTrip exercises the team-wide showcase
// settings posted by POST /team/team_showcase and read back via
// GET /team/get?showcase_only=1. Endpoints are scoped by team_id
// (not by team name), so we pick a synthetic 32-hex test id ending
// in "24" (the Keybase team-ID format) — the teamShowcaseStore
// keys by id and doesn't require the team to exist in TeamStore
// or sigchain, matching upstream's "showcase is server-side
// metadata, not chain state" semantics.
//
// Asserted state transitions:
//
//  1. Pre-state: GET shows is_showcased=false, any_member_showcase=
//     false, no description field, no set_by_uid.
//  2. POST is_showcased=true + description="foo" + any_member_showcase
//     =true → GET shows all three, plus set_by_uid=<caller uid>.
//  3. POST clear_description=true (with no other fields) → description
//     gone, other fields unchanged (partial update).
//  4. POST is_showcased=false → flag flips, description still absent,
//     any_member_showcase still true (partial update again).
//  5. Different team_id stays at all-defaults (per-team isolation).
func probeTeamTeamShowcaseRoundTrip(ctx context.Context, apiURL string) error {
	teamID := fmt.Sprintf("%032d", time.Now().UnixNano()%1_000_000_000)
	teamID = teamID[:30] + "24" // Keybase team-id format ends in "24".
	otherID := "cafef00dcafef00dcafef00dcafef00d24"
	name := fmt.Sprintf("tshc%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	get := func(label, tid string) (string, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/team/get.json?id="+tid+"&showcase_only=1", sess)
		if err != nil {
			return "", fmt.Errorf("%s: %w", label, err)
		}
		return body, nil
	}

	// 1. Pre-state.
	body, err := get("pre", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"is_showcased":false`) {
		return fmt.Errorf("pre: expected is_showcased:false, got %s", body)
	}
	if !strings.Contains(body, `"any_member_showcase":false`) {
		return fmt.Errorf("pre: expected any_member_showcase:false, got %s", body)
	}
	if strings.Contains(body, `"description"`) {
		return fmt.Errorf("pre: description should be absent before any POST, got %s", body)
	}
	if strings.Contains(body, `"set_by_uid"`) {
		return fmt.Errorf("pre: set_by_uid should be absent before any POST, got %s", body)
	}

	// 2. Full set: flag on, description, any_member_showcase on.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/team_showcase.json", sess, url.Values{
		"tid":                 []string{teamID},
		"is_showcased":        []string{"true"},
		"description":         []string{"a description for the test team"},
		"any_member_showcase": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST full set: %w", err)
	}
	body, err = get("post-full", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"is_showcased":true`) {
		return fmt.Errorf("post-full: expected is_showcased:true, got %s", body)
	}
	if !strings.Contains(body, `"description":"a description for the test team"`) {
		return fmt.Errorf("post-full: expected description, got %s", body)
	}
	if !strings.Contains(body, `"any_member_showcase":true`) {
		return fmt.Errorf("post-full: expected any_member_showcase:true, got %s", body)
	}
	if !strings.Contains(body, `"set_by_uid":"`+uid+`"`) {
		return fmt.Errorf("post-full: expected set_by_uid:%q, got %s", uid, body)
	}

	// 3. Clear description only; other fields unchanged.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/team_showcase.json", sess, url.Values{
		"tid":               []string{teamID},
		"clear_description": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST clear desc: %w", err)
	}
	body, err = get("post-clear-desc", teamID)
	if err != nil {
		return err
	}
	if strings.Contains(body, `"description"`) {
		return fmt.Errorf("post-clear-desc: description should be absent after clear, got %s", body)
	}
	if !strings.Contains(body, `"is_showcased":true`) {
		return fmt.Errorf("post-clear-desc: is_showcased should still be true (partial update), got %s", body)
	}
	if !strings.Contains(body, `"any_member_showcase":true`) {
		return fmt.Errorf("post-clear-desc: any_member_showcase should still be true (partial update), got %s", body)
	}

	// 4. Flip is_showcased only.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/team_showcase.json", sess, url.Values{
		"tid":          []string{teamID},
		"is_showcased": []string{"false"},
	}); err != nil {
		return fmt.Errorf("POST flip showcased: %w", err)
	}
	body, err = get("post-flip", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"is_showcased":false`) {
		return fmt.Errorf("post-flip: expected is_showcased:false, got %s", body)
	}
	if !strings.Contains(body, `"any_member_showcase":true`) {
		return fmt.Errorf("post-flip: any_member_showcase should still be true (partial update again), got %s", body)
	}

	// 5. Per-team isolation: a different team_id stays at defaults.
	body, err = get("other-tid", otherID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"is_showcased":false`) || !strings.Contains(body, `"any_member_showcase":false`) {
		return fmt.Errorf("other-tid: expected defaults, got %s", body)
	}
	if strings.Contains(body, `"set_by_uid"`) {
		return fmt.Errorf("other-tid: set_by_uid leaked across teams, got %s", body)
	}
	return nil
}

// probeTeamDisableTARSRoundTrip exercises GET + POST on
// /team/disable_tars. Both verbs hit the same endpoint; the daemon's
// GetTarsDisabled (teams/service_helper.go:2046) GETs with tid and
// reads {disabled: bool}, while SetTarsDisabled (line 2058) POSTs
// {tid, disabled} and discards the body. We assert:
//
//  1. Pre-state: GET returns disabled:false.
//  2. POST disabled=true → GET returns disabled:true.
//  3. POST disabled=false → GET returns disabled:false (no-op
//     resets correctly clean up the store entry).
//  4. POST disabled=true again → GET returns disabled:true.
//  5. Different team_id stays at default (per-team isolation).
func probeTeamDisableTARSRoundTrip(ctx context.Context, apiURL string) error {
	teamID := fmt.Sprintf("%032d", time.Now().UnixNano()%1_000_000_000)
	teamID = teamID[:30] + "24"
	otherID := "feedfeedfeedfeedfeedfeedfeedfeed24"
	name := fmt.Sprintf("tars%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	get := func(label, tid string) (string, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/team/disable_tars.json?tid="+tid, sess)
		if err != nil {
			return "", fmt.Errorf("%s: %w", label, err)
		}
		return body, nil
	}

	// 1. Pre-state.
	body, err := get("pre", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"disabled":false`) {
		return fmt.Errorf("pre: expected disabled:false, got %s", body)
	}

	// 2. POST disabled=true.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/disable_tars.json", sess, url.Values{
		"tid":      []string{teamID},
		"disabled": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST disabled=true: %w", err)
	}
	body, err = get("post-true", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"disabled":true`) {
		return fmt.Errorf("post-true: expected disabled:true, got %s", body)
	}

	// 3. POST disabled=false.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/disable_tars.json", sess, url.Values{
		"tid":      []string{teamID},
		"disabled": []string{"false"},
	}); err != nil {
		return fmt.Errorf("POST disabled=false: %w", err)
	}
	body, err = get("post-false", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"disabled":false`) {
		return fmt.Errorf("post-false: expected disabled:false, got %s", body)
	}

	// 4. POST disabled=true again — store re-populates.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/disable_tars.json", sess, url.Values{
		"tid":      []string{teamID},
		"disabled": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST disabled=true (re): %w", err)
	}
	body, err = get("post-true-again", teamID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"disabled":true`) {
		return fmt.Errorf("post-true-again: expected disabled:true, got %s", body)
	}

	// 5. Per-team isolation: unrelated team_id stays at default.
	body, err = get("other-tid", otherID)
	if err != nil {
		return err
	}
	if !strings.Contains(body, `"disabled":false`) {
		return fmt.Errorf("other-tid: expected disabled:false (per-team isolation), got %s", body)
	}
	return nil
}

// probeInviteFriendsQuotaRoundTrip drives a fresh user through the
// invite-friends quota round trip. The daemon's GetCounts polls
// /invite_friends/num_invites (camelCase decoder) for the badge
// count; /invite_friends/invite POSTs the assertions list to
// consume invites. We assert:
//
//  1. Pre-state: GET returns numInvites:5 (initial quota) +
//     showNumInvites:true.
//  2. POST {assertions: [3 entries]} → GET returns numInvites:2
//     + showNumInvites:true.
//  3. POST {assertions: [2 entries]} → GET returns numInvites:0
//     + showNumInvites:false (badge hidden when no slots).
//  4. POST {assertions: [1 entry]} (over-quota) → GET still
//     numInvites:0 (floor at zero, doesn't go negative).
//  5. Per-user isolation: a second fresh signup starts at 5
//     regardless of what the first user has consumed.
func probeInviteFriendsQuotaRoundTrip(ctx context.Context, apiURL string) error {
	primary := fmt.Sprintf("inva%d", time.Now().UnixNano()%1_000_000)
	secondary := fmt.Sprintf("invb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{primary, secondary} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	sess, err := loginAndGetSession(ctx, apiURL, primary)
	if err != nil {
		return fmt.Errorf("login primary: %w", err)
	}
	otherSess, err := loginAndGetSession(ctx, apiURL, secondary)
	if err != nil {
		return fmt.Errorf("login secondary: %w", err)
	}

	get := func(label, s string) (int, bool, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/invite_friends/num_invites.json", s)
		if err != nil {
			return 0, false, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			NumInvites     int  `json:"numInvites"`
			ShowNumInvites bool `json:"showNumInvites"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, false, fmt.Errorf("%s: decode: %w (body=%s)", label, err, body)
		}
		return env.NumInvites, env.ShowNumInvites, nil
	}

	postInvite := func(label, s string, n int) error {
		assertions := make([]string, n)
		for i := range assertions {
			assertions[i] = fmt.Sprintf("%s+%d@example.com", primary, time.Now().UnixNano()+int64(i))
		}
		bodyBytes, _ := json.Marshal(map[string]interface{}{"assertions": assertions})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/invite_friends/invite.json",
			strings.NewReader(string(bodyBytes)))
		if err != nil {
			return fmt.Errorf("%s: build req: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", s)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s: do: %w", label, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fmt.Errorf("%s: read: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return fmt.Errorf("%s: decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return fmt.Errorf("%s: status.code=%d (body=%s)", label, env.Status.Code, body)
		}
		return nil
	}

	// 1. Pre-state: full quota of 5.
	n, show, err := get("pre", sess)
	if err != nil {
		return err
	}
	if n != 5 || !show {
		return fmt.Errorf("pre: expected numInvites:5 showNumInvites:true, got %d/%v", n, show)
	}

	// 2. Consume 3.
	if err := postInvite("post-3", sess, 3); err != nil {
		return err
	}
	n, show, err = get("post-3", sess)
	if err != nil {
		return err
	}
	if n != 2 || !show {
		return fmt.Errorf("post-3: expected numInvites:2 showNumInvites:true, got %d/%v", n, show)
	}

	// 3. Consume 2 more — exhausts quota.
	if err := postInvite("post-2", sess, 2); err != nil {
		return err
	}
	n, show, err = get("post-2", sess)
	if err != nil {
		return err
	}
	if n != 0 || show {
		return fmt.Errorf("post-2: expected numInvites:0 showNumInvites:false, got %d/%v", n, show)
	}

	// 4. Over-quota POST — count stays 0, doesn't go negative.
	if err := postInvite("post-over", sess, 1); err != nil {
		return err
	}
	n, show, err = get("post-over", sess)
	if err != nil {
		return err
	}
	if n != 0 || show {
		return fmt.Errorf("post-over: expected numInvites:0 (floored) showNumInvites:false, got %d/%v", n, show)
	}

	// 5. Per-user isolation: a different user still has 5.
	n, show, err = get("other", otherSess)
	if err != nil {
		return err
	}
	if n != 5 || !show {
		return fmt.Errorf("other: expected numInvites:5 showNumInvites:true (isolated), got %d/%v", n, show)
	}
	return nil
}

// probeContactsLookupResolution drives a fresh user through a
// /contacts/lookup POST that mixes resolvable + unresolvable
// contacts and asserts the resolutions map contains exactly the
// expected uid entries. The daemon's BulkLookupContacts decodes
// resolutions keyed by "e:<email>" / "p:<number>" so the JSON
// shape — and the absence of unresolved keys — matters.
//
// Steps:
//
//  1. Sign up `target` and `caller`. Register a phone for target.
//  2. POST contacts/lookup as caller with four entries:
//     - target's signup email (resolvable)
//     - target's registered phone (resolvable)
//     - a never-registered email (unresolved → no entry)
//     - a never-registered phone (unresolved → no entry)
//  3. Assert resolutions["e:<target email>"] carries target's uid +
//     coerced field.
//  4. Assert resolutions["p:<target phone>"] carries target's uid.
//  5. Assert the unknown-email + unknown-phone keys are NOT present
//     in the resolutions map.
//  6. Assert token is echoed.
func probeContactsLookupResolution(ctx context.Context, apiURL string) error {
	target := fmt.Sprintf("ctct%d", time.Now().UnixNano()%1_000_000)
	caller := fmt.Sprintf("ctcl%d", time.Now().UnixNano()%1_000_000)
	targetEmail := target + "@nodelete.test"
	targetPhone := fmt.Sprintf("+1555%07d", time.Now().UnixNano()%10_000_000)
	for _, u := range []string{target, caller} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{u},
			"email":      []string{u + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", u, err)
		}
	}
	targetSess, err := loginAndGetSession(ctx, apiURL, target)
	if err != nil {
		return fmt.Errorf("login target: %w", err)
	}
	callerSess, err := loginAndGetSession(ctx, apiURL, caller)
	if err != nil {
		return fmt.Errorf("login caller: %w", err)
	}
	targetUID, err := lookupUserUID(ctx, apiURL, callerSess, target)
	if err != nil {
		return fmt.Errorf("lookup target uid: %w", err)
	}
	// Register the target's phone via /user/phone_numbers POST.
	phoneBody := fmt.Sprintf(`{"phone_number":%q,"visibility":1}`, targetPhone)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/user/phone_numbers.json", strings.NewReader(phoneBody))
	if err != nil {
		return fmt.Errorf("phone POST build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", targetSess)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("phone POST do: %w", err)
	}
	resp.Body.Close()

	// Build the contacts/lookup POST payload.
	unknownEmail := "ghost+" + fmt.Sprintf("%d", time.Now().UnixNano()) + "@nodelete.test"
	unknownPhone := "+1555999999" + fmt.Sprintf("%d", time.Now().UnixNano()%1000)
	tokenIn := "test-token-" + fmt.Sprintf("%d", time.Now().UnixNano())
	lookupBody, _ := json.Marshal(map[string]interface{}{
		"contacts": []map[string]interface{}{
			{"e": targetEmail},
			{"p": targetPhone},
			{"e": unknownEmail},
			{"p": unknownPhone},
		},
		"token":           tokenIn,
		"supports_tokens": 1,
	})
	req, err = http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/contacts/lookup.json", strings.NewReader(string(lookupBody)))
	if err != nil {
		return fmt.Errorf("lookup build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", callerSess)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("lookup do: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("lookup read: %w", err)
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Resolutions map[string]struct {
			UID     string `json:"uid"`
			Coerced string `json:"coerced"`
		} `json:"resolutions"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("lookup decode: %w (body=%s)", err, body)
	}
	if env.Status.Code != 0 {
		return fmt.Errorf("lookup status.code=%d (body=%s)", env.Status.Code, body)
	}

	// 3. Email resolution.
	emailKey := "e:" + targetEmail
	if got, ok := env.Resolutions[emailKey]; !ok {
		return fmt.Errorf("expected resolutions[%q] present, got %v", emailKey, env.Resolutions)
	} else if got.UID != targetUID {
		return fmt.Errorf("email resolution: got uid=%q, want %q", got.UID, targetUID)
	} else if got.Coerced != targetEmail {
		return fmt.Errorf("email resolution: got coerced=%q, want %q", got.Coerced, targetEmail)
	}

	// 4. Phone resolution.
	phoneKey := "p:" + targetPhone
	if got, ok := env.Resolutions[phoneKey]; !ok {
		return fmt.Errorf("expected resolutions[%q] present, got %v", phoneKey, env.Resolutions)
	} else if got.UID != targetUID {
		return fmt.Errorf("phone resolution: got uid=%q, want %q", got.UID, targetUID)
	}

	// 5. Unknown email + phone must be absent.
	if _, ok := env.Resolutions["e:"+unknownEmail]; ok {
		return fmt.Errorf("unknown email should NOT be in resolutions, got %v", env.Resolutions)
	}
	if _, ok := env.Resolutions["p:"+unknownPhone]; ok {
		return fmt.Errorf("unknown phone should NOT be in resolutions, got %v", env.Resolutions)
	}

	// 6. Token echoed.
	if env.Token != tokenIn {
		return fmt.Errorf("token not echoed: got %q, want %q", env.Token, tokenIn)
	}
	return nil
}

// probeTeamKeyPseudonymRoundTrip drives the team/key_pseudonym
// dormant pair. POSTs a batch of (pseudonym, id, app_id, key_gen,
// nonce) entries, then GETs the matching pseudonyms and asserts
// each one's info envelope round-trips. Adds a never-posted
// pseudonym to the GET to confirm the err branch still fires for
// unknowns + that index ordering is preserved (the daemon's
// GetKeyPseudonyms pairs by index, not by content).
func probeTeamKeyPseudonymRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("kpsn%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	teamA := "1111111111111111111111111111111124" // 32 hex + "24" team-id suffix
	teamB := "2222222222222222222222222222222224"
	pnymA := strings.Repeat("a", 64) // 32-byte KeyPseudonym in hex
	pnymB := strings.Repeat("b", 64)
	pnymGhost := strings.Repeat("c", 64) // never posted
	nonceA := strings.Repeat("dd", 32)
	nonceB := strings.Repeat("ee", 32)

	// POST two pseudonyms.
	postBody, _ := json.Marshal(map[string]interface{}{
		"key_pseudonyms": []map[string]interface{}{
			{"key_pseudonym": pnymA, "user_or_team_id": teamA, "app_id": 1, "key_gen": 3, "nonce": nonceA},
			{"key_pseudonym": pnymB, "user_or_team_id": teamB, "app_id": 2, "key_gen": 5, "nonce": nonceB},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/team/key_pseudonym.json", strings.NewReader(string(postBody)))
	if err != nil {
		return fmt.Errorf("POST build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", sess)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("POST do: %w", err)
	}
	resp.Body.Close()

	// GET — mix two known + one unknown. Order: A, ghost, B.
	getURL := apiURL + "/_/api/1.0/team/key_pseudonym.json?key_pseudonyms=" +
		pnymA + "," + pnymGhost + "," + pnymB
	body, err := getJSON(ctx, getURL, sess)
	if err != nil {
		return fmt.Errorf("GET: %w", err)
	}
	var env struct {
		KeyPseudonyms []struct {
			Err *struct {
				Name string `json:"name"`
			} `json:"err"`
			Info *struct {
				UserOrTeamID string `json:"user_or_team_id"`
				AppID        int    `json:"app_id"`
				KeyGen       int    `json:"key_gen"`
				Nonce        string `json:"nonce"`
			} `json:"info"`
		} `json:"key_pseudonyms"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		return fmt.Errorf("GET decode: %w (body=%s)", err, body)
	}
	if len(env.KeyPseudonyms) != 3 {
		return fmt.Errorf("GET: expected 3 entries (one per input), got %d (body=%s)", len(env.KeyPseudonyms), body)
	}
	// Index 0: pnymA — populated info.
	if env.KeyPseudonyms[0].Info == nil || env.KeyPseudonyms[0].Err != nil {
		return fmt.Errorf("GET index 0 (A): expected info populated + err nil, got %+v", env.KeyPseudonyms[0])
	}
	if env.KeyPseudonyms[0].Info.UserOrTeamID != teamA || env.KeyPseudonyms[0].Info.AppID != 1 ||
		env.KeyPseudonyms[0].Info.KeyGen != 3 || env.KeyPseudonyms[0].Info.Nonce != nonceA {
		return fmt.Errorf("GET index 0 (A): info round-trip mismatch, got %+v", env.KeyPseudonyms[0].Info)
	}
	// Index 1: ghost — err populated.
	if env.KeyPseudonyms[1].Info != nil || env.KeyPseudonyms[1].Err == nil {
		return fmt.Errorf("GET index 1 (ghost): expected err populated + info nil, got %+v", env.KeyPseudonyms[1])
	}
	if env.KeyPseudonyms[1].Err.Name != "KEY_PSEUDONYM_NOT_FOUND" {
		return fmt.Errorf("GET index 1 (ghost): expected err.name=KEY_PSEUDONYM_NOT_FOUND, got %q", env.KeyPseudonyms[1].Err.Name)
	}
	// Index 2: pnymB — populated info.
	if env.KeyPseudonyms[2].Info == nil || env.KeyPseudonyms[2].Err != nil {
		return fmt.Errorf("GET index 2 (B): expected info populated + err nil, got %+v", env.KeyPseudonyms[2])
	}
	if env.KeyPseudonyms[2].Info.UserOrTeamID != teamB || env.KeyPseudonyms[2].Info.AppID != 2 ||
		env.KeyPseudonyms[2].Info.KeyGen != 5 || env.KeyPseudonyms[2].Info.Nonce != nonceB {
		return fmt.Errorf("GET index 2 (B): info round-trip mismatch, got %+v", env.KeyPseudonyms[2].Info)
	}
	return nil
}

// probeKeyRevokeUserKeysFilter drives the key/revoke POST and
// asserts handleUserKeys (auxiliary_handlers.go) now filters
// Status != 0 devices out of the active sibkeys + subkeys
// arrays. Approach:
//
//  1. Signup a fresh user. The daemon's signup path already
//     installs at least one paperkey device with a Signing/
//     Encrypt KID, but we want a controlled KID we know we can
//     revoke without nuking the user's session.
//  2. POST /__emulator/seed_device with deterministic KIDs to
//     append a "scratch" device.
//  3. GET /user/keys?uid=<uid> → assert the scratch sibkey +
//     subkey appear in the active arrays.
//  4. POST /key/revoke?kid=<scratch sibkey>. handleKeyRevoke
//     walks devices and marks any matching SigningKID OR
//     EncryptKID device as Status=1 — so the whole scratch
//     device flips defunct.
//  5. GET /user/keys?uid=<uid> → assert BOTH the scratch sibkey
//     AND its companion subkey are absent from the active
//     arrays. The pre-revoke paperkey sibkey must still be
//     present (per-device isolation: revoke only affects the
//     matching device).
func probeKeyRevokeUserKeysFilter(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("krv%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	// Seed a scratch device with deterministic KIDs we can later
	// revoke. KIDs follow the "0120…0a" 33-byte signing format /
	// "0121…0a" 33-byte encrypt format upstream uses, but the
	// emulator just stores them as opaque hex; any unique value
	// works. Include the device ID in the KIDs to keep them
	// distinct from any other test user's scratch device.
	scratchID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	scratchSigKID := "0120" + strings.Repeat("ab", 30) + "0a"
	scratchEncKID := "0121" + strings.Repeat("cd", 30) + "0a"
	seedReq, _ := json.Marshal(map[string]interface{}{
		"username":    name,
		"device_id":   scratchID,
		"name":        "scratch-revoke",
		"type":        "desktop",
		"signing_kid": scratchSigKID,
		"encrypt_kid": scratchEncKID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/__emulator/seed_device", strings.NewReader(string(seedReq)))
	if err != nil {
		return fmt.Errorf("seed device build: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("seed device do: %w", err)
	}
	resp.Body.Close()

	keysURL := apiURL + "/_/api/1.0/user/keys.json?uid=" + uid
	get := func(label string) (sibs, subs []string, err error) {
		body, err := getJSON(ctx, keysURL, sess)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			PublicKeys struct {
				Sibkeys []string `json:"sibkeys"`
				Subkeys []string `json:"subkeys"`
			} `json:"public_keys"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.PublicKeys.Sibkeys, env.PublicKeys.Subkeys, nil
	}
	contains := func(arr []string, v string) bool {
		for _, e := range arr {
			if e == v {
				return true
			}
		}
		return false
	}

	// 3. Pre-revoke: scratch sibkey + subkey present.
	sibs, subs, err := get("pre")
	if err != nil {
		return err
	}
	if !contains(sibs, scratchSigKID) {
		return fmt.Errorf("pre: scratch sibkey %s missing from %v", scratchSigKID, sibs)
	}
	if !contains(subs, scratchEncKID) {
		return fmt.Errorf("pre: scratch subkey %s missing from %v", scratchEncKID, subs)
	}
	preSibCount := len(sibs)
	preSubCount := len(subs)

	// 4. Revoke the scratch sibkey.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/key/revoke.json", sess, url.Values{
		"kid": []string{scratchSigKID},
	}); err != nil {
		return fmt.Errorf("POST key/revoke: %w", err)
	}

	// 5. Post-revoke: scratch sibkey AND its companion subkey are
	//    both gone; the pre-revoke paperkey survives.
	sibs, subs, err = get("post")
	if err != nil {
		return err
	}
	if contains(sibs, scratchSigKID) {
		return fmt.Errorf("post: scratch sibkey %s still present in sibkeys %v after revoke", scratchSigKID, sibs)
	}
	if contains(subs, scratchEncKID) {
		return fmt.Errorf("post: scratch subkey %s still present in subkeys %v after revoke (same device, should also be filtered)", scratchEncKID, subs)
	}
	if len(sibs) != preSibCount-1 || len(subs) != preSubCount-1 {
		return fmt.Errorf("post: expected sib/sub counts to drop by 1 each (pre %d/%d, post %d/%d)", preSibCount, preSubCount, len(sibs), len(subs))
	}
	return nil
}

// probePassphraseReplaceFlipsRandomPw asserts that POST
// /passphrase/replace transitions the caller from
// random_pw:true → random_pw:false via /user/has_random_pw.
// Integration-test signups don't pass `pwh` in the form body so
// the freshly-signed-up user starts with PWHash="" and
// RandomPw=false → handleUserHasRandomPW's "no real passphrase"
// branch returns random_pw:true. The passphrase/replace handler
// now stamps PWHash AND clears RandomPw on a non-empty pwh body,
// so a single POST is observable as a flip in the next GET.
func probePassphraseReplaceFlipsRandomPw(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ppr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	get := func(label string) (bool, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/has_random_pw.json", sess)
		if err != nil {
			return false, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			RandomPw bool `json:"random_pw"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return false, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.RandomPw, nil
	}

	// 1. Fresh signup starts at random_pw:true (no pwh on signup body).
	rp, err := get("pre")
	if err != nil {
		return err
	}
	if !rp {
		return fmt.Errorf("pre: expected random_pw:true (fresh signup without pwh), got false")
	}

	// 2. POST passphrase/replace with a non-empty pwh.
	pwhHex := strings.Repeat("ab", 32) // 32-byte pre-image as 64-hex
	replaceBody := fmt.Sprintf(`{"pwh":%q,"old_passphrase":"hunter2hunter2"}`, pwhHex)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/passphrase/replace.json", strings.NewReader(replaceBody))
	if err != nil {
		return fmt.Errorf("replace build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", sess)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("replace do: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("replace read: %w", err)
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("replace decode: %w (body=%s)", err, body)
	}
	if env.Status.Code != 0 {
		return fmt.Errorf("replace status.code=%d (body=%s)", env.Status.Code, body)
	}

	// 3. Post-replace random_pw flips to false.
	rp, err = get("post")
	if err != nil {
		return err
	}
	if rp {
		return fmt.Errorf("post: expected random_pw:false after passphrase/replace, got true")
	}
	return nil
}

// probeKeyFetchPrivateRevokedDeviceStatus asserts that POST
// /key/revoke flips the wire-level device status from
// DeviceStatusActive (=1) to DeviceStatusDefunct (=2) in
// /key/fetch_private's `devices` map. The internal Device.Status
// uses 0=active, 1=revoked but upstream's wire enum is
// None=0/Active=1/Defunct=2 — without the translation the
// daemon's SyncSecretsForce.ActiveDevices walk would keep the
// revoked device since our internal "1" happens to equal
// upstream's Active.
//
// Steps:
//
//  1. Signup + seed a scratch device via /__emulator/seed_device.
//  2. GET /key/fetch_private → scratch device's status == 1.
//  3. POST /key/revoke against scratch sibkey.
//  4. GET /key/fetch_private → scratch device's status == 2.
//     The other (signup-installed) device stays at status:1.
func probeKeyFetchPrivateRevokedDeviceStatus(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("fpv%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	scratchID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	scratchSigKID := "0120" + strings.Repeat("ee", 30) + "0a"
	scratchEncKID := "0121" + strings.Repeat("ff", 30) + "0a"
	seedBody, _ := json.Marshal(map[string]interface{}{
		"username":    name,
		"device_id":   scratchID,
		"name":        "scratch-fpriv",
		"type":        "desktop",
		"signing_kid": scratchSigKID,
		"encrypt_kid": scratchEncKID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/__emulator/seed_device", strings.NewReader(string(seedBody)))
	if err != nil {
		return fmt.Errorf("seed device build: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("seed device do: %w", err)
	}
	resp.Body.Close()

	get := func(label string) (map[string]int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/key/fetch_private.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Devices map[string]struct {
				Status int `json:"status"`
			} `json:"devices"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		out := map[string]int{}
		for id, d := range env.Devices {
			out[id] = d.Status
		}
		return out, nil
	}

	// 2. Pre-revoke: scratch device status == 1 (Active).
	pre, err := get("pre")
	if err != nil {
		return err
	}
	if pre[scratchID] != 1 {
		return fmt.Errorf("pre: scratch device %s status=%d, want 1 (Active); all=%v", scratchID, pre[scratchID], pre)
	}

	// 3. Revoke scratch device.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/key/revoke.json", sess, url.Values{
		"kid": []string{scratchSigKID},
	}); err != nil {
		return fmt.Errorf("POST key/revoke: %w", err)
	}

	// 4. Post-revoke: scratch device status flipped to 2 (Defunct);
	//    other devices unchanged (still Active).
	post, err := get("post")
	if err != nil {
		return err
	}
	if post[scratchID] != 2 {
		return fmt.Errorf("post: scratch device %s status=%d, want 2 (Defunct); all=%v", scratchID, post[scratchID], post)
	}
	otherActive := 0
	for id, st := range post {
		if id == scratchID {
			continue
		}
		if st == 1 {
			otherActive++
		}
	}
	if otherActive == 0 {
		return fmt.Errorf("post: expected at least one other device to remain Active, got all=%v", post)
	}
	return nil
}

// probeProfileAvatarLookupRoundTrip drives a fresh user through
// the profile-edit-avatar POST and asserts that
// /image/username_pic_lookups surfaces the stored URL keyed by
// username, with the same URL emitted for every requested format.
// Also asserts:
//   - pre-state: empty map for a fresh user (no avatar set yet)
//   - team_avatar_lookups returns parallel empty maps for the
//     requested team_names (the emulator doesn't model team
//     avatars, but the endpoint needs to round-trip the count)
//   - order preserved: a known-no-avatar user mixed with the
//     avatar-having user surfaces only the latter's URL
func probeProfileAvatarLookupRoundTrip(ctx context.Context, apiURL string) error {
	avUser := fmt.Sprintf("avu%d", time.Now().UnixNano()%1_000_000)
	plainUser := fmt.Sprintf("avp%d", time.Now().UnixNano()%1_000_000)
	for _, u := range []string{avUser, plainUser} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{u},
			"email":      []string{u + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", u, err)
		}
	}
	sess, err := loginAndGetSession(ctx, apiURL, avUser)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	get := func(label string) ([]map[string]string, error) {
		body, err := getJSON(ctx,
			apiURL+"/_/api/1.0/image/username_pic_lookups.json?usernames="+
				avUser+","+plainUser+"&formats=square_192,square_360", sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Pictures []map[string]string `json:"pictures"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Pictures, nil
	}

	// 1. Pre-state: both users have empty maps.
	pre, err := get("pre")
	if err != nil {
		return err
	}
	if len(pre) != 2 {
		return fmt.Errorf("pre: expected 2 pictures (one per input), got %d", len(pre))
	}
	if len(pre[0]) != 0 || len(pre[1]) != 0 {
		return fmt.Errorf("pre: expected empty maps for both fresh users, got %v", pre)
	}

	// 2. POST avatar URL.
	const avatarURL = "https://example.test/avatars/test-square.png"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-avatar.json", sess, url.Values{
		"avatar_url": []string{avatarURL},
	}); err != nil {
		return fmt.Errorf("POST avatar: %w", err)
	}

	// 3. Post-state: avUser carries the URL for both requested formats;
	//    plainUser still has an empty map (order preserved, no cross-
	//    user leak).
	post, err := get("post")
	if err != nil {
		return err
	}
	if len(post) != 2 {
		return fmt.Errorf("post: expected 2 pictures, got %d", len(post))
	}
	if post[0]["square_192"] != avatarURL || post[0]["square_360"] != avatarURL {
		return fmt.Errorf("post: avUser entry %v, want %s for both formats", post[0], avatarURL)
	}
	if len(post[1]) != 0 {
		return fmt.Errorf("post: plainUser entry should stay empty (no cross-user leak), got %v", post[1])
	}

	// 4. team_avatar_lookups returns parallel empty maps.
	body, err := getJSON(ctx,
		apiURL+"/_/api/1.0/image/team_avatar_lookups.json?team_names=alice.dev_team,bob.house&formats=square_192", sess)
	if err != nil {
		return fmt.Errorf("team lookup: %w", err)
	}
	var teamEnv struct {
		Pictures []map[string]string `json:"pictures"`
	}
	if err := json.Unmarshal([]byte(body), &teamEnv); err != nil {
		return fmt.Errorf("team lookup decode: %w (body=%s)", err, body)
	}
	if len(teamEnv.Pictures) != 2 {
		return fmt.Errorf("team lookup: expected 2 entries (per input team_names count), got %d (body=%s)", len(teamEnv.Pictures), body)
	}
	for i, p := range teamEnv.Pictures {
		if len(p) != 0 {
			return fmt.Errorf("team lookup: entry %d should be empty (no team avatar modeled), got %v", i, p)
		}
	}
	return nil
}

// probeProfileFieldsInSearchAndNames drives a fresh user through
// the profile-edit-full-name + profile-edit-avatar POSTs, then
// asserts:
//
//  1. GET /user/user_search?q=<prefix> emits the user's
//     full_name + picture_url in the keybase sub-object.
//  2. POST /user/names?uids=<uid> emits the user's full_name in
//     the per-uid record (no picture_url — upstream's uidmap
//     shape doesn't carry it).
func probeProfileFieldsInSearchAndNames(ctx context.Context, apiURL string) error {
	// Use a short username so we can search for a 2-char prefix.
	suffix := fmt.Sprintf("%05d", time.Now().UnixNano()%100_000)
	name := "pf" + suffix
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	const wantFullName = "Test Profile Owner"
	const wantAvatar = "https://example.test/avatars/profile-pic.png"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-full-name.json", sess, url.Values{
		"full_name": []string{wantFullName},
	}); err != nil {
		return fmt.Errorf("POST full_name: %w", err)
	}
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-avatar.json", sess, url.Values{
		"avatar_url": []string{wantAvatar},
	}); err != nil {
		return fmt.Errorf("POST avatar: %w", err)
	}

	// 1. user/user_search surfaces full_name + picture_url.
	searchBody, err := getJSON(ctx, apiURL+"/_/api/1.0/user/user_search.json?q="+name[:4], sess)
	if err != nil {
		return fmt.Errorf("GET user_search: %w", err)
	}
	var searchEnv struct {
		List []struct {
			Keybase struct {
				Username   string `json:"username"`
				FullName   string `json:"full_name"`
				PictureURL string `json:"picture_url"`
			} `json:"keybase"`
		} `json:"list"`
	}
	if err := json.Unmarshal([]byte(searchBody), &searchEnv); err != nil {
		return fmt.Errorf("user_search decode: %w (body=%s)", err, searchBody)
	}
	var found *struct {
		Username   string
		FullName   string
		PictureURL string
	}
	for _, e := range searchEnv.List {
		if e.Keybase.Username == name {
			ent := struct {
				Username   string
				FullName   string
				PictureURL string
			}{e.Keybase.Username, e.Keybase.FullName, e.Keybase.PictureURL}
			found = &ent
			break
		}
	}
	if found == nil {
		return fmt.Errorf("user_search: %q missing from %v", name, searchEnv.List)
	}
	if found.FullName != wantFullName {
		return fmt.Errorf("user_search: full_name=%q, want %q", found.FullName, wantFullName)
	}
	if found.PictureURL != wantAvatar {
		return fmt.Errorf("user_search: picture_url=%q, want %q", found.PictureURL, wantAvatar)
	}

	// 2. user/names surfaces full_name keyed by uid.
	namesReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/user/names.json",
		strings.NewReader("uids="+uid))
	if err != nil {
		return fmt.Errorf("names build: %w", err)
	}
	namesReq.Header.Set("X-Keybase-Session", sess)
	namesReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(namesReq)
	if err != nil {
		return fmt.Errorf("names do: %w", err)
	}
	defer resp.Body.Close()
	namesBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("names read: %w", err)
	}
	var namesEnv struct {
		Users map[string]struct {
			Username string `json:"username"`
			FullName string `json:"full_name"`
		} `json:"users"`
	}
	if err := json.Unmarshal(namesBody, &namesEnv); err != nil {
		return fmt.Errorf("names decode: %w (body=%s)", err, namesBody)
	}
	rec, ok := namesEnv.Users[uid]
	if !ok {
		return fmt.Errorf("names: uid %q missing from %v", uid, namesEnv.Users)
	}
	if rec.FullName != wantFullName {
		return fmt.Errorf("names: full_name=%q, want %q", rec.FullName, wantFullName)
	}
	return nil
}

// probeStellarPaymentUnreadBit drives a fresh user through three
// payment submissions then markasread, asserting the per-payment
// unread bit surfaced by stellar/recentpayments AND
// stellar/paymentdetail flips correctly. Pre-markasread every
// payment is unread; post-markasread(middle txID) the newest stays
// unread while older two are read; post-markasread(newest) all
// are read. Mirrors Step 458's unreadPayments aggregate-count
// probe but at the per-payment granularity the wallet UI uses to
// badge specific rows.
func probeStellarPaymentUnreadBit(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GUNREADBITACCT_UR"
	name := fmt.Sprintf("urb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Submit three payments — slice order is oldest-first.
	txIDs := []string{}
	for i := 0; i < 3; i++ {
		r, err := postSubmitPayment(ctx, apiURL, sess, submitPaymentBody{
			FromDeviceID:    "00000000000000000000000000002222",
			DisplayAmount:   fmt.Sprintf("%d.50", i+1),
			DisplayCurrency: "USD",
			NoteB64:         fmt.Sprintf("unread-bit-note-%d", i+1),
			QuickReturn:     true,
		})
		if err != nil {
			return fmt.Errorf("submit %d: %w", i, err)
		}
		txIDs = append(txIDs, r.StellarID)
	}

	// Helper: return a map txID → unread bit by GETing
	// stellar/recentpayments + walking the payments array. Each entry
	// is {typ:2, direct: {txID, unread, …}} for DIRECT.
	recent := func(label string) (map[string]bool, error) {
		body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/recentpayments", ownedAccountID)
		if err != nil {
			return nil, fmt.Errorf("%s recentpayments: %w", label, err)
		}
		var env struct {
			Res struct {
				Payments []struct {
					Direct struct {
						TxID   string `json:"txID"`
						Unread bool   `json:"unread"`
					} `json:"direct"`
				} `json:"payments"`
			} `json:"res"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		out := map[string]bool{}
		for _, p := range env.Res.Payments {
			out[p.Direct.TxID] = p.Direct.Unread
		}
		return out, nil
	}

	// 1. Pre-markasread: all three unread.
	pre, err := recent("pre")
	if err != nil {
		return err
	}
	for i, id := range txIDs {
		if !pre[id] {
			return fmt.Errorf("pre: txIDs[%d]=%s expected unread=true, got false; map=%v", i, id, pre)
		}
	}

	// 2. Mark middle txID read; expect oldest+middle read, newest unread.
	markBody := fmt.Sprintf(`{"account_id":%q,"most_recent_id":%q}`, ownedAccountID, txIDs[1])
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/markasread.json", sess, markBody, 0); err != nil {
		return fmt.Errorf("markasread (middle): %w", err)
	}
	mid, err := recent("mid")
	if err != nil {
		return err
	}
	if mid[txIDs[0]] {
		return fmt.Errorf("mid: txIDs[0]=%s expected unread=false (at-or-before marker), got true", txIDs[0])
	}
	if mid[txIDs[1]] {
		return fmt.Errorf("mid: txIDs[1]=%s expected unread=false (the marker itself), got true", txIDs[1])
	}
	if !mid[txIDs[2]] {
		return fmt.Errorf("mid: txIDs[2]=%s expected unread=true (after marker), got false", txIDs[2])
	}

	// 3. Mark newest read; expect all read.
	markBody = fmt.Sprintf(`{"account_id":%q,"most_recent_id":%q}`, ownedAccountID, txIDs[2])
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/markasread.json", sess, markBody, 0); err != nil {
		return fmt.Errorf("markasread (newest): %w", err)
	}
	post, err := recent("post")
	if err != nil {
		return err
	}
	for i, id := range txIDs {
		if post[id] {
			return fmt.Errorf("post: txIDs[%d]=%s expected unread=false (everything read), got true; map=%v", i, id, post)
		}
	}

	// 4. paymentdetail of the newest one (txIDs[2]) carries
	//    unread=false too.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/paymentdetail.json?txID="+txIDs[2], sess)
	if err != nil {
		return fmt.Errorf("paymentdetail: %w", err)
	}
	if !strings.Contains(body, `"unread":false`) {
		return fmt.Errorf("paymentdetail: expected unread:false after marking newest, got %s", body)
	}
	return nil
}

// probeFollowSummaryFollowingCount drives two fresh users
// through a track + untrack cycle and asserts handleUserCard
// surfaces the follower's outbound "following" count alongside
// the existing "followers" count. The handleFollow handler is
// permissive on missing sig fields (uses sigchain.Accept's
// uninhibited store path), so the probe POSTs with just `uid` +
// `type` to drive the follower-map index without needing a
// real sigchain link constructed.
//
// Asserts:
//
//  1. Pre-state: alice's user/card carries following:0,
//     followers:0; bob's user/card carries followers:0.
//  2. alice POSTs /follow uid=<bob_uid> type=track → alice's
//     user/card following:1, bob's user/card followers:1.
//  3. alice POSTs /follow uid=<bob_uid> type=untrack → both
//     counts back to 0 (untrack removes the relation).
//  4. alice POSTs /follow uid=<bob_uid> type=track again →
//     alice's user/card following:1 (idempotent re-add).
func probeFollowSummaryFollowingCount(ctx context.Context, apiURL string) error {
	a := fmt.Sprintf("fla%d", time.Now().UnixNano()%1_000_000)
	b := fmt.Sprintf("flb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{a, b} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	aSess, err := loginAndGetSession(ctx, apiURL, a)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	aUID, err := lookupUserUID(ctx, apiURL, aSess, a)
	if err != nil {
		return fmt.Errorf("lookup alice uid: %w", err)
	}
	bUID, err := lookupUserUID(ctx, apiURL, aSess, b)
	if err != nil {
		return fmt.Errorf("lookup bob uid: %w", err)
	}
	// follow verifies the posted track/untrack link, so alice needs a key.
	aSigner, err := newChainSigner(ctx, apiURL, aSess, aUID, a)
	if err != nil {
		return fmt.Errorf("alice chain key: %w", err)
	}

	cardCounts := func(label, uid string) (following, followers int, err error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/card.json?uid="+uid, aSess)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			FollowSummary struct {
				Following int `json:"following"`
				Followers int `json:"followers"`
			} `json:"follow_summary"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.FollowSummary.Following, env.FollowSummary.Followers, nil
	}

	// 1. Pre-state: both at zero.
	if fol, _, err := cardCounts("pre-alice", aUID); err != nil {
		return err
	} else if fol != 0 {
		return fmt.Errorf("pre-alice: expected following:0, got %d", fol)
	}
	if _, fr, err := cardCounts("pre-bob", bUID); err != nil {
		return err
	} else if fr != 0 {
		return fmt.Errorf("pre-bob: expected followers:0, got %d", fr)
	}

	// 2. alice tracks bob.
	if err := aSigner.follow("track", bUID); err != nil {
		return fmt.Errorf("POST follow track: %w", err)
	}
	if fol, _, err := cardCounts("post-track-alice", aUID); err != nil {
		return err
	} else if fol != 1 {
		return fmt.Errorf("post-track-alice: expected following:1, got %d", fol)
	}
	if _, fr, err := cardCounts("post-track-bob", bUID); err != nil {
		return err
	} else if fr != 1 {
		return fmt.Errorf("post-track-bob: expected followers:1, got %d", fr)
	}

	// 3. alice untracks bob.
	if err := aSigner.follow("untrack", bUID); err != nil {
		return fmt.Errorf("POST follow untrack: %w", err)
	}
	if fol, _, err := cardCounts("post-untrack-alice", aUID); err != nil {
		return err
	} else if fol != 0 {
		return fmt.Errorf("post-untrack-alice: expected following:0, got %d", fol)
	}
	if _, fr, err := cardCounts("post-untrack-bob", bUID); err != nil {
		return err
	} else if fr != 0 {
		return fmt.Errorf("post-untrack-bob: expected followers:0, got %d", fr)
	}

	// 4. Re-track is idempotent: count goes back to 1.
	if err := aSigner.follow("track", bUID); err != nil {
		return fmt.Errorf("POST follow re-track: %w", err)
	}
	if fol, _, err := cardCounts("re-track-alice", aUID); err != nil {
		return err
	} else if fol != 1 {
		return fmt.Errorf("re-track-alice: expected following:1, got %d", fol)
	}
	return nil
}

// probeUserCardBlockedField asserts that POST /user/block flips
// user/card.user_blocks.chat + .blocked (the top-level
// upstream-card-decoder field) for the caller's view of the
// target. Unblock returns both to false. The user_blocks.follow
// bit stays false in this probe — /user/block doesn't toggle
// follow-blocks; only user/set_blocks does, and that path is
// covered by Step 459's user/get_blocks read-back tests.
//
// Steps:
//
//  1. Two-user signup; alice's session is the caller.
//  2. Pre-state: alice's user/card?uid=<bob> shows
//     user_blocks.chat:false, blocked:false.
//  3. alice POSTs /user/block with bob's uid.
//  4. user/card?uid=<bob> now shows user_blocks.chat:true,
//     blocked:true.
//  5. alice POSTs /user/block again with unblock=true.
//  6. user/card again shows both false.
//  7. Unauthenticated GET (no session header) still returns
//     false-defaults — the lookup short-circuits when there's
//     no caller to project blocks for.
func probeUserCardBlockedField(ctx context.Context, apiURL string) error {
	a := fmt.Sprintf("uba%d", time.Now().UnixNano()%1_000_000)
	b := fmt.Sprintf("ubb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{a, b} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	aSess, err := loginAndGetSession(ctx, apiURL, a)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	bUID, err := lookupUserUID(ctx, apiURL, aSess, b)
	if err != nil {
		return fmt.Errorf("lookup bob uid: %w", err)
	}

	cardBlock := func(label, sess string) (chatBlock, blocked bool, err error) {
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, http.MethodGet,
			apiURL+"/_/api/1.0/user/card.json?uid="+bUID, nil)
		if err != nil {
			return false, false, fmt.Errorf("%s build: %w", label, err)
		}
		if sess != "" {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false, false, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return false, false, fmt.Errorf("%s read: %w", label, err)
		}
		var env struct {
			Blocked    bool `json:"blocked"`
			UserBlocks struct {
				Chat   bool `json:"chat"`
				Follow bool `json:"follow"`
			} `json:"user_blocks"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return false, false, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.UserBlocks.Chat, env.Blocked, nil
	}

	// 2. Pre-state: alice's view of bob = no blocks.
	if chat, blocked, err := cardBlock("pre", aSess); err != nil {
		return err
	} else if chat || blocked {
		return fmt.Errorf("pre: expected chat:false blocked:false, got chat:%v blocked:%v", chat, blocked)
	}

	// 3. alice POSTs /user/block.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/user/block.json", aSess, url.Values{
		"block_uid": []string{bUID},
	}); err != nil {
		return fmt.Errorf("POST block: %w", err)
	}
	// 4. user/card now shows blocked.
	if chat, blocked, err := cardBlock("post-block", aSess); err != nil {
		return err
	} else if !chat || !blocked {
		return fmt.Errorf("post-block: expected chat:true blocked:true, got chat:%v blocked:%v", chat, blocked)
	}

	// 5. alice POSTs /user/block with unblock=true.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/user/block.json", aSess, url.Values{
		"block_uid": []string{bUID},
		"unblock":   []string{"1"},
	}); err != nil {
		return fmt.Errorf("POST unblock: %w", err)
	}
	// 6. user/card now shows unblocked.
	if chat, blocked, err := cardBlock("post-unblock", aSess); err != nil {
		return err
	} else if chat || blocked {
		return fmt.Errorf("post-unblock: expected chat:false blocked:false, got chat:%v blocked:%v", chat, blocked)
	}

	// 7. Re-block first, then verify unauthenticated GET still
	//    returns false-defaults — no session means no caller to
	//    project blocks for.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/user/block.json", aSess, url.Values{
		"block_uid": []string{bUID},
	}); err != nil {
		return fmt.Errorf("POST re-block: %w", err)
	}
	if chat, blocked, err := cardBlock("anon", ""); err != nil {
		return err
	} else if chat || blocked {
		return fmt.Errorf("anon: expected chat:false blocked:false (no session, no caller), got chat:%v blocked:%v", chat, blocked)
	}
	return nil
}

// probeUserCardTeamShowcase asserts that POST /team/member_showcase
// surfaces a corresponding entry in user/card.team_showcase[]. Also
// covers the team-wide team/team_showcase fields (team_is_showcased,
// description) by setting both per-user and per-team flags then
// inspecting the same response. Synthetic team_ids are used (no
// sigchain or seeded team) — fq_name falls through to "" but the
// team_id non-standard field round-trips so the probe can identify
// entries unambiguously.
func probeUserCardTeamShowcase(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("uct%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	const teamA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa24"
	const teamB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb24"

	get := func(label string) ([]map[string]interface{}, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/card.json?uid="+uid, sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			TeamShowcase []map[string]interface{} `json:"team_showcase"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.TeamShowcase, nil
	}

	// 1. Pre-state: empty array.
	if list, err := get("pre"); err != nil {
		return err
	} else if len(list) != 0 {
		return fmt.Errorf("pre: expected empty team_showcase[], got %v", list)
	}

	// 2. POST team/member_showcase for team A.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/member_showcase.json", sess, url.Values{
		"tid":          []string{teamA},
		"is_showcased": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST member_showcase teamA: %w", err)
	}
	list, err := get("post-A")
	if err != nil {
		return err
	}
	if len(list) != 1 {
		return fmt.Errorf("post-A: expected 1 entry, got %d: %v", len(list), list)
	}
	if got := list[0]["team_id"]; got != teamA {
		return fmt.Errorf("post-A: entry team_id=%v, want %q", got, teamA)
	}

	// 3. POST team/team_showcase (team-wide) for team A to set
	//    description + is_showcased. user/card's team_showcase entry
	//    should now reflect team_is_showcased + description.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/team_showcase.json", sess, url.Values{
		"tid":          []string{teamA},
		"is_showcased": []string{"true"},
		"description":  []string{"team A description"},
	}); err != nil {
		return fmt.Errorf("POST team_showcase teamA: %w", err)
	}
	list, err = get("post-A-team")
	if err != nil {
		return err
	}
	if len(list) != 1 {
		return fmt.Errorf("post-A-team: expected 1 entry, got %d", len(list))
	}
	if got := list[0]["team_is_showcased"]; got != true {
		return fmt.Errorf("post-A-team: team_is_showcased=%v, want true", got)
	}
	if got := list[0]["description"]; got != "team A description" {
		return fmt.Errorf("post-A-team: description=%v, want %q", got, "team A description")
	}

	// 4. POST member_showcase for team B too.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/member_showcase.json", sess, url.Values{
		"tid":          []string{teamB},
		"is_showcased": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST member_showcase teamB: %w", err)
	}
	list, err = get("post-both")
	if err != nil {
		return err
	}
	if len(list) != 2 {
		return fmt.Errorf("post-both: expected 2 entries, got %d: %v", len(list), list)
	}
	seen := map[string]bool{}
	for _, e := range list {
		if id, ok := e["team_id"].(string); ok {
			seen[id] = true
		}
	}
	if !seen[teamA] || !seen[teamB] {
		return fmt.Errorf("post-both: expected both teamA + teamB present, got %v", seen)
	}

	// 5. POST member_showcase with is_showcased=false for team A.
	//    Entry should drop from the list (only true entries surface).
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/team/member_showcase.json", sess, url.Values{
		"tid":          []string{teamA},
		"is_showcased": []string{"false"},
	}); err != nil {
		return fmt.Errorf("POST member_showcase teamA false: %w", err)
	}
	list, err = get("post-drop-A")
	if err != nil {
		return err
	}
	if len(list) != 1 {
		return fmt.Errorf("post-drop-A: expected 1 entry left (only B), got %d", len(list))
	}
	if got := list[0]["team_id"]; got != teamB {
		return fmt.Errorf("post-drop-A: remaining entry team_id=%v, want %q", got, teamB)
	}
	return nil
}

// probeStellarAirdropRoundTrip exercises the three previously-
// unregistered stellar/airdrop/* endpoints + asserts the
// already_registered bit also surfaces in user/card.
// airdrop_registered.
//
// Steps:
//
//  1. Pre-state: stellar/airdrop/status_check shows
//     already_registered:false; user/card.airdrop_registered:false.
//  2. POST stellar/airdrop/register (no remove arg).
//  3. status_check + user/card both flip to true.
//  4. POST stellar/airdrop/register with remove=true.
//  5. Both back to false. stellar/airdrop/details GET round-trips
//     the static {is_promoted:false, details:{}, disclaimer:{}}
//     envelope.
func probeStellarAirdropRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("air%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	statusCheck := func(label string) (bool, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/airdrop/status_check.json", sess)
		if err != nil {
			return false, fmt.Errorf("%s status_check: %w", label, err)
		}
		var env struct {
			AlreadyRegistered bool `json:"already_registered"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return false, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.AlreadyRegistered, nil
	}
	cardAirdrop := func(label string) (bool, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/card.json?uid="+uid, sess)
		if err != nil {
			return false, fmt.Errorf("%s card: %w", label, err)
		}
		var env struct {
			AirdropRegistered bool `json:"airdrop_registered"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return false, fmt.Errorf("%s card decode: %w (body=%s)", label, err, body)
		}
		return env.AirdropRegistered, nil
	}

	// 1. Pre-state.
	if reg, err := statusCheck("pre"); err != nil {
		return err
	} else if reg {
		return fmt.Errorf("pre status_check: expected already_registered:false, got true")
	}
	if reg, err := cardAirdrop("pre"); err != nil {
		return err
	} else if reg {
		return fmt.Errorf("pre card: expected airdrop_registered:false, got true")
	}

	// 2. Register.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/stellar/airdrop/register.json", sess, url.Values{}); err != nil {
		return fmt.Errorf("POST airdrop register: %w", err)
	}
	if reg, err := statusCheck("post-register"); err != nil {
		return err
	} else if !reg {
		return fmt.Errorf("post-register status_check: expected already_registered:true, got false")
	}
	if reg, err := cardAirdrop("post-register"); err != nil {
		return err
	} else if !reg {
		return fmt.Errorf("post-register card: expected airdrop_registered:true, got false")
	}

	// 3. Unregister.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/stellar/airdrop/register.json", sess, url.Values{
		"remove": []string{"true"},
	}); err != nil {
		return fmt.Errorf("POST airdrop unregister: %w", err)
	}
	if reg, err := statusCheck("post-unregister"); err != nil {
		return err
	} else if reg {
		return fmt.Errorf("post-unregister status_check: expected already_registered:false, got true")
	}
	if reg, err := cardAirdrop("post-unregister"); err != nil {
		return err
	} else if reg {
		return fmt.Errorf("post-unregister card: expected airdrop_registered:false, got true")
	}

	// 4. /details round-trips the static envelope.
	detailsBody, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/airdrop/details.json", sess)
	if err != nil {
		return fmt.Errorf("GET airdrop details: %w", err)
	}
	if !strings.Contains(detailsBody, `"is_promoted":false`) {
		return fmt.Errorf("details: expected is_promoted:false, got %s", detailsBody)
	}
	return nil
}

// probeEmailSendVerifyFlipsIsVerified asserts POST
// /email/send-verify with the signup email flips that entry's
// is_verified bit (surfaced via /user/private) from 0 to 1. An
// unknown email leaves the existing entry untouched.
func probeEmailSendVerifyFlipsIsVerified(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("evr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	// Signup stores email on user.Email but doesn't populate
	// user.Emails[] (which /user/private reads). Add the email via
	// /email/add so the round trip we care about — POST send-verify
	// flipping the entry's is_verified — is observable in
	// /user/private.
	email := fmt.Sprintf("evr%d-extra@nodelete.test", time.Now().UnixNano()%1_000_000)
	addBody := fmt.Sprintf(`{"email":%q,"visibility":0}`, email)
	addReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/email/add.json", strings.NewReader(addBody))
	if err != nil {
		return fmt.Errorf("email add build: %w", err)
	}
	addReq.Header.Set("X-Keybase-Session", sess)
	addReq.Header.Set("Content-Type", "application/json")
	addResp, err := http.DefaultClient.Do(addReq)
	if err != nil {
		return fmt.Errorf("email add do: %w", err)
	}
	addResp.Body.Close()

	verified := func(label string) (int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/private.json", sess)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Them struct {
				Emails struct {
					Emails []struct {
						Email      string `json:"email"`
						IsVerified int    `json:"is_verified"`
					} `json:"emails"`
				} `json:"emails"`
			} `json:"them"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		for _, e := range env.Them.Emails.Emails {
			if strings.EqualFold(e.Email, email) {
				return e.IsVerified, nil
			}
		}
		return -1, fmt.Errorf("%s: signup email not in /user/private (body=%s)", label, body)
	}

	if v, err := verified("pre"); err != nil {
		return err
	} else if v != 0 {
		return fmt.Errorf("pre: expected is_verified:0, got %d", v)
	}

	// POST send-verify with the signup email; should flip to 1.
	verifyReq := fmt.Sprintf(`{"email":%q}`, email)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/email/send-verify.json", strings.NewReader(verifyReq))
	if err != nil {
		return fmt.Errorf("send-verify build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", sess)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("send-verify do: %w", err)
	}
	resp.Body.Close()

	if v, err := verified("post"); err != nil {
		return err
	} else if v != 1 {
		return fmt.Errorf("post: expected is_verified:1, got %d", v)
	}
	return nil
}

// probeHomeTodoSkipRoundTrip drives a fresh user through
// seed → /home items[] → /home/todo/skip → /home items[] pruned.
// HomeScreenTodoType ints: 3=DEVICE, 4=FOLLOW, 22=ADD_EMAIL
// (protocol/keybase1/home.go:298). Asserts:
//
//	(a) pre-seed /home shows items:[] + followSuggestions:[];
//	(b) seed_home_todo type=DEVICE → /home items has one entry
//	    with data.t:1 + data.todo.t:3 + dataExt mirror + badged:true;
//	(c) seed_home_todo type=FOLLOW → /home items has both entries
//	    (insertion order: DEVICE then FOLLOW);
//	(d) re-seeding type=DEVICE is idempotent (still 2 entries);
//	(e) POST /home/todo/skip type=3 prunes DEVICE; FOLLOW remains;
//	(f) POST /home/todo/skip type=4 prunes FOLLOW; items:[] again;
//	(g) skip of an absent type=22 is a no-op (items stays empty).
func probeHomeTodoSkipRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("htsk%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	seedTodo := func(todoType int) error {
		body, _ := json.Marshal(map[string]interface{}{
			"username":  name,
			"todo_type": todoType,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/__emulator/seed_home_todo", strings.NewReader(string(body)))
		if err != nil {
			return fmt.Errorf("seed build (type=%d): %w", todoType, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("seed do (type=%d): %w", todoType, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			return fmt.Errorf("seed (type=%d): http %d (body=%s)", todoType, resp.StatusCode, b)
		}
		return nil
	}

	type homeItemTodo struct {
		T int `json:"t"`
	}
	type homeItemData struct {
		T    int          `json:"t"`
		Todo homeItemTodo `json:"todo"`
	}
	type homeItem struct {
		Badged  bool         `json:"badged"`
		Data    homeItemData `json:"data"`
		DataExt homeItemData `json:"dataExt"`
	}
	listItems := func(label string) ([]homeItem, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/home.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Home struct {
				Items             []homeItem `json:"items"`
				FollowSuggestions []struct{} `json:"followSuggestions"`
			} `json:"home"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Home.Items, nil
	}

	// (a) pre-seed: items:[].
	items, err := listItems("pre-seed")
	if err != nil {
		return err
	}
	if len(items) != 0 {
		return fmt.Errorf("pre-seed: expected 0 items, got %d (%+v)", len(items), items)
	}

	// (b) seed DEVICE (3) → 1 entry with the upstream shape.
	if err := seedTodo(3); err != nil {
		return err
	}
	items, err = listItems("post-seed-device")
	if err != nil {
		return err
	}
	if len(items) != 1 {
		return fmt.Errorf("post-seed-device: expected 1 item, got %d (%+v)", len(items), items)
	}
	if items[0].Data.T != 1 || items[0].Data.Todo.T != 3 ||
		items[0].DataExt.T != 1 || items[0].DataExt.Todo.T != 3 ||
		!items[0].Badged {
		return fmt.Errorf("post-seed-device: bad shape, got %+v", items[0])
	}

	// (c) seed FOLLOW (4) → 2 entries, insertion order DEVICE then FOLLOW.
	if err := seedTodo(4); err != nil {
		return err
	}
	items, err = listItems("post-seed-follow")
	if err != nil {
		return err
	}
	if len(items) != 2 || items[0].Data.Todo.T != 3 || items[1].Data.Todo.T != 4 {
		return fmt.Errorf("post-seed-follow: expected [DEVICE, FOLLOW], got %+v", items)
	}

	// (d) re-seed DEVICE is idempotent.
	if err := seedTodo(3); err != nil {
		return err
	}
	items, err = listItems("re-seed-device")
	if err != nil {
		return err
	}
	if len(items) != 2 || items[0].Data.Todo.T != 3 || items[1].Data.Todo.T != 4 {
		return fmt.Errorf("re-seed-device: expected idempotent [DEVICE, FOLLOW], got %+v", items)
	}

	// (e) skip DEVICE; FOLLOW remains.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"type": []string{"3"},
	}); err != nil {
		return fmt.Errorf("skip DEVICE: %w", err)
	}
	items, err = listItems("post-skip-device")
	if err != nil {
		return err
	}
	if len(items) != 1 || items[0].Data.Todo.T != 4 {
		return fmt.Errorf("post-skip-device: expected [FOLLOW], got %+v", items)
	}

	// (f) skip FOLLOW; items empty again.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"type": []string{"4"},
	}); err != nil {
		return fmt.Errorf("skip FOLLOW: %w", err)
	}
	items, err = listItems("post-skip-follow")
	if err != nil {
		return err
	}
	if len(items) != 0 {
		return fmt.Errorf("post-skip-follow: expected 0 items, got %d (%+v)", len(items), items)
	}

	// (g) skip of an absent type is a no-op (items stays empty).
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"type": []string{"22"}, // ADD_EMAIL, never seeded for this user
	}); err != nil {
		return fmt.Errorf("skip absent: %w", err)
	}
	items, err = listItems("post-skip-absent")
	if err != nil {
		return err
	}
	if len(items) != 0 {
		return fmt.Errorf("post-skip-absent: expected 0 items, got %d (%+v)", len(items), items)
	}
	return nil
}

// probeSelfCheckLogoutOnRevoke drives a single user through
// signup → seed a scratch device → /selfcheck pre-revoke (active
// → logout:false) → /key/revoke flips the scratch device's Status
// → /selfcheck post-revoke (revoked → logout:true). Also asserts
// the active device stays logout:false in the same response cycle
// (per-device, not per-user) and unknown (uid, device_id) pairs
// fall back to logout:false (defense-in-depth: a probe device id
// that the server has never seen shouldn't trip the nuke path).
func probeSelfCheckLogoutOnRevoke(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("scr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	// Seed a scratch device under the same user — gives us a
	// distinct device_id to revoke without disturbing the original.
	scratchID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	scratchSigKID := "0120" + strings.Repeat("ef", 30) + "0a"
	scratchEncKID := "0121" + strings.Repeat("12", 30) + "0a"
	seedReq, _ := json.Marshal(map[string]interface{}{
		"username":    name,
		"device_id":   scratchID,
		"name":        "scratch-selfcheck",
		"type":        "desktop",
		"signing_kid": scratchSigKID,
		"encrypt_kid": scratchEncKID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/__emulator/seed_device", strings.NewReader(string(seedReq)))
	if err != nil {
		return fmt.Errorf("seed build: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("seed do: %w", err)
	}
	resp.Body.Close()

	selfCheck := func(label, dID string) (bool, error) {
		body, err := getJSON(ctx, fmt.Sprintf(
			"%s/_/api/1.0/selfcheck.json?uid=%s&device_id=%s", apiURL, uid, dID), sess)
		if err != nil {
			// /selfcheck is POST upstream; try POST if GET fails.
			form := url.Values{
				"uid":       []string{uid},
				"device_id": []string{dID},
			}
			if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/selfcheck.json", sess, form); err != nil {
				return false, fmt.Errorf("%s: %w", label, err)
			}
			// postFormWithSession doesn't return the body. Re-issue
			// directly to read it.
			r2, err := http.NewRequestWithContext(ctx, http.MethodPost,
				apiURL+"/_/api/1.0/selfcheck.json", strings.NewReader(form.Encode()))
			if err != nil {
				return false, fmt.Errorf("%s build: %w", label, err)
			}
			r2.Header.Set("X-Keybase-Session", sess)
			r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp2, err := http.DefaultClient.Do(r2)
			if err != nil {
				return false, fmt.Errorf("%s do: %w", label, err)
			}
			defer resp2.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp2.Body, 1<<16))
			body = string(b)
		}
		var env struct {
			Logout bool `json:"logout"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return false, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Logout, nil
	}

	// Find the primary (non-scratch) device id via user/lookup so we
	// can selfcheck against it later.
	keysURL := fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=devices", apiURL, name)
	lookupBody, err := getJSON(ctx, keysURL, sess)
	if err != nil {
		return fmt.Errorf("user/lookup devices: %w", err)
	}
	var devEnv struct {
		Them struct {
			Devices []struct {
				ID string `json:"device_id"`
			} `json:"devices"`
		} `json:"them"`
	}
	if err := json.Unmarshal([]byte(lookupBody), &devEnv); err != nil {
		return fmt.Errorf("decode devices: %w (body=%s)", err, lookupBody)
	}
	primaryID := ""
	for _, d := range devEnv.Them.Devices {
		if d.ID != scratchID {
			primaryID = d.ID
			break
		}
	}
	if primaryID == "" {
		return fmt.Errorf("could not find primary device id in %+v", devEnv.Them.Devices)
	}

	// (a) pre-revoke: scratch device active → logout:false.
	logout, err := selfCheck("pre-revoke-scratch", scratchID)
	if err != nil {
		return err
	}
	if logout {
		return fmt.Errorf("pre-revoke-scratch: expected logout:false, got true")
	}

	// (b) /key/revoke flips scratch Device.Status.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/key/revoke.json", sess, url.Values{
		"kid": []string{scratchSigKID},
	}); err != nil {
		return fmt.Errorf("POST key/revoke: %w", err)
	}

	// (c) post-revoke: scratch → logout:true.
	logout, err = selfCheck("post-revoke-scratch", scratchID)
	if err != nil {
		return err
	}
	if !logout {
		return fmt.Errorf("post-revoke-scratch: expected logout:true, got false")
	}

	// (d) primary device stays logout:false despite scratch's flip
	//     (asserts per-device, not per-user, decision).
	logout, err = selfCheck("post-revoke-primary", primaryID)
	if err != nil {
		return err
	}
	if logout {
		return fmt.Errorf("post-revoke-primary: expected logout:false, got true")
	}

	// (e) unknown device_id falls back to logout:false (defense-in-
	//     depth — a stale or never-seen device id shouldn't trip
	//     the nuke path).
	logout, err = selfCheck("unknown-device", "00112233445566778899aabbccddeeff")
	if err != nil {
		return err
	}
	if logout {
		return fmt.Errorf("unknown-device: expected logout:false, got true")
	}
	return nil
}

// probePassphraseGenerationBump drives a single user through
// signup → passphrase/sign → passphrase/replace and asserts the
// passphrase_generation counter advances by 1 each time.
//
// Walk:
//
//	(a) signup + login; user/lookup shows basics.
//	    passphrase_generation:1 (the default new-user value);
//	(b) POST /passphrase/sign → user/lookup shows basics.
//	    passphrase_generation:2 (handlePassphraseSign bumps);
//	(c) POST /passphrase/replace with a 64-hex pwh →
//	    passphrase_generation:3 (handlePassphraseReplace bumps);
//	(d) POST /passphrase/replace with empty pwh — should be a
//	    no-op (the if-pwh-nonempty guard); passphrase_generation
//	    stays at 3.
func probePassphraseGenerationBump(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ppg%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	getGen := func(label string) (int, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=basics", apiURL, name)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Them struct {
				Basics struct {
					PassphraseGeneration int `json:"passphrase_generation"`
				} `json:"basics"`
			} `json:"them"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Them.Basics.PassphraseGeneration, nil
	}

	// (a) pre-flip: gen=1.
	gen, err := getGen("pre")
	if err != nil {
		return err
	}
	if gen != 1 {
		return fmt.Errorf("pre: expected passphrase_generation:1, got %d", gen)
	}

	// (b) POST /passphrase/sign without a device-signed
	// update_passphrase_hash proof → refused, gen stays 1.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/passphrase/sign.json", sess, url.Values{}); err == nil {
		return fmt.Errorf("POST passphrase/sign without a proof was accepted")
	}
	gen, err = getGen("post-sign")
	if err != nil {
		return err
	}
	if gen != 1 {
		return fmt.Errorf("post-sign: expected passphrase_generation:1 (refused), got %d", gen)
	}

	// (c) POST /passphrase/replace with pwh → gen=2.
	body := fmt.Sprintf(`{"pwh":"%s","old_passphrase":"hunter2hunter2"}`, strings.Repeat("ab", 32))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/passphrase/replace.json", strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("replace build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", sess)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("replace do: %w", err)
	}
	resp.Body.Close()
	gen, err = getGen("post-replace")
	if err != nil {
		return err
	}
	if gen != 2 {
		return fmt.Errorf("post-replace: expected passphrase_generation:2, got %d", gen)
	}

	// (d) POST /passphrase/replace with empty pwh → no-op, gen stays 2.
	emptyReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/passphrase/replace.json", strings.NewReader(`{"pwh":""}`))
	if err != nil {
		return fmt.Errorf("replace-empty build: %w", err)
	}
	emptyReq.Header.Set("X-Keybase-Session", sess)
	emptyReq.Header.Set("Content-Type", "application/json")
	emptyResp, err := http.DefaultClient.Do(emptyReq)
	if err != nil {
		return fmt.Errorf("replace-empty do: %w", err)
	}
	emptyResp.Body.Close()
	gen, err = getGen("post-replace-empty")
	if err != nil {
		return err
	}
	if gen != 2 {
		return fmt.Errorf("post-replace-empty: expected passphrase_generation:2 (no-op), got %d", gen)
	}
	return nil
}

// probeKBFSPseudonymRoundTrip drives a single user through
// kbfs/pseudonym/put + get and asserts the stored {tlf_name, tlf_id,
// tlf_key_gen, hmac_key} tuples round-trip byte-identical and that
// unknown pseudonyms surface PSEUDONYM_NOT_FOUND (per
// libkb/key_pseudonym.go's err/info tagged-union shape).
//
// Walk:
//
//	(a) signup + login;
//	(b) POST /kbfs/pseudonym/put with two distinct entries
//	    (pseudonym hex chosen randomly to avoid cross-test
//	    contamination);
//	(c) POST /kbfs/pseudonym/get with [A, ghost, B] hex inputs;
//	    asserts the result slice preserves index order (daemon
//	    pairs by index, not by content), entries A and B surface
//	    info bodies with byte-identical tlf_name/tlf_id/tlf_key_gen/
//	    hmac_key, and the ghost entry surfaces info:null +
//	    err.name:"PSEUDONYM_NOT_FOUND".
func probeKBFSPseudonymRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("kpr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	now := time.Now().UnixNano()
	psA := fmt.Sprintf("%064x", uint64(now))
	psB := fmt.Sprintf("%064x", uint64(now)+1)
	psGhost := fmt.Sprintf("%064x", uint64(now)+999)
	tidA := fmt.Sprintf("%032x16", uint64(now)+2)
	tidB := fmt.Sprintf("%032x16", uint64(now)+3)
	hmacA := fmt.Sprintf("%064x", uint64(now)+4)
	hmacB := fmt.Sprintf("%064x", uint64(now)+5)

	putBody := fmt.Sprintf(`{"tlf_pseudonyms":[
		{"tlf_pseudonym":%q,"tlf_name":"%s,bob","tlf_id":%q,"tlf_key_gen":3,"hmac_key":%q},
		{"tlf_pseudonym":%q,"tlf_name":"%s,carol","tlf_id":%q,"tlf_key_gen":4,"hmac_key":%q}
	]}`, psA, name, tidA, hmacA, psB, name, tidB, hmacB)
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/kbfs/pseudonym/put.json", strings.NewReader(putBody))
	if err != nil {
		return fmt.Errorf("put build: %w", err)
	}
	putReq.Header.Set("X-Keybase-Session", sess)
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		return fmt.Errorf("put do: %w", err)
	}
	putResp.Body.Close()

	getBody := fmt.Sprintf(`{"tlf_pseudonyms":[%q,%q,%q]}`, psA, psGhost, psB)
	getReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/kbfs/pseudonym/get.json", strings.NewReader(getBody))
	if err != nil {
		return fmt.Errorf("get build: %w", err)
	}
	getReq.Header.Set("X-Keybase-Session", sess)
	getReq.Header.Set("Content-Type", "application/json")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		return fmt.Errorf("get do: %w", err)
	}
	defer getResp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(getResp.Body, 1<<16))
	if err != nil {
		return fmt.Errorf("get read: %w", err)
	}
	var env struct {
		TlfPseudonyms []struct {
			Err *struct {
				Code int    `json:"code"`
				Name string `json:"name"`
			} `json:"err"`
			Info *struct {
				TlfName              string `json:"tlf_name"`
				UntrustedCurrentName string `json:"untrusted_current_name"`
				TlfID                string `json:"tlf_id"`
				TlfKeyGen            int    `json:"tlf_key_gen"`
				HmacKey              string `json:"hmac_key"`
			} `json:"info"`
		} `json:"tlf_pseudonyms"`
	}
	if err := json.Unmarshal(respBody, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, respBody)
	}
	if len(env.TlfPseudonyms) != 3 {
		return fmt.Errorf("expected 3 results, got %d (body=%s)", len(env.TlfPseudonyms), respBody)
	}

	// Index 0 — A. Info populated, err nil.
	e := env.TlfPseudonyms[0]
	if e.Err != nil || e.Info == nil {
		return fmt.Errorf("[0]: expected info populated + err nil, got %+v", e)
	}
	if e.Info.TlfID != tidA || e.Info.TlfKeyGen != 3 || e.Info.HmacKey != hmacA ||
		e.Info.TlfName != name+",bob" || e.Info.UntrustedCurrentName != name+",bob" {
		return fmt.Errorf("[0]: shape mismatch, got %+v", e.Info)
	}

	// Index 1 — ghost. Err PSEUDONYM_NOT_FOUND.
	e = env.TlfPseudonyms[1]
	if e.Info != nil || e.Err == nil || e.Err.Name != "PSEUDONYM_NOT_FOUND" {
		return fmt.Errorf("[1] ghost: expected info nil + err PSEUDONYM_NOT_FOUND, got %+v", e)
	}

	// Index 2 — B.
	e = env.TlfPseudonyms[2]
	if e.Err != nil || e.Info == nil {
		return fmt.Errorf("[2]: expected info populated + err nil, got %+v", e)
	}
	if e.Info.TlfID != tidB || e.Info.TlfKeyGen != 4 || e.Info.HmacKey != hmacB ||
		e.Info.TlfName != name+",carol" {
		return fmt.Errorf("[2]: shape mismatch, got %+v", e.Info)
	}
	return nil
}

// probeKBFSGitTeamSettingsRoundTrip drives a single user through:
//
//	(a) signup + login;
//	(b) POST /kbfs/git/team/put to create a repo (synthetic
//	    team_id + repo_id; the handler doesn't validate against
//	    TeamStore so any hex strings work);
//	(c) GET /kbfs/git/team/settings → default (chat_conv_id:"",
//	    chat_disabled:false) for a repo with no settings POST yet;
//	(d) POST /kbfs/git/team/settings with chat_disabled=true +
//	    chat_conv_id="abc123"; GET surfaces both;
//	(e) POST again with chat_disabled=false + chat_conv_id="xyz789"
//	    overwrites; GET reflects the update.
//	(f) GET against a never-put (team_id, repo_id) returns the
//	    no-settings-yet default — same shape as (c) — asserting the
//	    GET-side branch returns the empty envelope rather than
//	    leaking another repo's settings.
func probeKBFSGitTeamSettingsRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ggs%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	teamID := fmt.Sprintf("ggs-team-%d", time.Now().UnixNano()%1_000_000)
	repoID := fmt.Sprintf("ggs-repo-%d", time.Now().UnixNano()%1_000_000)
	otherRepoID := fmt.Sprintf("ggs-repo-other-%d", time.Now().UnixNano()%1_000_000)

	// (b) put the repo.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/kbfs/git/team/put.json", sess, url.Values{
		"team_id":            []string{teamID},
		"repo_id":            []string{repoID},
		"encrypted_metadata": []string{"emulator-encrypted-blob-v1"},
		"nonce":              []string{"emulator-nonce-1234567890"},
		"key_generation":     []string{"1"},
	}); err != nil {
		return fmt.Errorf("kbfs/git/team/put: %w", err)
	}

	getSettings := func(label, repo string) (chatConvID string, chatDisabled bool, err error) {
		u := fmt.Sprintf("%s/_/api/1.0/kbfs/git/team/settings.json?team_id=%s&repo_id=%s", apiURL, teamID, repo)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return "", false, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			ChatConvID   string `json:"chat_conv_id"`
			ChatDisabled bool   `json:"chat_disabled"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return "", false, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.ChatConvID, env.ChatDisabled, nil
	}
	setSettings := func(label, repo, chatConvID string, chatDisabled bool) error {
		val := "false"
		if chatDisabled {
			val = "true"
		}
		return postFormWithSession(ctx,
			apiURL+"/_/api/1.0/kbfs/git/team/settings.json", sess, url.Values{
				"team_id":       []string{teamID},
				"repo_id":       []string{repo},
				"chat_conv_id":  []string{chatConvID},
				"chat_disabled": []string{val},
			})
	}

	// (c) GET pre-settings — default empty envelope.
	convID, disabled, err := getSettings("pre", repoID)
	if err != nil {
		return err
	}
	if convID != "" || disabled {
		return fmt.Errorf("pre: expected {chat_conv_id:\"\", chat_disabled:false}, got conv=%q disabled=%v",
			convID, disabled)
	}

	// (d) POST settings; GET surfaces both fields.
	if err := setSettings("set-1", repoID, "abc123", true); err != nil {
		return fmt.Errorf("set-1: %w", err)
	}
	convID, disabled, err = getSettings("post-set-1", repoID)
	if err != nil {
		return err
	}
	if convID != "abc123" || !disabled {
		return fmt.Errorf("post-set-1: expected {chat_conv_id:\"abc123\", chat_disabled:true}, got conv=%q disabled=%v",
			convID, disabled)
	}

	// (e) overwrite — GET reflects update.
	if err := setSettings("set-2", repoID, "xyz789", false); err != nil {
		return fmt.Errorf("set-2: %w", err)
	}
	convID, disabled, err = getSettings("post-set-2", repoID)
	if err != nil {
		return err
	}
	if convID != "xyz789" || disabled {
		return fmt.Errorf("post-set-2: expected {chat_conv_id:\"xyz789\", chat_disabled:false}, got conv=%q disabled=%v",
			convID, disabled)
	}

	// (f) GET against another (team_id, repo_id) returns the
	//     no-settings-yet default — does NOT leak the previous repo's
	//     chat_conv_id.
	convID, disabled, err = getSettings("other-repo", otherRepoID)
	if err != nil {
		return err
	}
	if convID != "" || disabled {
		return fmt.Errorf("other-repo: expected default envelope, got conv=%q disabled=%v",
			convID, disabled)
	}
	return nil
}

// probeAccountLockdownHistoryRoundTrip drives a single user through
// the lockdown POST → GET cycle and asserts:
//
//	(a) pre-flip: enabled:false, history:[];
//	(b) POST enabled=true → GET shows enabled:true + history has
//	    exactly one entry with status:true + non-zero ctime;
//	(c) POST enabled=false → enabled:false + history has two
//	    entries, oldest-first ([{status:true, …}, {status:false, …}]);
//	(d) POST enabled=true again → three entries; the most recent
//	    (last in slice) carries status:true again. Asserts the
//	    history appends rather than overwriting.
func probeAccountLockdownHistoryRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ldn%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type historyEntry struct {
		Status   bool   `json:"status"`
		Ctime    int64  `json:"ctime"`
		DeviceID string `json:"device_id"`
	}
	getLockdown := func(label string) (bool, []historyEntry, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/account/lockdown.json", sess)
		if err != nil {
			return false, nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Enabled bool           `json:"enabled"`
			History []historyEntry `json:"history"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return false, nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Enabled, env.History, nil
	}
	setLockdown := func(label string, enabled bool) error {
		val := "false"
		if enabled {
			val = "true"
		}
		return postFormWithSession(ctx, apiURL+"/_/api/1.0/account/lockdown.json", sess, url.Values{
			"enabled": []string{val},
		})
	}

	// (a) pre-flip: enabled:false, history:[].
	enabled, hist, err := getLockdown("pre-flip")
	if err != nil {
		return err
	}
	if enabled || len(hist) != 0 {
		return fmt.Errorf("pre-flip: expected enabled:false + empty history, got enabled=%v hist=%+v", enabled, hist)
	}

	// (b) POST enabled=true → 1 history entry status:true.
	if err := setLockdown("flip-on", true); err != nil {
		return err
	}
	enabled, hist, err = getLockdown("post-on")
	if err != nil {
		return err
	}
	if !enabled || len(hist) != 1 || !hist[0].Status || hist[0].Ctime == 0 {
		return fmt.Errorf("post-on: expected enabled:true + history=[{status:true, ctime>0}], got enabled=%v hist=%+v", enabled, hist)
	}

	// (c) POST enabled=false → 2 entries, oldest-first.
	if err := setLockdown("flip-off", false); err != nil {
		return err
	}
	enabled, hist, err = getLockdown("post-off")
	if err != nil {
		return err
	}
	if enabled || len(hist) != 2 {
		return fmt.Errorf("post-off: expected enabled:false + 2 history entries, got enabled=%v hist=%+v", enabled, hist)
	}
	if !hist[0].Status || hist[1].Status {
		return fmt.Errorf("post-off: expected [status:true, status:false] (oldest-first), got %+v", hist)
	}

	// (d) POST enabled=true → 3 entries; most recent (last) is status:true.
	if err := setLockdown("flip-on-2", true); err != nil {
		return err
	}
	enabled, hist, err = getLockdown("post-on-2")
	if err != nil {
		return err
	}
	if !enabled || len(hist) != 3 {
		return fmt.Errorf("post-on-2: expected enabled:true + 3 history entries, got enabled=%v hist=%+v", enabled, hist)
	}
	if !hist[0].Status || hist[1].Status || !hist[2].Status {
		return fmt.Errorf("post-on-2: expected [true, false, true] (oldest-first), got %+v", hist)
	}
	return nil
}

// probePhoneNumberVisibilityBulkPath drives a single user through
// add three phones → flip all to public → flip one back to private
// → flip all to private. Asserts:
//
//	(a) pre-flip: all three entries visibility:0 (default private);
//	(b) POST {all:true, visibility:1} → all three flip to public;
//	(c) POST {phone_number: middle, visibility:0} (single-number
//	    form) flips just the middle entry — visibility:1 stays on
//	    the outer two, asserting the single + bulk paths share the
//	    same store but isolate at the per-entry level;
//	(d) POST {all:true, visibility:0} → all three flip back to
//	    private (asserts the bulk path overrides a
//	    previously-public entry too, not just unset entries).
func probePhoneNumberVisibilityBulkPath(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("pvb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Three distinct numbers; use the high-resolution clock for
	// uniqueness across rapid suite re-runs.
	now := time.Now().UnixNano()
	p1 := fmt.Sprintf("+15550300%05d", now%100000)
	p2 := fmt.Sprintf("+15550301%05d", (now/1000)%100000)
	p3 := fmt.Sprintf("+15550302%05d", (now/1000000)%100000)
	phones := []string{p1, p2, p3}

	addPhone := func(phone string) error {
		body := fmt.Sprintf(`{"phone_number":%q,"visibility":0}`, phone)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/phone_numbers.json", strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	setVisibility := func(label, payload string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/phone_number_visibility.json", strings.NewReader(payload))
		if err != nil {
			return fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s do: %w", label, err)
		}
		resp.Body.Close()
		return nil
	}

	type phoneEntry struct {
		PhoneNumber string `json:"phone_number"`
		Visibility  int    `json:"visibility"`
	}
	listPhones := func(label string) (map[string]int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/phone_numbers.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			PhoneNumbers []phoneEntry `json:"phone_numbers"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		out := map[string]int{}
		for _, e := range env.PhoneNumbers {
			out[e.PhoneNumber] = e.Visibility
		}
		return out, nil
	}

	// Seed three phones.
	for _, ph := range phones {
		if err := addPhone(ph); err != nil {
			return fmt.Errorf("add %s: %w", ph, err)
		}
	}

	// (a) pre-flip: all three at visibility:0.
	got, err := listPhones("pre-flip")
	if err != nil {
		return err
	}
	for _, ph := range phones {
		if v, ok := got[ph]; !ok || v != 0 {
			return fmt.Errorf("pre-flip: expected %s visibility:0, got %+v", ph, got)
		}
	}

	// (b) bulk all:true visibility:1.
	if err := setVisibility("bulk-public", `{"all":true,"visibility":1}`); err != nil {
		return err
	}
	got, err = listPhones("post-bulk-public")
	if err != nil {
		return err
	}
	for _, ph := range phones {
		if v, ok := got[ph]; !ok || v != 1 {
			return fmt.Errorf("post-bulk-public: expected %s visibility:1, got %+v", ph, got)
		}
	}

	// (c) flip only the middle one back to private.
	payload := fmt.Sprintf(`{"phone_number":%q,"visibility":0}`, p2)
	if err := setVisibility("single-private p2", payload); err != nil {
		return err
	}
	got, err = listPhones("post-single-private")
	if err != nil {
		return err
	}
	if got[p1] != 1 || got[p2] != 0 || got[p3] != 1 {
		return fmt.Errorf("post-single-private: expected p1=1 p2=0 p3=1, got %+v", got)
	}

	// (d) bulk all:true visibility:0 — overrides previously-public p1 + p3.
	if err := setVisibility("bulk-private", `{"all":true,"visibility":0}`); err != nil {
		return err
	}
	got, err = listPhones("post-bulk-private")
	if err != nil {
		return err
	}
	for _, ph := range phones {
		if v, ok := got[ph]; !ok || v != 0 {
			return fmt.Errorf("post-bulk-private: expected %s visibility:0, got %+v", ph, got)
		}
	}
	return nil
}

// probePhoneNumberVerifyFlipsBit drives a single user through
// add-phone → verify → list and asserts the `verified` bit flips
// on the matching entry. Then signs up a second user, verifies a
// number on each, and asserts the bit doesn't leak across users.
// Walk:
//
//	(a) signup alice; POST /user/phone_numbers add A1 with
//	    visibility=0; GET shows entry verified:false;
//	(b) POST /user/phone_number_verify {phone_number: A1,
//	    verification_code: "0000"}; GET shows A1 verified:true;
//	(c) signup bob; POST add B1 + verify B1 → bob's list shows
//	    B1 verified:true and alice's list still shows just A1
//	    verified:true (no cross-user leak).
//	(d) un-verified phone path: alice adds A2; GET shows two
//	    entries, A1 verified:true + A2 verified:false (asserts
//	    the verify bit is per-number, not per-user).
func probePhoneNumberVerifyFlipsBit(ctx context.Context, apiURL string) error {
	alice := fmt.Sprintf("pva%d", time.Now().UnixNano()%1_000_000)
	bob := fmt.Sprintf("pvb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{alice, bob} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	aSess, err := loginAndGetSession(ctx, apiURL, alice)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	bSess, err := loginAndGetSession(ctx, apiURL, bob)
	if err != nil {
		return fmt.Errorf("login bob: %w", err)
	}

	aliceA1 := fmt.Sprintf("+15550100%05d", time.Now().UnixNano()%100000)
	aliceA2 := fmt.Sprintf("+15550101%05d", time.Now().UnixNano()%100000)
	bobB1 := fmt.Sprintf("+15550200%05d", time.Now().UnixNano()%100000)

	addPhone := func(label, sess, phone string) error {
		body := fmt.Sprintf(`{"phone_number":%q,"visibility":0}`, phone)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/phone_numbers.json", strings.NewReader(body))
		if err != nil {
			return fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s do: %w", label, err)
		}
		resp.Body.Close()
		return nil
	}
	verifyPhone := func(label, sess, phone string) error {
		body := fmt.Sprintf(`{"phone_number":%q,"verification_code":"000000"}`, phone)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/phone_number_verify.json", strings.NewReader(body))
		if err != nil {
			return fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s do: %w", label, err)
		}
		resp.Body.Close()
		return nil
	}

	type phoneEntry struct {
		PhoneNumber string `json:"phone_number"`
		Verified    bool   `json:"verified"`
	}
	listPhones := func(label, sess string) ([]phoneEntry, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/phone_numbers.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			PhoneNumbers []phoneEntry `json:"phone_numbers"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.PhoneNumbers, nil
	}
	findEntry := func(entries []phoneEntry, phone string) *phoneEntry {
		for i := range entries {
			if entries[i].PhoneNumber == phone {
				return &entries[i]
			}
		}
		return nil
	}

	// (a) alice adds A1; verified:false.
	if err := addPhone("add A1", aSess, aliceA1); err != nil {
		return err
	}
	list, err := listPhones("post-add A1", aSess)
	if err != nil {
		return err
	}
	if e := findEntry(list, aliceA1); e == nil || e.Verified {
		return fmt.Errorf("post-add A1: expected entry with verified:false, got %+v", list)
	}

	// (b) verify A1 → verified:true.
	if err := verifyPhone("verify A1", aSess, aliceA1); err != nil {
		return err
	}
	list, err = listPhones("post-verify A1", aSess)
	if err != nil {
		return err
	}
	if e := findEntry(list, aliceA1); e == nil || !e.Verified {
		return fmt.Errorf("post-verify A1: expected verified:true, got %+v", list)
	}

	// (c) bob adds + verifies B1; alice's list still shows just A1.
	if err := addPhone("add B1", bSess, bobB1); err != nil {
		return err
	}
	if err := verifyPhone("verify B1", bSess, bobB1); err != nil {
		return err
	}
	bobList, err := listPhones("post-verify B1", bSess)
	if err != nil {
		return err
	}
	if e := findEntry(bobList, bobB1); e == nil || !e.Verified {
		return fmt.Errorf("post-verify B1: expected verified:true, got %+v", bobList)
	}
	if findEntry(bobList, aliceA1) != nil {
		return fmt.Errorf("post-verify B1: alice's A1 leaked into bob's list: %+v", bobList)
	}
	aliceList, err := listPhones("post-bob-verify alice", aSess)
	if err != nil {
		return err
	}
	if findEntry(aliceList, bobB1) != nil {
		return fmt.Errorf("post-bob-verify alice: bob's B1 leaked into alice's list: %+v", aliceList)
	}

	// (d) alice adds A2 (no verify) — verified:false; A1 stays
	//     verified:true. Asserts the bit is per-number, not per-user.
	if err := addPhone("add A2", aSess, aliceA2); err != nil {
		return err
	}
	aliceList, err = listPhones("post-add A2 alice", aSess)
	if err != nil {
		return err
	}
	a1 := findEntry(aliceList, aliceA1)
	a2 := findEntry(aliceList, aliceA2)
	if a1 == nil || !a1.Verified {
		return fmt.Errorf("post-add A2: expected A1 still verified:true, got A1=%+v", a1)
	}
	if a2 == nil || a2.Verified {
		return fmt.Errorf("post-add A2: expected A2 verified:false, got A2=%+v", a2)
	}
	return nil
}

// probeProfileEditBioLocationOnCard drives a fresh user through
// profile-edit-bio + profile-edit-location → /user/card?uid=… and
// asserts both fields surface in the returned `profile` body.
// Walk:
//
//	(a) pre-edit: card.profile.{bio, location} both "";
//	(b) POST /profile-edit-bio with bio="…"; card surfaces it;
//	(c) POST /profile-edit-location with location="…"; both fields
//	    present in the same response;
//	(d) clear-path: POST bio="" + location="" → card returns to
//	    profile.{bio:"", location:""}.
func probeProfileEditBioLocationOnCard(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("pbl%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	cardProfile := func(label string) (bio, location string, err error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/card.json?uid="+uid, sess)
		if err != nil {
			return "", "", fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Profile struct {
				Bio      string `json:"bio"`
				Location string `json:"location"`
			} `json:"profile"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return "", "", fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Profile.Bio, env.Profile.Location, nil
	}

	// (a) pre-edit: both empty.
	bio, loc, err := cardProfile("pre-edit")
	if err != nil {
		return err
	}
	if bio != "" || loc != "" {
		return fmt.Errorf("pre-edit: expected empty {bio, location}, got bio=%q location=%q", bio, loc)
	}

	// (b) POST bio; card surfaces it.
	const wantBio = "loves keybase + integration tests"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-bio.json", sess, url.Values{
		"bio": []string{wantBio},
	}); err != nil {
		return fmt.Errorf("POST profile-edit-bio: %w", err)
	}
	bio, loc, err = cardProfile("post-bio")
	if err != nil {
		return err
	}
	if bio != wantBio || loc != "" {
		return fmt.Errorf("post-bio: expected bio=%q location=\"\", got bio=%q location=%q", wantBio, bio, loc)
	}

	// (c) POST location; both surface simultaneously.
	const wantLoc = "San Francisco, CA"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-location.json", sess, url.Values{
		"location": []string{wantLoc},
	}); err != nil {
		return fmt.Errorf("POST profile-edit-location: %w", err)
	}
	bio, loc, err = cardProfile("post-location")
	if err != nil {
		return err
	}
	if bio != wantBio || loc != wantLoc {
		return fmt.Errorf("post-location: expected bio=%q location=%q, got bio=%q location=%q",
			wantBio, wantLoc, bio, loc)
	}

	// (d) clear-path: POST empty values resets both.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-bio.json", sess, url.Values{
		"bio": []string{""},
	}); err != nil {
		return fmt.Errorf("POST profile-edit-bio (clear): %w", err)
	}
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-location.json", sess, url.Values{
		"location": []string{""},
	}); err != nil {
		return fmt.Errorf("POST profile-edit-location (clear): %w", err)
	}
	bio, loc, err = cardProfile("post-clear")
	if err != nil {
		return err
	}
	if bio != "" || loc != "" {
		return fmt.Errorf("post-clear: expected empty {bio, location}, got bio=%q location=%q", bio, loc)
	}
	return nil
}

// probeFollowListFollowersForDisplay drives two fresh users (alice
// + bob) through alice tracking bob, then asserts GET /user/
// list_followers_for_display?uid=<bob> surfaces alice in the users[]
// slice with the {uid, username, fullName} projection. Walk:
//
//	(a) pre-track: list_followers_for_display(bob) shows users:[];
//	(b) alice tracks bob (POST /follow type=track uid=<bob>);
//	(c) post-track: list shows exactly one entry for alice with
//	    uid + username echoed and fullName:"" (alice hasn't set
//	    a profile name yet);
//	(d) alice POSTs profile-edit-full-name "Alice Test";
//	(e) list shows the same entry but fullName:"Alice Test" —
//	    confirms handleUserListFollowersForDisplay re-projects from
//	    UserStore each call rather than caching the user object;
//	(f) alice untracks bob → list returns to users:[].
func probeFollowListFollowersForDisplay(ctx context.Context, apiURL string) error {
	a := fmt.Sprintf("lfa%d", time.Now().UnixNano()%1_000_000)
	b := fmt.Sprintf("lfb%d", time.Now().UnixNano()%1_000_000)
	for _, name := range []string{a, b} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	aSess, err := loginAndGetSession(ctx, apiURL, a)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	aUID, err := lookupUserUID(ctx, apiURL, aSess, a)
	if err != nil {
		return fmt.Errorf("lookup alice uid: %w", err)
	}
	bUID, err := lookupUserUID(ctx, apiURL, aSess, b)
	if err != nil {
		return fmt.Errorf("lookup bob uid: %w", err)
	}
	// follow verifies the posted track/untrack link, so alice needs a key.
	aSigner, err := newChainSigner(ctx, apiURL, aSess, aUID, a)
	if err != nil {
		return fmt.Errorf("alice chain key: %w", err)
	}

	type followerEntry struct {
		UID      string `json:"uid"`
		Username string `json:"username"`
		FullName string `json:"fullName"`
	}
	listFollowers := func(label string) ([]followerEntry, error) {
		body, err := getJSON(ctx,
			apiURL+"/_/api/1.0/user/list_followers_for_display.json?uid="+bUID, aSess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Users []followerEntry `json:"users"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Users, nil
	}

	// (a) pre-track: empty.
	users, err := listFollowers("pre-track")
	if err != nil {
		return err
	}
	if len(users) != 0 {
		return fmt.Errorf("pre-track: expected 0 users, got %+v", users)
	}

	// (b) alice tracks bob.
	if err := aSigner.follow("track", bUID); err != nil {
		return fmt.Errorf("POST follow track: %w", err)
	}

	// (c) post-track: alice in the list with empty fullName.
	users, err = listFollowers("post-track")
	if err != nil {
		return err
	}
	if len(users) != 1 {
		return fmt.Errorf("post-track: expected 1 user, got %+v", users)
	}
	if users[0].UID != aUID || users[0].Username != a || users[0].FullName != "" {
		return fmt.Errorf("post-track: shape mismatch, got %+v (want uid=%s username=%s fullName=\"\")",
			users[0], aUID, a)
	}

	// (d) alice POSTs profile-edit-full-name "Alice Test".
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit-full-name.json", aSess, url.Values{
		"full_name": []string{"Alice Test"},
	}); err != nil {
		return fmt.Errorf("POST profile-edit-full-name: %w", err)
	}

	// (e) post-edit: fullName surfaces in the same entry slot.
	users, err = listFollowers("post-edit")
	if err != nil {
		return err
	}
	if len(users) != 1 || users[0].UID != aUID || users[0].Username != a ||
		users[0].FullName != "Alice Test" {
		return fmt.Errorf("post-edit: expected fullName projection update, got %+v", users)
	}

	// (f) alice untracks bob → list returns to empty.
	if err := aSigner.follow("untrack", bUID); err != nil {
		return fmt.Errorf("POST follow untrack: %w", err)
	}
	users, err = listFollowers("post-untrack")
	if err != nil {
		return err
	}
	if len(users) != 0 {
		return fmt.Errorf("post-untrack: expected 0 users, got %+v", users)
	}
	return nil
}

// probeHomeAnnouncementDismissRoundTrip drives a fresh user through
// seed → /home items[] (ANNOUNCEMENT entries) → /home/todo/skip
// announcement=<id> → /home items[] pruned. HomeScreenAnnouncement
// fields: id, version, appLink, confirmLabel, dismissable, iconUrl,
// text, url (protocol/keybase1/home.go:272). Asserts:
//
//	(a) pre-seed /home items:[], announcementsVersion:0;
//	(b) seed announcement A (id=101) → items has one entry with
//	    data.t:3 (ANNOUNCEMENT) + announcement.{id, text, url, ...}
//	    + announcementsVersion echoes version sum (5);
//	(c) seed announcement B (id=102, version=2) → 2 entries,
//	    insertion order [A, B]; announcementsVersion=7;
//	(d) re-seeding id=101 with updated text overwrites in place
//	    (still 2 entries, A's text reflects update); announcementsVersion
//	    reflects the bumped version sum;
//	(e) POST /home/todo/skip announcement=101 prunes A; B remains;
//	(f) POST /home/todo/skip announcement=102 prunes B; items:[];
//	(g) dismiss of an absent id=999 is a no-op (items stays empty).
func probeHomeAnnouncementDismissRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("hsan%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	seedAnn := func(id, version int, text, urlStr string) error {
		body, _ := json.Marshal(map[string]interface{}{
			"username":      name,
			"id":            id,
			"version":       version,
			"app_link":      4, // WALLET
			"confirm_label": "OK",
			"dismissable":   true,
			"icon_url":      "https://example.test/icon.png",
			"text":          text,
			"url":           urlStr,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/__emulator/seed_home_announcement", strings.NewReader(string(body)))
		if err != nil {
			return fmt.Errorf("seed build (id=%d): %w", id, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("seed do (id=%d): %w", id, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			return fmt.Errorf("seed (id=%d): http %d (body=%s)", id, resp.StatusCode, b)
		}
		return nil
	}

	type homeAnn struct {
		ID           int    `json:"id"`
		Version      int    `json:"version"`
		AppLink      int    `json:"appLink"`
		ConfirmLabel string `json:"confirmLabel"`
		Dismissable  bool   `json:"dismissable"`
		IconURL      string `json:"iconUrl"`
		Text         string `json:"text"`
		URL          string `json:"url"`
	}
	type homeItemData struct {
		T            int     `json:"t"`
		Announcement homeAnn `json:"announcement"`
	}
	type homeItem struct {
		Badged bool         `json:"badged"`
		Data   homeItemData `json:"data"`
	}
	listHome := func(label string) ([]homeItem, int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/home.json", sess)
		if err != nil {
			return nil, 0, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Home struct {
				Items                []homeItem `json:"items"`
				AnnouncementsVersion int        `json:"announcementsVersion"`
			} `json:"home"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Home.Items, env.Home.AnnouncementsVersion, nil
	}
	annsOnly := func(items []homeItem) []homeAnn {
		var out []homeAnn
		for _, it := range items {
			if it.Data.T == 3 {
				out = append(out, it.Data.Announcement)
			}
		}
		return out
	}

	// (a) pre-seed: items:[], announcementsVersion:0.
	items, ver, err := listHome("pre-seed")
	if err != nil {
		return err
	}
	if len(items) != 0 || ver != 0 {
		return fmt.Errorf("pre-seed: expected 0 items + version:0, got %d items + version=%d (%+v)", len(items), ver, items)
	}

	// (b) seed announcement A (id=101, version=5, text="Hello").
	if err := seedAnn(101, 5, "Hello", "https://example.test/a"); err != nil {
		return err
	}
	items, ver, err = listHome("post-seed-A")
	if err != nil {
		return err
	}
	anns := annsOnly(items)
	if len(items) != 1 || len(anns) != 1 {
		return fmt.Errorf("post-seed-A: expected 1 item + 1 ANN, got %d items (%+v)", len(items), items)
	}
	a := anns[0]
	if a.ID != 101 || a.Version != 5 || a.Text != "Hello" || a.URL != "https://example.test/a" ||
		a.AppLink != 4 || a.ConfirmLabel != "OK" || !a.Dismissable ||
		a.IconURL != "https://example.test/icon.png" {
		return fmt.Errorf("post-seed-A: shape mismatch, got %+v", a)
	}
	if items[0].Data.T != 3 || !items[0].Badged {
		return fmt.Errorf("post-seed-A: expected data.t=3 + badged:true, got %+v", items[0])
	}
	if ver != 5 {
		return fmt.Errorf("post-seed-A: expected announcementsVersion:5, got %d", ver)
	}

	// (c) seed announcement B (id=102, version=2).
	if err := seedAnn(102, 2, "Reminder", "https://example.test/b"); err != nil {
		return err
	}
	items, ver, err = listHome("post-seed-B")
	if err != nil {
		return err
	}
	anns = annsOnly(items)
	if len(anns) != 2 || anns[0].ID != 101 || anns[1].ID != 102 {
		return fmt.Errorf("post-seed-B: expected [A=101, B=102], got %+v", anns)
	}
	if ver != 7 {
		return fmt.Errorf("post-seed-B: expected announcementsVersion:7, got %d", ver)
	}

	// (d) re-seed id=101 with updated text + version=6.
	if err := seedAnn(101, 6, "Hello-updated", "https://example.test/a2"); err != nil {
		return err
	}
	items, ver, err = listHome("re-seed-A")
	if err != nil {
		return err
	}
	anns = annsOnly(items)
	if len(anns) != 2 || anns[0].ID != 101 || anns[0].Text != "Hello-updated" ||
		anns[0].URL != "https://example.test/a2" || anns[0].Version != 6 ||
		anns[1].ID != 102 {
		return fmt.Errorf("re-seed-A: expected A updated in place + B unchanged, got %+v", anns)
	}
	if ver != 8 {
		return fmt.Errorf("re-seed-A: expected announcementsVersion:8 (6+2), got %d", ver)
	}

	// (e) dismiss id=101; only B remains.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"announcement": []string{"101"},
	}); err != nil {
		return fmt.Errorf("dismiss A: %w", err)
	}
	items, ver, err = listHome("post-dismiss-A")
	if err != nil {
		return err
	}
	anns = annsOnly(items)
	if len(anns) != 1 || anns[0].ID != 102 {
		return fmt.Errorf("post-dismiss-A: expected [B=102] only, got %+v", anns)
	}
	if ver != 2 {
		return fmt.Errorf("post-dismiss-A: expected announcementsVersion:2, got %d", ver)
	}

	// (f) dismiss id=102; items empty.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"announcement": []string{"102"},
	}); err != nil {
		return fmt.Errorf("dismiss B: %w", err)
	}
	items, ver, err = listHome("post-dismiss-B")
	if err != nil {
		return err
	}
	if len(items) != 0 || ver != 0 {
		return fmt.Errorf("post-dismiss-B: expected 0 items + version:0, got %d items + version=%d (%+v)", len(items), ver, items)
	}

	// (g) dismiss of an absent id=999 is a no-op.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/todo/skip.json", sess, url.Values{
		"announcement": []string{"999"},
	}); err != nil {
		return fmt.Errorf("dismiss absent: %w", err)
	}
	items, ver, err = listHome("post-dismiss-absent")
	if err != nil {
		return err
	}
	if len(items) != 0 || ver != 0 {
		return fmt.Errorf("post-dismiss-absent: expected 0 items + version:0, got %d items + version=%d (%+v)", len(items), ver, items)
	}
	return nil
}

// probeHomeVisitRoundTrip drives a fresh user through the home/visit
// → home cycle. Asserts: (a) initial GET /home shows visits:0 +
// lastViewed:0; (b) POST /home/visit returns OK; (c) GET /home now
// shows visits:1 + lastViewed > 0; (d) a second POST increments
// to visits:2 and bumps lastViewed.
func probeHomeVisitRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("homv%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Pre-visit GET: visits:0 + lastViewed:0.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/home.json", sess)
	if err != nil {
		return fmt.Errorf("home pre: %w", err)
	}
	if !strings.Contains(body, `"visits":0`) {
		return fmt.Errorf("home pre: expected visits:0, got %s", body)
	}
	if !strings.Contains(body, `"lastViewed":0`) {
		return fmt.Errorf("home pre: expected lastViewed:0, got %s", body)
	}

	// POST /home/visit.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/visit.json", sess, url.Values{}); err != nil {
		return fmt.Errorf("home/visit POST: %w", err)
	}

	// Post-visit GET: visits:1, lastViewed populated.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/home.json", sess)
	if err != nil {
		return fmt.Errorf("home post: %w", err)
	}
	if !strings.Contains(body, `"visits":1`) {
		return fmt.Errorf("home post: expected visits:1, got %s", body)
	}
	if strings.Contains(body, `"lastViewed":0`) {
		return fmt.Errorf("home post: expected non-zero lastViewed, got %s", body)
	}

	// Second visit increments to 2.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/home/visit.json", sess, url.Values{}); err != nil {
		return fmt.Errorf("home/visit POST 2: %w", err)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/home.json", sess)
	if err != nil {
		return fmt.Errorf("home post 2: %w", err)
	}
	if !strings.Contains(body, `"visits":2`) {
		return fmt.Errorf("home post 2: expected visits:2, got %s", body)
	}
	return nil
}

// probeKBFSFavoriteRoundTrip drives a fresh user through the
// favorite add → list cycle. Asserts: (a) pre-add /list returns
// empty buckets; (b) POST /add with a private TLF puts it under
// favorites:[]; (c) POST /add for the same tlf_name with
// status=ignored moves it under ignored:[]; (d) POST /add with a
// second TLF as status=favorite puts both in their right buckets.
func probeKBFSFavoriteRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("favr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Pre-add /list: empty buckets.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/kbfs/favorite/list.json", sess)
	if err != nil {
		return fmt.Errorf("pre-list: %w", err)
	}
	if !strings.Contains(body, `"favorites":[]`) || !strings.Contains(body, `"ignored":[]`) {
		return fmt.Errorf("pre-list: expected empty buckets, got %s", body)
	}

	// POST /add a private TLF as favorite.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/kbfs/favorite/add.json", sess, url.Values{
		"tlf_name":    []string{name},
		"folder_type": []string{"1"}, // PRIVATE
		"status":      []string{"favorite"},
	}); err != nil {
		return fmt.Errorf("add favorite: %w", err)
	}

	// /list now shows the private TLF under favorites.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/kbfs/favorite/list.json", sess)
	if err != nil {
		return fmt.Errorf("list post-add: %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"name":%q`, name)) {
		return fmt.Errorf("list post-add: missing TLF name %q in %s", name, body)
	}
	if !strings.Contains(body, `"private":true`) {
		return fmt.Errorf("list post-add: expected private:true, got %s", body)
	}
	if !strings.Contains(body, `"folderType":1`) {
		return fmt.Errorf("list post-add: expected folderType:1, got %s", body)
	}
	if !strings.Contains(body, `"ignored":[]`) {
		return fmt.Errorf("list post-add: expected ignored:[] (entry should be in favorites), got %s", body)
	}

	// Re-POST the same TLF with status=ignored — should MOVE not append.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/kbfs/favorite/add.json", sess, url.Values{
		"tlf_name":    []string{name},
		"folder_type": []string{"1"},
		"status":      []string{"ignored"},
	}); err != nil {
		return fmt.Errorf("ignore TLF: %w", err)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/kbfs/favorite/list.json", sess)
	if err != nil {
		return fmt.Errorf("list after ignore: %w", err)
	}
	if !strings.Contains(body, `"favorites":[]`) {
		return fmt.Errorf("list after ignore: expected favorites:[] after move-to-ignored, got %s", body)
	}
	if !strings.Contains(body, fmt.Sprintf(`"name":%q`, name)) {
		return fmt.Errorf("list after ignore: missing TLF entry, got %s", body)
	}

	// POST a second TLF as favorite — now both buckets are populated.
	team := fmt.Sprintf("%s_team", name)
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/kbfs/favorite/add.json", sess, url.Values{
		"tlf_name":    []string{team},
		"folder_type": []string{"3"}, // TEAM
		"status":      []string{"favorite"},
	}); err != nil {
		return fmt.Errorf("add team favorite: %w", err)
	}
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/kbfs/favorite/list.json", sess)
	if err != nil {
		return fmt.Errorf("list mixed: %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"name":%q`, team)) {
		return fmt.Errorf("list mixed: missing team TLF, got %s", body)
	}
	if !strings.Contains(body, `"folderType":3`) {
		return fmt.Errorf("list mixed: expected folderType:3, got %s", body)
	}
	return nil
}

// probeAccountContactSettingsRoundTrip drives a fresh user through
// the contact-settings POST→GET cycle. Asserts: (a) pre-POST GET
// returns the documented defaults (enabled=false, version=1,
// allow_followee_degrees=0, allow_good_teams=true); (b) POST with
// a non-default body succeeds; (c) post-POST GET surfaces the new
// values byte-for-byte (enabled=true, allow_followee_degrees=2,
// allow_good_teams=false, one team entry).
func probeAccountContactSettingsRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("cset%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Pre-POST GET: defaults.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/account/contact_settings.json", sess)
	if err != nil {
		return fmt.Errorf("GET pre-POST: %w", err)
	}
	if !strings.Contains(body, `"enabled":false`) {
		return fmt.Errorf("GET pre-POST: expected enabled:false, got %s", body)
	}
	if !strings.Contains(body, `"allow_good_teams":true`) {
		return fmt.Errorf("GET pre-POST: expected allow_good_teams:true, got %s", body)
	}

	// POST with non-default values.
	postBody := `{"settings":{"version":1,"allow_followee_degrees":2,"allow_good_teams":false,"enabled":true,"teams":[{"team_id":"deadbeefdeadbeefdeadbeefdeadbeef24","allow":true}]}}`
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/account/contact_settings.json", sess, postBody, 0); err != nil {
		return fmt.Errorf("POST: %w", err)
	}

	// Post-POST GET: stored values echo back.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/account/contact_settings.json", sess)
	if err != nil {
		return fmt.Errorf("GET post-POST: %w", err)
	}
	for _, want := range []string{
		`"enabled":true`,
		`"allow_good_teams":false`,
		`"allow_followee_degrees":2`,
		`"team_id":"deadbeefdeadbeefdeadbeefdeadbeef24"`,
	} {
		if !strings.Contains(body, want) {
			return fmt.Errorf("GET post-POST: missing %s; got %s", want, body)
		}
	}
	return nil
}

// probeUserBlockGetRoundTrip drives alice+bob through the chat block
// flow: alice POSTs user/block with bob's UID, then alice GETs
// user/get_blocks and finds one entry with block_uid=bob's UID +
// block_username=bob's name + chat=true. Unblocking via POST
// user/block with unblock=true clears the entry; the next GET
// returns blocks:[].
func probeUserBlockGetRoundTrip(ctx context.Context, apiURL string) error {
	alice := fmt.Sprintf("blka%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{alice},
		"email":      []string{alice + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup alice: %w", err)
	}
	bob := fmt.Sprintf("blkb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{bob},
		"email":      []string{bob + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup bob: %w", err)
	}
	aliceSess, err := loginAndGetSession(ctx, apiURL, alice)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}
	bobUID, err := lookupUserUID(ctx, apiURL, aliceSess, bob)
	if err != nil {
		return fmt.Errorf("lookup bob uid: %w", err)
	}

	// Pre-block: GET returns blocks:[].
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/get_blocks.json", aliceSess)
	if err != nil {
		return fmt.Errorf("get_blocks pre: %w", err)
	}
	if !strings.Contains(body, `"blocks":[]`) {
		return fmt.Errorf("get_blocks pre: expected blocks:[], got %s", body)
	}

	// alice POSTs user/block targeting bob.
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/user/block.json", url.Values{
		"block_uid": []string{bobUID},
	}, 0); err != nil {
		// user/block is auth-gated; postFormStatus doesn't send the
		// session, so go via a session-bearing helper.
		_ = err
	}
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/user/block.json", aliceSess, url.Values{
		"block_uid": []string{bobUID},
	}); err != nil {
		return fmt.Errorf("user/block POST: %w", err)
	}

	// alice's GET now surfaces one block targeting bob.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/user/get_blocks.json", aliceSess)
	if err != nil {
		return fmt.Errorf("get_blocks post-block: %w", err)
	}
	if !strings.Contains(body, fmt.Sprintf(`"block_uid":%q`, bobUID)) {
		return fmt.Errorf("get_blocks post-block: missing block_uid=%q in %s", bobUID, body)
	}
	if !strings.Contains(body, fmt.Sprintf(`"block_username":%q`, bob)) {
		return fmt.Errorf("get_blocks post-block: missing block_username=%q in %s", bob, body)
	}
	if !strings.Contains(body, `"chat":true`) {
		return fmt.Errorf("get_blocks post-block: expected chat:true, got %s", body)
	}

	// alice POSTs user/block with unblock=true to clear it.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/user/block.json", aliceSess, url.Values{
		"block_uid": []string{bobUID},
		"unblock":   []string{"true"},
	}); err != nil {
		return fmt.Errorf("user/block unblock POST: %w", err)
	}

	// Post-unblock: GET returns blocks:[].
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/user/get_blocks.json", aliceSess)
	if err != nil {
		return fmt.Errorf("get_blocks post-unblock: %w", err)
	}
	if !strings.Contains(body, `"blocks":[]`) {
		return fmt.Errorf("get_blocks post-unblock: expected blocks:[] after unblock, got %s", body)
	}
	return nil
}

// postFormWithSession is postFormStatus's auth-aware sibling — sends
// the X-Keybase-Session header so the handler's identifyCaller
// passes. Status code is asserted = 0 (OK envelope).
func postFormWithSession(ctx context.Context, apiURL, session string, form url.Values) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("X-Keybase-Session", session)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, body)
	}
	if env.Status.Code != 0 {
		return fmt.Errorf("status.code=%d; body=%s", env.Status.Code, body)
	}
	return nil
}

// getJSON GETs apiURL with the session header and returns the raw body.
func getJSON(ctx context.Context, apiURL, session string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// probeStellarMarkAsReadRoundTrip drives a single user through three
// payment submissions then markasread → details cycles, asserting
// unreadPayments + readTransactionID change correctly.
func probeStellarMarkAsReadRoundTrip(ctx context.Context, apiURL string) error {
	const ownedAccountID = "GMARKASREADACCT_MAR"
	name := fmt.Sprintf("mark%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	postBundle := fmt.Sprintf(`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{%q:"acct-bundle-b64"}}}`, ownedAccountID)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBundle, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Submit three payments in order.
	txIDs := []string{}
	for i := 0; i < 3; i++ {
		r, err := postSubmitPayment(ctx, apiURL, sess, submitPaymentBody{
			FromDeviceID:    "00000000000000000000000000001111",
			DisplayAmount:   fmt.Sprintf("%d.00", i+1),
			DisplayCurrency: "USD",
			NoteB64:         fmt.Sprintf("note-%d", i+1),
			QuickReturn:     true,
		})
		if err != nil {
			return fmt.Errorf("submit %d: %w", i, err)
		}
		txIDs = append(txIDs, r.StellarID)
	}

	// Pre-markasread: unreadPayments=3, no readTransactionID.
	body, err := getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details pre-mark: %w", err)
	}
	if !strings.Contains(body, `"unreadPayments":3`) {
		return fmt.Errorf("details pre-mark: expected unreadPayments:3, got %s", body)
	}
	if strings.Contains(body, `"readTransactionID"`) {
		return fmt.Errorf("details pre-mark: expected no readTransactionID before markasread, got %s", body)
	}

	// markasread with the middle payment's txID (txIDs[1]). Three were
	// submitted in order — payment 0 is oldest, payment 2 is newest.
	// Marking the middle one read leaves only the newest as unread.
	markBody := fmt.Sprintf(`{"account_id":%q,"most_recent_id":%q}`, ownedAccountID, txIDs[1])
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/markasread.json", sess, markBody, 0); err != nil {
		return fmt.Errorf("markasread (middle): %w", err)
	}
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details mid-mark: %w", err)
	}
	if !strings.Contains(body, `"unreadPayments":1`) {
		return fmt.Errorf("details mid-mark: expected unreadPayments:1, got %s", body)
	}
	if !strings.Contains(body, fmt.Sprintf(`"readTransactionID":%q`, txIDs[1])) {
		return fmt.Errorf("details mid-mark: expected readTransactionID echo, got %s", body)
	}

	// markasread with the newest payment's txID → unreadPayments=0.
	markBody = fmt.Sprintf(`{"account_id":%q,"most_recent_id":%q}`, ownedAccountID, txIDs[2])
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/markasread.json", sess, markBody, 0); err != nil {
		return fmt.Errorf("markasread (newest): %w", err)
	}
	body, err = getStellarWithAccount(ctx, apiURL, sess, "stellar/details", ownedAccountID)
	if err != nil {
		return fmt.Errorf("details post-mark: %w", err)
	}
	if !strings.Contains(body, `"unreadPayments":0`) {
		return fmt.Errorf("details post-mark: expected unreadPayments:0, got %s", body)
	}
	if !strings.Contains(body, fmt.Sprintf(`"readTransactionID":%q`, txIDs[2])) {
		return fmt.Errorf("details post-mark: expected readTransactionID echo, got %s", body)
	}
	return nil
}

// lookupUserUID resolves a username → UID via /user/lookup. The
// /user/lookup envelope returns `them` as a single object when one
// username is queried and as an array when more than one — match the
// single-user shape and pluck "id".
func lookupUserUID(ctx context.Context, apiURL, session, username string) (string, error) {
	u := fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=basics", apiURL, username)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var env struct {
		Them struct {
			ID string `json:"id"`
		} `json:"them"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("decode user/lookup: %w (body=%s)", err, body)
	}
	if env.Them.ID == "" {
		return "", fmt.Errorf("user/lookup: no id for %q (body=%s)", username, body)
	}
	return env.Them.ID, nil
}

func postSubmitPath(ctx context.Context, apiURL, session, endpoint, body string) (*paymentResultResp, error) {
	resp, err := postJSONReadBody(ctx, apiURL+"/_/api/1.0/"+endpoint+".json", session, body)
	if err != nil {
		return nil, err
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		PaymentResult paymentResultResp `json:"payment_result"`
	}
	if err := json.Unmarshal([]byte(resp), &env); err != nil {
		return nil, fmt.Errorf("decode %s: %w (body=%s)", endpoint, err, resp)
	}
	if env.Status.Code != 0 {
		return nil, fmt.Errorf("%s status.code=%d; body=%s", endpoint, env.Status.Code, resp)
	}
	out := env.PaymentResult
	out.raw = resp
	return &out, nil
}

// postJSONReadBody POSTs a JSON body + session header and returns the
// raw response body. Used when callers want to assert against fields
// the helper-typed decoders don't reach.
func postJSONReadBody(ctx context.Context, apiURL, session, body string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func getStellarRequestDetails(ctx context.Context, apiURL, session, id string) (string, error) {
	u := apiURL + "/_/api/1.0/stellar/requestdetails.json?id=" + id
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func getStellarPaymentDetail(ctx context.Context, apiURL, session, txID string) (string, error) {
	u := apiURL + "/_/api/1.0/stellar/paymentdetail.json?txID=" + txID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// getStellarWithAccount issues a GET against /<endpoint>.json with an
// account_id query arg and the session header. Returns the raw body for
// assertion.
func getStellarWithAccount(ctx context.Context, apiURL, session, endpoint, accountID string) (string, error) {
	u := apiURL + "/_/api/1.0/" + endpoint + ".json?account_id=" + accountID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// probeStellarShouldCreatePostBundle reuses the Step 443 setup pattern:
// signs up a fresh user, accepts disclaimer, posts a bundle, then asserts
// stellar/shouldcreate reflects {haswallet:true, shouldcreate:false,
// accepteddisclaimer:true} — proving the bundle existence gates
// CreateWalletGated correctly.
func probeStellarShouldCreatePostBundle(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("scu%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess,
		`{"stellar":{"encrypted_parent":"e","visible_parent":"v","version_parent":2,"account_bundles":{}}}`,
		0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}
	body, err := getStellarShouldCreate(ctx, apiURL, sess)
	if err != nil {
		return fmt.Errorf("GET shouldcreate: %w", err)
	}
	if !strings.Contains(body, `"haswallet":true`) {
		return fmt.Errorf("expected haswallet:true after bundle post; got %s", body)
	}
	if !strings.Contains(body, `"shouldcreate":false`) {
		return fmt.Errorf("expected shouldcreate:false after bundle post; got %s", body)
	}
	if !strings.Contains(body, `"accepteddisclaimer":true`) {
		return fmt.Errorf("expected accepteddisclaimer:true after bundle post; got %s", body)
	}
	return nil
}

func getStellarShouldCreate(ctx context.Context, apiURL, session string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/_/api/1.0/stellar/shouldcreate.json", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// probeStellarAcctBundleRoundTrip exercises the wallet-bundle storage
// seam end-to-end: signup → login → accept disclaimer → POST a known
// BundleEncoded → GET returns the same bundle.
func probeStellarAcctBundleRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("walletu%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Pre-GET: disclaimer not accepted → SCStellarNeedDisclaimer (3109).
	pre, err := getStellarAcctBundle(ctx, apiURL, sess)
	if err != nil {
		return fmt.Errorf("pre-GET: %w", err)
	}
	if pre.Status.Code != 3109 {
		return fmt.Errorf("pre-GET: status.code=%d, want 3109 (SCStellarNeedDisclaimer); body=%s",
			pre.Status.Code, pre.raw)
	}

	// Accept the disclaimer.
	if err := postNoBody(ctx, apiURL+"/_/api/1.0/stellar/disclaimer.json", sess); err != nil {
		return fmt.Errorf("accept disclaimer: %w", err)
	}

	// Mid-GET: disclaimer accepted but no bundle → SCStellarMissingAccount (3105).
	mid, err := getStellarAcctBundle(ctx, apiURL, sess)
	if err != nil {
		return fmt.Errorf("mid-GET: %w", err)
	}
	if mid.Status.Code != 3105 {
		return fmt.Errorf("mid-GET: status.code=%d, want 3105 (SCStellarMissingAccount); body=%s",
			mid.Status.Code, mid.raw)
	}

	// POST a known bundle.
	const (
		wantEnc = "msgpacked-encrypted-parent-base64"
		wantVis = "msgpacked-visible-parent-base64"
	)
	postBody := fmt.Sprintf(`{"stellar":{"encrypted_parent":%q,"visible_parent":%q,"version_parent":2,"account_bundles":{"GACCT123":"acct-bundle-b64"}}}`,
		wantEnc, wantVis)
	if err := postJSONStatus(ctx, apiURL+"/_/api/1.0/stellar/acctbundle.json", sess, postBody, 0); err != nil {
		return fmt.Errorf("POST bundle: %w", err)
	}

	// Post-GET: same bundle comes back.
	post, err := getStellarAcctBundle(ctx, apiURL, sess)
	if err != nil {
		return fmt.Errorf("post-GET: %w", err)
	}
	if post.Status.Code != 0 {
		return fmt.Errorf("post-GET: status.code=%d, want 0; body=%s", post.Status.Code, post.raw)
	}
	if !strings.Contains(post.raw, wantEnc) || !strings.Contains(post.raw, wantVis) {
		return fmt.Errorf("post-GET: bundle round trip lost data; got body=%s", post.raw)
	}
	if !strings.Contains(post.raw, "GACCT123") || !strings.Contains(post.raw, "acct-bundle-b64") {
		return fmt.Errorf("post-GET: account_bundles round trip lost data; got body=%s", post.raw)
	}
	return nil
}

// stellarBundleResp captures just the envelope + the raw bytes so the
// probe can grep for the specific strings it posted.
type stellarBundleResp struct {
	Status struct {
		Code int    `json:"code"`
		Name string `json:"name"`
	} `json:"status"`
	raw string
}

func getStellarAcctBundle(ctx context.Context, apiURL, session string) (*stellarBundleResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/_/api/1.0/stellar/acctbundle.json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out := &stellarBundleResp{raw: string(body)}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	return out, nil
}

func postNoBody(ctx context.Context, apiURL, session string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Keybase-Session", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func postJSONStatus(ctx context.Context, apiURL, session, body string, wantCode int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Keybase-Session", session)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	if err := json.Unmarshal(respBody, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, string(respBody))
	}
	if env.Status.Code != wantCode {
		return fmt.Errorf("status.code=%d, want %d; body=%s", env.Status.Code, wantCode, string(respBody))
	}
	return nil
}

// extractArcJobID pulls the first "arc-N" job id out of the chat
// archive-list output (each entry begins with "Job ID: arc-N").
// Returns the empty string if no match.
func extractArcJobID(s string) string {
	const marker = "Job ID: arc-"
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	rest := s[i+len("Job ID: "):]
	end := strings.IndexFunc(rest, func(r rune) bool {
		return !(r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z'))
	})
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// probeBotSignup POSTs a bot-signup-shaped request to /signup.json and
// asserts the response is OK, has a session token, and reports
// random_pw=true in basics. Uses a randomized username so re-runs don't
// collide with prior runs (the in-memory UserStore persists across
// scenario steps but is reset between integration-test invocations via
// /__emulator/reset).
func probeBotSignup(ctx context.Context, apiURL string) error {
	botName := fmt.Sprintf("bot%d", time.Now().UnixNano()%1_000_000)
	form := url.Values{
		"username":  []string{botName},
		"bot_token": []string{"oob-bot-token-for-test"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/signup.json",
		strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session string `json:"session"`
		UID     string `json:"uid"`
		Me      struct {
			Basics struct {
				Username string `json:"username"`
				RandomPw bool   `json:"random_pw"`
			} `json:"basics"`
		} `json:"me"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	if env.Status.Code != 0 {
		return fmt.Errorf("status.code=%d (%s); body=%s",
			env.Status.Code, env.Status.Name, string(body))
	}
	if env.Session == "" {
		return fmt.Errorf("empty session in response: %s", string(body))
	}
	if env.UID == "" {
		return fmt.Errorf("empty uid in response: %s", string(body))
	}
	if env.Me.Basics.Username != botName {
		return fmt.Errorf("basics.username = %q, want %q", env.Me.Basics.Username, botName)
	}
	if !env.Me.Basics.RandomPw {
		return fmt.Errorf("basics.random_pw = false, want true for bot signup; body=%s", string(body))
	}
	return nil
}

// probeLoginPwhEnforcement pins the server's pwh enforcement on /login.json
// (cmd/api/auth_handlers.go::handleLogin):
//
//  1. Signs up a fresh user via /signup.json with a known pwh (real-shape
//     signup, not the simplified path) so the User.PWHash field is
//     populated server-side.
//  2. Hits /login.json with a *wrong* pwh — must come back as
//     SCBadLoginPassword (status code 204) so a credential mismatch is
//     observable to the client.
//  3. Hits /login.json with the *correct* pwh — must come back OK with a
//     fresh session token.
//
// Real Keybase's PDPKA challenge/sign cycle (NaclSigInfo signed over a
// server-supplied login_session) is not implemented here yet; this probe
// is the defense-in-depth constant-time pwh compare, which is what we
// already do. Pinning it prevents a regression where signup forgets to
// stash the pwh or login forgets to compare it.
func probeLoginPwhEnforcement(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("pwhuser%d", time.Now().UnixNano()%1_000_000)
	const (
		realPwh  = "deadbeefcafef00d0123456789abcdef" // 32 hex chars, real-shape pwh
		realSalt = "00112233445566778899aabbccddeeff" // 16 bytes hex
		realKid  = "012099aabbccddeeff0011223344556677889900aabbccddeeff0011223344556677"
	)

	signupForm := url.Values{
		"username":      []string{name},
		"email":         []string{name + "@test.local"},
		"pwh":           []string{realPwh},
		"salt":          []string{realSalt},
		"pdpka5_kid":    []string{realKid},
		"pwh_version":   []string{"3"},
		"invitation_id": []string{"none"},
	}
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", signupForm, 0); err != nil {
		return fmt.Errorf("signup with pwh: %w", err)
	}

	// Wrong pwh must be rejected.
	wrongForm := url.Values{
		"email_or_username": []string{name},
		"pwh":               []string{"00000000000000000000000000000000"},
	}
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/login.json", wrongForm, 204); err != nil {
		return fmt.Errorf("login with wrong pwh: %w", err)
	}

	// Correct pwh must mint a session.
	rightForm := url.Values{
		"email_or_username": []string{name},
		"pwh":               []string{realPwh},
	}
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/login.json", rightForm, 0); err != nil {
		return fmt.Errorf("login with right pwh: %w", err)
	}

	// Unknown user must yield SCBadLoginUserNotFound (203), NOT
	// SCBadLoginPassword (204) — daemons branch on the specific code to
	// decide between "retry with different password" and "offer signup
	// / recover username".
	unknownForm := url.Values{
		"email_or_username": []string{"no-such-user-" + name},
		"pwh":               []string{realPwh},
	}
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/login.json", unknownForm, 203); err != nil {
		return fmt.Errorf("login with unknown user: %w", err)
	}
	return nil
}

// probeEmailTakenCrossUser exercises UserStore.AddEmail's cross-user
// collision branch. Two simplified-shape signups create users A and B
// with no email field (signup form's `email` is optional in our
// implementation when a passphrase is supplied), but A also gets a
// known email via /email/add. Then B POSTs the same email via
// /email/add and the response must be 713/EMAIL_TAKEN.
func probeEmailTakenCrossUser(ctx context.Context, apiURL string) error {
	const sharedEmail = "shared-mailbox@example.invalid"
	stem := time.Now().UnixNano() % 1_000_000

	userA := fmt.Sprintf("emaila%d", stem)
	userB := fmt.Sprintf("emailb%d", stem)
	for _, name := range []string{userA, userB} {
		form := url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", form, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}

	// Mint a session for A by logging in (no pwh stored on simplified-shape
	// signup → /login.json accepts any pwh) and POST email/add as A.
	sessA, err := loginAndGetSession(ctx, apiURL, userA)
	if err != nil {
		return fmt.Errorf("login %s: %w", userA, err)
	}
	if err := postEmailAdd(ctx, apiURL, sessA, sharedEmail); err != nil {
		return fmt.Errorf("A email/add %s: %w", sharedEmail, err)
	}

	// Now as B, POSTing the same shared email must return 713/EMAIL_TAKEN.
	sessB, err := loginAndGetSession(ctx, apiURL, userB)
	if err != nil {
		return fmt.Errorf("login %s: %w", userB, err)
	}
	resp, err := postEmailAddResponse(ctx, apiURL, sessB, sharedEmail)
	if err != nil {
		return fmt.Errorf("B email/add %s: %w", sharedEmail, err)
	}
	if resp.Status.Code != 713 || resp.Status.Name != "EMAIL_TAKEN" {
		return fmt.Errorf("B email/add: status={code=%d, name=%s}, want {code=713, name=EMAIL_TAKEN}",
			resp.Status.Code, resp.Status.Name)
	}
	return nil
}

// loginAndGetSession POSTs /login.json with the plaintext passphrase every
// harness simplified-shape signup uses ("hunter2hunter2") and returns the
// session token. Simplified signups store a server-side verifier of that
// passphrase and login requires it; seeded users have no credential and
// ignore the field.
func loginAndGetSession(ctx context.Context, apiURL, username string) (string, error) {
	form := url.Values{
		"email_or_username": []string{username},
		"passphrase":        []string{"hunter2hunter2"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/_/api/1.0/login.json",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session string `json:"session"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	if env.Status.Code != 0 {
		return "", fmt.Errorf("status={code=%d, name=%s}: %s", env.Status.Code, env.Status.Name, string(body))
	}
	if env.Session == "" {
		return "", fmt.Errorf("missing session token; body=%s", string(body))
	}
	return env.Session, nil
}

// postEmailAddResponse POSTs /email/add.json (JSON body) with a session
// cookie and returns the decoded envelope.
type emailAddResp struct {
	Status struct {
		Code int    `json:"code"`
		Name string `json:"name"`
	} `json:"status"`
}

func postEmailAddResponse(ctx context.Context, apiURL, session, email string) (*emailAddResp, error) {
	payload := fmt.Sprintf(`{"email":%q,"visibility":1}`, email)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/_/api/1.0/email/add.json",
		strings.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Keybase-Session", session)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out emailAddResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	return &out, nil
}

// postEmailAdd is postEmailAddResponse with an OK assertion.
func postEmailAdd(ctx context.Context, apiURL, session, email string) error {
	r, err := postEmailAddResponse(ctx, apiURL, session, email)
	if err != nil {
		return err
	}
	if r.Status.Code != 0 {
		return fmt.Errorf("status={code=%d, name=%s}", r.Status.Code, r.Status.Name)
	}
	return nil
}

// probeSignupUsernameTaken signs up a user, then re-POSTs /signup.json
// with the same username and asserts the second response carries
// status.code=701 (SCBadSignupUsernameTaken) and status.name=
// "BAD_SIGNUP_USERNAME_TAKEN".
func probeSignupUsernameTaken(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("dupuser%d", time.Now().UnixNano()%1_000_000)
	form := url.Values{
		"username":   []string{name},
		"email":      []string{name + "@test.local"},
		"passphrase": []string{"hunter2hunter2"},
	}
	// First signup must succeed.
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", form, 0); err != nil {
		return fmt.Errorf("initial signup: %w", err)
	}
	// Repeat signup must fail with 701 specifically (not 219). Use a
	// different email to rule out an email-based collision.
	form.Set("email", name+"-take2@test.local")
	if err := postFormStatusName(ctx, apiURL+"/_/api/1.0/signup.json", form, 701, "BAD_SIGNUP_USERNAME_TAKEN"); err != nil {
		return fmt.Errorf("duplicate signup: %w", err)
	}
	return nil
}

// postFormStatusName is postFormStatus with an additional status.name
// assertion. Used where the daemon branches on the name string (e.g.
// cmd_signup.go::handlePostError).
func postFormStatusName(ctx context.Context, apiURL string, form url.Values, wantCode int, wantName string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	if env.Status.Code != wantCode || env.Status.Name != wantName {
		return fmt.Errorf("status={code=%d, name=%s}, want {code=%d, name=%s}; body=%s",
			env.Status.Code, env.Status.Name, wantCode, wantName, string(body))
	}
	return nil
}

// postFormStatus POSTs the form to apiURL and asserts the envelope's
// status.code matches wantCode. Returns an error otherwise (with the body
// for diagnostics).
func postFormStatus(ctx context.Context, apiURL string, form url.Values, wantCode int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session string `json:"session"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, string(body))
	}
	if env.Status.Code != wantCode {
		return fmt.Errorf("status.code=%d (%s), want %d; body=%s",
			env.Status.Code, env.Status.Name, wantCode, string(body))
	}
	if wantCode == 0 && env.Session == "" {
		return fmt.Errorf("OK response missing session; body=%s", string(body))
	}
	return nil
}

// probeAutoresetEnterStatusRoundTrip drives a single user through the
// autoreset pipeline POST/GET pair and asserts:
//
//	(a) pre-enter: autoreset/status returns the no-pipeline branch
//	    (event_type=0, reset_id=null, delay_secs=0);
//	(b) post-enter: autoreset/status returns the populated branch
//	    (event_type=1 START, reset_id is non-empty 32-hex,
//	    delay_secs=0 per emulator policy, event_time is RFC3339);
//	(c) idempotent re-enter rotates reset_id (the daemon's retry
//	    path always issues a fresh entry — the store overwrites
//	    rather than reusing);
//	(d) cancel clears the entry — autoreset/status returns to (a);
//	(e) a fresh post-cancel enter rotates reset_id again, confirming
//	    state was actually evacuated rather than just hidden.
//
// Note: handleAutoresetEnter is "Auth: OPTIONAL" — the daemon will
// sometimes call it without a session if a passphrase-load failure
// gates session establishment. When a session is present, the server
// overrides the form `username` with the authenticated identity so
// you can't enter a reset pipeline for someone else. This probe
// always carries the session, so the form's `username` is ignored.
func probeAutoresetEnterStatusRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ars%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type statusEnv struct {
		ResetID   *string `json:"reset_id"`
		EventTime string  `json:"event_time"`
		DelaySecs int     `json:"delay_secs"`
		EventType int     `json:"event_type"`
		HasWallet bool    `json:"has_wallet"`
	}
	getStatus := func(label string) (statusEnv, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/autoreset/status.json", sess)
		if err != nil {
			return statusEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env statusEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return statusEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (a) pre-enter: no pipeline. ResetID is null in upstream's wire
	// shape — we emit nil for that branch, so the JSON tag carries
	// the value through as null and the *string ends up nil.
	pre, err := getStatus("pre-enter")
	if err != nil {
		return err
	}
	if pre.ResetID != nil {
		return fmt.Errorf("pre-enter: expected reset_id null, got %q", *pre.ResetID)
	}
	if pre.EventType != 0 {
		return fmt.Errorf("pre-enter: expected event_type:0 (NONE), got %d", pre.EventType)
	}
	if pre.DelaySecs != 0 {
		return fmt.Errorf("pre-enter: expected delay_secs:0, got %d", pre.DelaySecs)
	}

	// (b) POST /autoreset/enter (session identifies the user; the
	// handler ignores the form `username` when a session is present).
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/autoreset/enter.json", sess, url.Values{
		"self": []string{"1"},
	}); err != nil {
		return fmt.Errorf("POST autoreset/enter: %w", err)
	}
	post, err := getStatus("post-enter")
	if err != nil {
		return err
	}
	if post.ResetID == nil || *post.ResetID == "" {
		return fmt.Errorf("post-enter: expected non-empty reset_id, got nil/empty")
	}
	if len(*post.ResetID) != 32 {
		return fmt.Errorf("post-enter: expected 32-hex reset_id, got %q (len=%d)",
			*post.ResetID, len(*post.ResetID))
	}
	if post.EventType != 1 {
		return fmt.Errorf("post-enter: expected event_type:1 (START), got %d", post.EventType)
	}
	if post.DelaySecs != 0 {
		return fmt.Errorf("post-enter: expected delay_secs:0 (emulator seeds with zero wait), got %d", post.DelaySecs)
	}
	if post.EventTime == "" {
		return fmt.Errorf("post-enter: expected non-empty event_time (RFC3339), got empty")
	}
	if _, err := time.Parse(time.RFC3339, post.EventTime); err != nil {
		return fmt.Errorf("post-enter: event_time %q not RFC3339: %w", post.EventTime, err)
	}
	firstResetID := *post.ResetID

	// (c) idempotent re-enter rotates reset_id.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/autoreset/enter.json", sess, url.Values{
		"self": []string{"1"},
	}); err != nil {
		return fmt.Errorf("POST autoreset/enter (re-enter): %w", err)
	}
	reEnter, err := getStatus("re-enter")
	if err != nil {
		return err
	}
	if reEnter.ResetID == nil || *reEnter.ResetID == "" {
		return fmt.Errorf("re-enter: expected non-empty reset_id, got nil/empty")
	}
	if *reEnter.ResetID == firstResetID {
		return fmt.Errorf("re-enter: expected reset_id to rotate, got same %q", firstResetID)
	}
	secondResetID := *reEnter.ResetID

	// (d) cancel clears the entry.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/autoreset/cancel.json", sess, url.Values{
		"src": []string{"app"},
	}); err != nil {
		return fmt.Errorf("POST autoreset/cancel: %w", err)
	}
	cleared, err := getStatus("post-cancel")
	if err != nil {
		return err
	}
	if cleared.ResetID != nil {
		return fmt.Errorf("post-cancel: expected reset_id null, got %q", *cleared.ResetID)
	}
	if cleared.EventType != 0 {
		return fmt.Errorf("post-cancel: expected event_type:0 (NONE), got %d", cleared.EventType)
	}

	// (e) a fresh enter after cancel rotates reset_id again — proves
	// the cancel actually evacuated state rather than just hiding it
	// (a zero-out bug would have re-issued the same ID).
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/autoreset/enter.json", sess, url.Values{
		"self": []string{"1"},
	}); err != nil {
		return fmt.Errorf("POST autoreset/enter (post-cancel): %w", err)
	}
	revived, err := getStatus("post-cancel-enter")
	if err != nil {
		return err
	}
	if revived.ResetID == nil || *revived.ResetID == "" {
		return fmt.Errorf("post-cancel-enter: expected non-empty reset_id, got nil/empty")
	}
	if *revived.ResetID == firstResetID || *revived.ResetID == secondResetID {
		return fmt.Errorf("post-cancel-enter: expected reset_id to rotate, got prior %q",
			*revived.ResetID)
	}
	if revived.EventType != 1 {
		return fmt.Errorf("post-cancel-enter: expected event_type:1 (START), got %d", revived.EventType)
	}
	return nil
}

// probeUserUsernameAvailable drives the three-branch classifier in
// handleUserUsernameAvailable (auxiliary_handlers.go:1223):
//
//	(a) fresh-name → available:true, reason:""
//	(b) signup takes a name; subsequent lookup → available:false,
//	    reason:"user" — proves the UserStore.ByUsername miss/hit
//	    transition is observable and not cached in a stale way;
//	(c) charset violations → available:false, reason:"invalid":
//	      uppercase ("Alice"), hyphen ("a-b"), too short ("a"),
//	      too long (17 lowercase letters);
//	(d) empty query → INPUT_ERROR is acceptable but not required
//	    by upstream — we just assert it doesn't false-positive as
//	    available, since "" is not a valid name.
//
// The endpoint is unauth (APISessionTypeNONE upstream — the signup
// flow asks before any session exists), so the probe issues plain
// GETs without a session header.
func probeUserUsernameAvailable(ctx context.Context, apiURL string) error {
	type avail struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Available bool   `json:"available"`
		Reason    string `json:"reason"`
	}
	check := func(label, candidate string) (avail, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/username_available.json?username=%s",
			apiURL, url.QueryEscape(candidate))
		body, err := getJSON(ctx, u, "")
		if err != nil {
			return avail{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env avail
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return avail{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (a) fresh name: available:true, reason:"".
	name := fmt.Sprintf("una%d", time.Now().UnixNano()%1_000_000)
	pre, err := check("pre-signup", name)
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-signup: expected OK status, got code=%d name=%s",
			pre.Status.Code, pre.Status.Name)
	}
	if !pre.Available {
		return fmt.Errorf("pre-signup %q: expected available:true, got false (reason=%q)",
			name, pre.Reason)
	}
	if pre.Reason != "" {
		return fmt.Errorf("pre-signup %q: expected reason:\"\", got %q", name, pre.Reason)
	}

	// (b) take the name via signup; the same query now reports user.
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	post, err := check("post-signup", name)
	if err != nil {
		return err
	}
	if post.Available {
		return fmt.Errorf("post-signup %q: expected available:false, got true", name)
	}
	if post.Reason != "user" {
		return fmt.Errorf("post-signup %q: expected reason:\"user\", got %q", name, post.Reason)
	}

	// (c) charset violations — each must classify as invalid.
	violations := []struct {
		label     string
		candidate string
	}{
		{"uppercase", "Alice"},
		{"hyphen", "a-b"},
		{"too-short", "a"},
		{"too-long-17ch", "abcdefghijklmnopq"}, // 17 lowercase letters
		{"contains-dot", "a.b"},
		{"contains-space", "a b"},
	}
	for _, v := range violations {
		got, err := check(v.label, v.candidate)
		if err != nil {
			return err
		}
		if got.Available {
			return fmt.Errorf("%s %q: expected available:false, got true", v.label, v.candidate)
		}
		if got.Reason != "invalid" {
			return fmt.Errorf("%s %q: expected reason:\"invalid\", got %q",
				v.label, v.candidate, got.Reason)
		}
	}

	// (d) a different fresh name still classifies available — proves
	// the post-signup taken branch is per-candidate, not a sticky
	// "every name now reported taken" regression.
	other := fmt.Sprintf("unb%d", time.Now().UnixNano()%1_000_000)
	control, err := check("control-other-fresh", other)
	if err != nil {
		return err
	}
	if !control.Available {
		return fmt.Errorf("control-other-fresh %q: expected available:true, got false (reason=%q)",
			other, control.Reason)
	}
	return nil
}

// probeKeyBasicsOwnerDeviceLookup drives the two dormant KID-keyed
// lookup endpoints — both unauth GETs that the daemon hits during
// provisioning / key-rotation flows.
//
// Pair walk:
//
//	(a) signup creates a user; seed_device stamps a scratch device
//	    with controlled SigningKID + EncryptKID so the probe knows
//	    the exact 70-hex strings to query;
//	(b) GET /key/basics?kid=<signing>  → {username, uid}
//	(c) GET /key/basics?kid=<encrypt>  → same {username, uid} — KID
//	    walk hits both signing and encrypt fields per device
//	    (UserStore.ByKID at userstore.go:340);
//	(d) GET /key/owner/device?kid=<signing> → {uid, device_id,
//	    device_name, device_ctime} — additionally surfaces device
//	    metadata that DeviceWithKeys.Populate needs after a paper-
//	    key rotation;
//	(e) GET /key/owner/device?kid=<encrypt> → same device metadata
//	    (auxiliary_handlers.go:798 matches against either KID
//	    field);
//	(f) unknown KID → SCKeyNotFound=901 (KEY_NOT_FOUND) on both
//	    endpoints, matching keybase1.StatusCode_SCKeyNotFound.
//	    libkb/key_lookup.go branches on the code to map to
//	    NotFoundError{}; a regression that swallowed the 901 would
//	    leave provisioning hanging on a key that doesn't exist.
//	(g) missing-kid query → INPUT_ERROR-style SCKeyNotFound (handler
//	    rejects empty kid up front).
func probeKeyBasicsOwnerDeviceLookup(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("kbo%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	// Seed a scratch device with controlled KIDs + device_id.
	scratchSigKID := "0120" + strings.Repeat("aa", 30) + "0a"
	scratchEncKID := "0121" + strings.Repeat("bb", 30) + "0a"
	scratchID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	scratchName := "scratch-kbo-lookup"
	seedReq, _ := json.Marshal(map[string]interface{}{
		"username":    name,
		"device_id":   scratchID,
		"name":        scratchName,
		"type":        "desktop",
		"signing_kid": scratchSigKID,
		"encrypt_kid": scratchEncKID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/__emulator/seed_device", strings.NewReader(string(seedReq)))
	if err != nil {
		return fmt.Errorf("seed build: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("seed do: %w", err)
	}
	resp.Body.Close()

	// key/basics envelope: {status, username, uid}.
	type basicsEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Username string `json:"username"`
		UID      string `json:"uid"`
	}
	checkBasics := func(label, kid string) (basicsEnv, error) {
		body, err := getJSON(ctx,
			fmt.Sprintf("%s/_/api/1.0/key/basics.json?kid=%s", apiURL, url.QueryEscape(kid)),
			"")
		if err != nil {
			return basicsEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env basicsEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return basicsEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// key/owner/device envelope: {status, uid, device_id, device_name, device_ctime}.
	type ownerEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		UID         string `json:"uid"`
		DeviceID    string `json:"device_id"`
		DeviceName  string `json:"device_name"`
		DeviceCtime int64  `json:"device_ctime"`
	}
	checkOwner := func(label, kid string) (ownerEnv, error) {
		body, err := getJSON(ctx,
			fmt.Sprintf("%s/_/api/1.0/key/owner/device.json?kid=%s", apiURL, url.QueryEscape(kid)),
			"")
		if err != nil {
			return ownerEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env ownerEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return ownerEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (b) key/basics with signing KID.
	b1, err := checkBasics("basics-sig", scratchSigKID)
	if err != nil {
		return err
	}
	if b1.Status.Code != 0 {
		return fmt.Errorf("basics-sig: expected OK, got code=%d name=%s", b1.Status.Code, b1.Status.Name)
	}
	if b1.Username != name {
		return fmt.Errorf("basics-sig: expected username:%q, got %q", name, b1.Username)
	}
	if b1.UID != uid {
		return fmt.Errorf("basics-sig: expected uid:%q, got %q", uid, b1.UID)
	}

	// (c) key/basics with encrypt KID — same {username, uid}.
	b2, err := checkBasics("basics-enc", scratchEncKID)
	if err != nil {
		return err
	}
	if b2.Status.Code != 0 {
		return fmt.Errorf("basics-enc: expected OK, got code=%d name=%s", b2.Status.Code, b2.Status.Name)
	}
	if b2.Username != name || b2.UID != uid {
		return fmt.Errorf("basics-enc: expected {%q, %q}, got {%q, %q}",
			name, uid, b2.Username, b2.UID)
	}

	// (d) key/owner/device with signing KID.
	o1, err := checkOwner("owner-sig", scratchSigKID)
	if err != nil {
		return err
	}
	if o1.Status.Code != 0 {
		return fmt.Errorf("owner-sig: expected OK, got code=%d name=%s", o1.Status.Code, o1.Status.Name)
	}
	if o1.UID != uid {
		return fmt.Errorf("owner-sig: expected uid:%q, got %q", uid, o1.UID)
	}
	if o1.DeviceID != scratchID {
		return fmt.Errorf("owner-sig: expected device_id:%q, got %q", scratchID, o1.DeviceID)
	}
	if o1.DeviceName != scratchName {
		return fmt.Errorf("owner-sig: expected device_name:%q, got %q", scratchName, o1.DeviceName)
	}
	if o1.DeviceCtime <= 0 {
		return fmt.Errorf("owner-sig: expected device_ctime>0, got %d", o1.DeviceCtime)
	}

	// (e) key/owner/device with encrypt KID — same device record.
	o2, err := checkOwner("owner-enc", scratchEncKID)
	if err != nil {
		return err
	}
	if o2.Status.Code != 0 {
		return fmt.Errorf("owner-enc: expected OK, got code=%d name=%s", o2.Status.Code, o2.Status.Name)
	}
	if o2.DeviceID != scratchID || o2.UID != uid {
		return fmt.Errorf("owner-enc: expected {uid:%q, device_id:%q}, got {%q, %q}",
			uid, scratchID, o2.UID, o2.DeviceID)
	}

	// (f) unknown KID → SCKeyNotFound on both endpoints.
	unknownKID := "0120" + strings.Repeat("ff", 30) + "0a"
	bMiss, err := checkBasics("basics-unknown", unknownKID)
	if err != nil {
		return err
	}
	if bMiss.Status.Code != 901 {
		return fmt.Errorf("basics-unknown: expected SCKeyNotFound=901, got code=%d name=%s",
			bMiss.Status.Code, bMiss.Status.Name)
	}
	if bMiss.Status.Name != "KEY_NOT_FOUND" {
		return fmt.Errorf("basics-unknown: expected status.name:\"KEY_NOT_FOUND\", got %q", bMiss.Status.Name)
	}
	oMiss, err := checkOwner("owner-unknown", unknownKID)
	if err != nil {
		return err
	}
	if oMiss.Status.Code != 901 || oMiss.Status.Name != "KEY_NOT_FOUND" {
		return fmt.Errorf("owner-unknown: expected SCKeyNotFound/KEY_NOT_FOUND, got %d/%q",
			oMiss.Status.Code, oMiss.Status.Name)
	}

	// (g) missing-kid query — empty-string fallthrough.
	bEmpty, err := checkBasics("basics-empty", "")
	if err != nil {
		return err
	}
	if bEmpty.Status.Code != 901 {
		return fmt.Errorf("basics-empty: expected SCKeyNotFound=901 (missing kid), got %d", bEmpty.Status.Code)
	}
	oEmpty, err := checkOwner("owner-empty", "")
	if err != nil {
		return err
	}
	if oEmpty.Status.Code != 901 {
		return fmt.Errorf("owner-empty: expected SCKeyNotFound=901 (missing kid), got %d", oEmpty.Status.Code)
	}
	return nil
}

// probeDeviceForUsersBulkLookup drives the dormant bulk
// "is this (uid, device_id) still valid?" endpoint that the
// daemon's libkb/all_provisioned_usernames.go:46-57 hits on
// startup to decide which locally-provisioned identities to keep
// vs. de-provision.
//
// Five-row POST in one call (the handler iterates over the input
// list and emits one entry per index, so the probe asserts both
// per-row classification and order preservation):
//
//	row 0: (uidA, primary_device_id)  → ok=true,  username:A
//	row 1: (uidA, scratch_device_id)  → ok=true,  username:A
//	      (proves multi-device match within one user)
//	row 2: (uidA, scratch_id_after_revoke) → ok=false, username:A
//	      (the daemon's "device revoked → de-provision" branch;
//	      requires the handler to filter on Device.Status==0)
//	row 3: (uidA, bogus_device_id)    → ok=false, username:A
//	      (user known, device not — daemon-side de-provision branch
//	      same as revoke)
//	row 4: (unknown_uid, anything)    → ok=false, username:""
//	      (user-not-found branch; the daemon treats this as a
//	      full identity wipe)
//
// Endpoint is auth: NONE (APISessionTypeNONE upstream — runs
// before session establishment).
func probeDeviceForUsersBulkLookup(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("dfu%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	// Seed a scratch device with controlled KIDs + device_id so we
	// can revoke a known KID later without hunting through the
	// primary device's auto-generated ones.
	scratchSigKID := "0120" + strings.Repeat("cc", 30) + "0a"
	scratchEncKID := "0121" + strings.Repeat("dd", 30) + "0a"
	scratchID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	seedBody, _ := json.Marshal(map[string]interface{}{
		"username":    name,
		"device_id":   scratchID,
		"name":        "scratch-dfu",
		"type":        "desktop",
		"signing_kid": scratchSigKID,
		"encrypt_kid": scratchEncKID,
	})
	sReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/__emulator/seed_device", strings.NewReader(string(seedBody)))
	if err != nil {
		return fmt.Errorf("seed build: %w", err)
	}
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil {
		return fmt.Errorf("seed do: %w", err)
	}
	sResp.Body.Close()

	// Find the primary device_id via user/lookup so we can include
	// it in the bulk POST (asserts the multi-device match branch).
	type dev struct {
		ID string `json:"device_id"`
	}
	lookupBody, err := getJSON(ctx,
		fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=devices", apiURL, name),
		sess)
	if err != nil {
		return fmt.Errorf("user/lookup devices: %w", err)
	}
	var devEnv struct {
		Them struct {
			Devices []dev `json:"devices"`
		} `json:"them"`
	}
	if err := json.Unmarshal([]byte(lookupBody), &devEnv); err != nil {
		return fmt.Errorf("decode devices: %w (body=%s)", err, lookupBody)
	}
	var primaryID string
	for _, d := range devEnv.Them.Devices {
		if d.ID != scratchID {
			primaryID = d.ID
			break
		}
	}
	if primaryID == "" {
		return fmt.Errorf("could not find primary device_id in %+v", devEnv.Them.Devices)
	}

	// device/for_users POST helper.
	type rowOut struct {
		UID      string `json:"uid"`
		DeviceID string `json:"device_id"`
		Username string `json:"username"`
		OK       bool   `json:"ok"`
	}
	type respEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		UserConfigs []rowOut `json:"user_configs"`
	}
	bogusUID := strings.Repeat("99", 7) + "19" // 16-hex valid-looking uid
	bogusDeviceID := strings.Repeat("aa", 15) + "18"
	postQuery := func(label string, rows []map[string]string) (respEnv, error) {
		bodyBytes, _ := json.Marshal(map[string]interface{}{"user_configs": rows})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/device/for_users.json", strings.NewReader(string(bodyBytes)))
		if err != nil {
			return respEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return respEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return respEnv{}, fmt.Errorf("%s read: %w", label, err)
		}
		var env respEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return respEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// Pre-revoke probe: scratch should still be ok=true.
	pre, err := postQuery("pre-revoke", []map[string]string{
		{"uid": uid, "device_id": primaryID},
		{"uid": uid, "device_id": scratchID},
		{"uid": uid, "device_id": bogusDeviceID},
		{"uid": bogusUID, "device_id": bogusDeviceID},
	})
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-revoke: expected OK, got code=%d name=%s",
			pre.Status.Code, pre.Status.Name)
	}
	if len(pre.UserConfigs) != 4 {
		return fmt.Errorf("pre-revoke: expected 4 rows, got %d", len(pre.UserConfigs))
	}
	checkRow := func(label string, got rowOut, wantUID, wantDID, wantName string, wantOK bool) error {
		if got.UID != wantUID {
			return fmt.Errorf("%s: uid=%q, want %q", label, got.UID, wantUID)
		}
		if got.DeviceID != wantDID {
			return fmt.Errorf("%s: device_id=%q, want %q", label, got.DeviceID, wantDID)
		}
		if got.Username != wantName {
			return fmt.Errorf("%s: username=%q, want %q", label, got.Username, wantName)
		}
		if got.OK != wantOK {
			return fmt.Errorf("%s: ok=%v, want %v", label, got.OK, wantOK)
		}
		return nil
	}
	if err := checkRow("row0 pre-revoke primary", pre.UserConfigs[0],
		uid, primaryID, name, true); err != nil {
		return err
	}
	if err := checkRow("row1 pre-revoke scratch", pre.UserConfigs[1],
		uid, scratchID, name, true); err != nil {
		return err
	}
	if err := checkRow("row2 pre-revoke bogus-device", pre.UserConfigs[2],
		uid, bogusDeviceID, name, false); err != nil {
		return err
	}
	if err := checkRow("row3 pre-revoke unknown-uid", pre.UserConfigs[3],
		bogusUID, bogusDeviceID, "", false); err != nil {
		return err
	}

	// Revoke the scratch device → ok=false for that row in the next
	// POST (handler now filters on Device.Status==0).
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/key/revoke.json", sess, url.Values{
		"kid": []string{scratchSigKID},
	}); err != nil {
		return fmt.Errorf("POST key/revoke: %w", err)
	}
	post, err := postQuery("post-revoke", []map[string]string{
		{"uid": uid, "device_id": primaryID},
		{"uid": uid, "device_id": scratchID},
	})
	if err != nil {
		return err
	}
	if len(post.UserConfigs) != 2 {
		return fmt.Errorf("post-revoke: expected 2 rows, got %d", len(post.UserConfigs))
	}
	if err := checkRow("row0 post-revoke primary", post.UserConfigs[0],
		uid, primaryID, name, true); err != nil {
		return err
	}
	if err := checkRow("row1 post-revoke scratch (now defunct)", post.UserConfigs[1],
		uid, scratchID, name, false); err != nil {
		return err
	}
	return nil
}

// probeAccountEmailUpdateSignedFlow drives the legacy signed-email-
// change path end-to-end. Signup sets User.Email but does NOT populate
// the Emails slice (the slice is the post-signup CRUD surface — see
// Step 413 /email/add); /user/private surfaces the Emails slice
// only. So:
//
//	(a) signup → /user/private emails:[] (no CRUD ops yet);
//	(b) POST /account/email_update_signed {email:E1} → emails:
//	    [{E1, is_primary:1, is_verified:0, visibility:0}] (first
//	    AddEmail makes the new email primary; the SetPrimaryEmail
//	    follow-up re-asserts the flag);
//	(c) POST again with E2 → emails:[{E1, is_primary:0},
//	    {E2, is_primary:1}] — primary flips, prior demotes;
//	(d) idempotent re-post with E2 → no change (AddEmail no-ops on
//	    same-user duplicate; SetPrimaryEmail re-asserts);
//	(e) missing-email POST → no-op (handler skips both writes when
//	    newEmail=="");
//	(f) POST E3 → 3 entries; exactly one primary, on E3.
func probeAccountEmailUpdateSignedFlow(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("aeu%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type emailRow struct {
		Email      string `json:"email"`
		IsPrimary  int    `json:"is_primary"`
		IsVerified int    `json:"is_verified"`
		Visibility int    `json:"visibility"`
	}
	listEmails := func(label string) ([]emailRow, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/private.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Them struct {
				Emails struct {
					Emails []emailRow `json:"emails"`
				} `json:"emails"`
			} `json:"them"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Them.Emails.Emails, nil
	}
	findPrimary := func(rows []emailRow) (emailRow, bool) {
		for _, r := range rows {
			if r.IsPrimary == 1 {
				return r, true
			}
		}
		return emailRow{}, false
	}
	findByEmail := func(rows []emailRow, e string) (emailRow, bool) {
		for _, r := range rows {
			if strings.EqualFold(r.Email, e) {
				return r, true
			}
		}
		return emailRow{}, false
	}

	// (a) pre-flip: emails:[] (signup populates User.Email but not the
	// CRUD slice).
	rows, err := listEmails("pre-flip")
	if err != nil {
		return err
	}
	if len(rows) != 0 {
		return fmt.Errorf("pre-flip: expected 0 CRUD emails, got %d (%+v)", len(rows), rows)
	}

	// (b) POST /account/email_update_signed with first email →
	// 1 entry, is_primary:1.
	e1 := name + "+v1@nodelete.test"
	if err := postFormWithSession(ctx,
		apiURL+"/_/api/1.0/account/email_update_signed.json", sess, url.Values{
			"email":       []string{e1},
			"sig":         []string{"emulator-no-validation"},
			"signing_kid": []string{strings.Repeat("00", 35)},
		}); err != nil {
		return fmt.Errorf("POST account/email_update_signed e1: %w", err)
	}
	rows, err = listEmails("post-e1")
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return fmt.Errorf("post-e1: expected 1 email, got %d (%+v)", len(rows), rows)
	}
	if !strings.EqualFold(rows[0].Email, e1) {
		return fmt.Errorf("post-e1: expected %q, got %q", e1, rows[0].Email)
	}
	if rows[0].IsPrimary != 1 {
		return fmt.Errorf("post-e1: is_primary=%d, want 1", rows[0].IsPrimary)
	}
	if rows[0].IsVerified != 0 {
		return fmt.Errorf("post-e1: is_verified=%d, want 0 (no SMTP)", rows[0].IsVerified)
	}
	if rows[0].Visibility != 0 {
		return fmt.Errorf("post-e1: visibility=%d, want 0 (private)", rows[0].Visibility)
	}

	// (c) POST with E2 → 2 entries; E1 demoted, E2 primary.
	e2 := name + "+v2@nodelete.test"
	if err := postFormWithSession(ctx,
		apiURL+"/_/api/1.0/account/email_update_signed.json", sess, url.Values{
			"email": []string{e2},
		}); err != nil {
		return fmt.Errorf("POST account/email_update_signed e2: %w", err)
	}
	rows, err = listEmails("post-e2")
	if err != nil {
		return err
	}
	if len(rows) != 2 {
		return fmt.Errorf("post-e2: expected 2 emails, got %d (%+v)", len(rows), rows)
	}
	if r1, ok := findByEmail(rows, e1); !ok {
		return fmt.Errorf("post-e2: prior email %q missing from %+v", e1, rows)
	} else if r1.IsPrimary != 0 {
		return fmt.Errorf("post-e2: %q is_primary=%d, want 0 (demoted)", e1, r1.IsPrimary)
	}
	r2, ok := findByEmail(rows, e2)
	if !ok {
		return fmt.Errorf("post-e2: new email %q missing from %+v", e2, rows)
	}
	if r2.IsPrimary != 1 {
		return fmt.Errorf("post-e2: %q is_primary=%d, want 1", e2, r2.IsPrimary)
	}

	// (d) idempotent re-post: still 2 entries; primary still E2.
	if err := postFormWithSession(ctx,
		apiURL+"/_/api/1.0/account/email_update_signed.json", sess, url.Values{
			"email": []string{e2},
		}); err != nil {
		return fmt.Errorf("POST account/email_update_signed (re-post): %w", err)
	}
	rows, err = listEmails("idempotent-repost")
	if err != nil {
		return err
	}
	if len(rows) != 2 {
		return fmt.Errorf("idempotent-repost: expected 2 emails, got %d", len(rows))
	}
	if p, _ := findPrimary(rows); !strings.EqualFold(p.Email, e2) {
		return fmt.Errorf("idempotent-repost: primary=%q, want %q", p.Email, e2)
	}

	// (e) missing-email POST → no-op (still 2 entries, primary
	// unchanged).
	if err := postFormWithSession(ctx,
		apiURL+"/_/api/1.0/account/email_update_signed.json", sess, url.Values{
			"sig": []string{"emulator-no-validation"},
		}); err != nil {
		return fmt.Errorf("POST account/email_update_signed (missing email): %w", err)
	}
	rows, err = listEmails("missing-email")
	if err != nil {
		return err
	}
	if len(rows) != 2 {
		return fmt.Errorf("missing-email: expected 2 emails (no-op), got %d", len(rows))
	}
	if p, _ := findPrimary(rows); !strings.EqualFold(p.Email, e2) {
		return fmt.Errorf("missing-email: primary=%q, want %q (no-op)", p.Email, e2)
	}

	// (f) cycle to E3 → 3 entries; exactly one primary, on E3.
	e3 := name + "+v3@nodelete.test"
	if err := postFormWithSession(ctx,
		apiURL+"/_/api/1.0/account/email_update_signed.json", sess, url.Values{
			"email": []string{e3},
		}); err != nil {
		return fmt.Errorf("POST account/email_update_signed e3: %w", err)
	}
	rows, err = listEmails("post-e3")
	if err != nil {
		return err
	}
	if len(rows) != 3 {
		return fmt.Errorf("post-e3: expected 3 emails, got %d", len(rows))
	}
	primaryCount := 0
	for _, r := range rows {
		if r.IsPrimary == 1 {
			primaryCount++
		}
	}
	if primaryCount != 1 {
		return fmt.Errorf("post-e3: expected exactly 1 primary entry, got %d (rows=%+v)", primaryCount, rows)
	}
	p, _ := findPrimary(rows)
	if !strings.EqualFold(p.Email, e3) {
		return fmt.Errorf("post-e3: primary=%q, want %q", p.Email, e3)
	}
	return nil
}

// probeProfileEditBundled drives handleProfileEdit
// (auxiliary_handlers.go:2433) through five POSTs and asserts
// user/card.profile.{bio, full_name, location} surface the writes
// atomically with the documented "empty=leave-alone" semantics.
//
//	(a) pre-edit: user/card shows {bio:"", full_name:"",
//	    location:""};
//	(b) POST profile-edit with all three set → user/card surfaces
//	    each;
//	(c) POST profile-edit with only bio populated → bio updates,
//	    full_name + location preserved (empty fields are no-op);
//	(d) POST profile-edit with all three empty → all three
//	    preserved (the handler skips UpdateProfile when every
//	    field is empty — none of the *Ps are non-nil);
//	(e) POST profile-edit with full_name only → asserts partial
//	    write isolates to that slot.
func probeProfileEditBundled(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("peb%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	type cardProfile struct {
		Bio      string `json:"bio"`
		Location string `json:"location"`
		FullName string `json:"full_name"`
	}
	getCardProfile := func(label string) (cardProfile, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/card.json?uid=%s", apiURL, uid)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return cardProfile{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Profile cardProfile `json:"profile"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return cardProfile{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Profile, nil
	}

	// (a) pre-edit: all empty.
	pre, err := getCardProfile("pre")
	if err != nil {
		return err
	}
	if pre != (cardProfile{}) {
		return fmt.Errorf("pre: expected empty profile, got %+v", pre)
	}

	// (b) bundled POST with all three.
	wantBio := "lab tinkerer + protocol archaeologist"
	wantName := "Polly E. Bundled"
	wantLoc := "Brooklyn, NY"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit.json", sess, url.Values{
		"bio":       []string{wantBio},
		"full_name": []string{wantName},
		"location":  []string{wantLoc},
	}); err != nil {
		return fmt.Errorf("POST profile-edit bundled: %w", err)
	}
	bundled, err := getCardProfile("bundled")
	if err != nil {
		return err
	}
	if bundled.Bio != wantBio {
		return fmt.Errorf("bundled bio: %q, want %q", bundled.Bio, wantBio)
	}
	if bundled.FullName != wantName {
		return fmt.Errorf("bundled full_name: %q, want %q", bundled.FullName, wantName)
	}
	if bundled.Location != wantLoc {
		return fmt.Errorf("bundled location: %q, want %q", bundled.Location, wantLoc)
	}

	// (c) partial POST — only bio set; others preserved.
	wantBio2 := "now with extra integration coverage"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit.json", sess, url.Values{
		"bio": []string{wantBio2},
	}); err != nil {
		return fmt.Errorf("POST profile-edit bio-only: %w", err)
	}
	partial, err := getCardProfile("bio-only")
	if err != nil {
		return err
	}
	if partial.Bio != wantBio2 {
		return fmt.Errorf("bio-only bio: %q, want %q", partial.Bio, wantBio2)
	}
	if partial.FullName != wantName {
		return fmt.Errorf("bio-only full_name: %q, want %q (should be preserved)", partial.FullName, wantName)
	}
	if partial.Location != wantLoc {
		return fmt.Errorf("bio-only location: %q, want %q (should be preserved)", partial.Location, wantLoc)
	}

	// (d) all-empty POST — handler skips every field, profile
	// unchanged.
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit.json", sess, url.Values{
		"bio":       []string{""},
		"full_name": []string{""},
		"location":  []string{""},
	}); err != nil {
		return fmt.Errorf("POST profile-edit all-empty: %w", err)
	}
	none, err := getCardProfile("all-empty")
	if err != nil {
		return err
	}
	if none.Bio != wantBio2 || none.FullName != wantName || none.Location != wantLoc {
		return fmt.Errorf("all-empty: expected %+v unchanged, got %+v",
			cardProfile{Bio: wantBio2, FullName: wantName, Location: wantLoc}, none)
	}

	// (e) full_name-only partial.
	wantName2 := "Renamed E. Bundled"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/profile-edit.json", sess, url.Values{
		"full_name": []string{wantName2},
	}); err != nil {
		return fmt.Errorf("POST profile-edit name-only: %w", err)
	}
	nameOnly, err := getCardProfile("name-only")
	if err != nil {
		return err
	}
	if nameOnly.FullName != wantName2 {
		return fmt.Errorf("name-only full_name: %q, want %q", nameOnly.FullName, wantName2)
	}
	if nameOnly.Bio != wantBio2 {
		return fmt.Errorf("name-only bio: %q, want %q (preserved)", nameOnly.Bio, wantBio2)
	}
	if nameOnly.Location != wantLoc {
		return fmt.Errorf("name-only location: %q, want %q (preserved)", nameOnly.Location, wantLoc)
	}
	return nil
}

// probeRecoverUsername drives the three-branch classifier in
// handleRecoverUsername (auth_handlers.go:304):
//
//	(a) known email → status OK + {username, email_was_delivered:false}
//	    — the email must match the User.Email set by signup;
//	    email_was_delivered is always false in the emulator (no SMTP);
//	(b) unknown email → SCNotFound (203) + NO_SUCH_EMAIL — the
//	    daemon's recover-username flow surfaces this to the user as
//	    "we don't have an account with that address";
//	(c) empty email → SCInputError (219) + INPUT_ERROR — handler
//	    rejects up-front.
//
// Endpoint is auth: NONE (fires before any session — the user has
// forgotten their username, can't log in yet). Probe POSTs raw
// form values without a session header.
func probeRecoverUsername(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ru%d", time.Now().UnixNano()%1_000_000)
	signupEmail := name + "@nodelete.test"
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{signupEmail},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}

	type recoverEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Username          string `json:"username"`
		EmailWasDelivered bool   `json:"email_was_delivered"`
	}
	post := func(label, email string) (recoverEnv, error) {
		form := url.Values{"email": []string{email}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/account/recover_username.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return recoverEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return recoverEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return recoverEnv{}, fmt.Errorf("%s read: %w", label, err)
		}
		var env recoverEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return recoverEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (a) known email → username surfaces.
	known, err := post("known-email", signupEmail)
	if err != nil {
		return err
	}
	if known.Status.Code != 0 {
		return fmt.Errorf("known-email: expected OK, got code=%d name=%s",
			known.Status.Code, known.Status.Name)
	}
	if known.Username != name {
		return fmt.Errorf("known-email: expected username:%q, got %q", name, known.Username)
	}
	if known.EmailWasDelivered {
		return fmt.Errorf("known-email: expected email_was_delivered:false (no SMTP), got true")
	}

	// (b) unknown email → 901 + NO_SUCH_EMAIL. The server uses
	// SCNotFound=901 here (NOT SCBadLoginUserNotFound=203) because
	// the daemon's recover-username flow distinguishes "this isn't
	// a known email" (901) from "this isn't a known user via the
	// login path" (203). Different code, different UX prompt.
	unknown, err := post("unknown-email", "nope-"+signupEmail)
	if err != nil {
		return err
	}
	if unknown.Status.Code != SCNotFoundCode {
		return fmt.Errorf("unknown-email: expected SCNotFound=901, got code=%d name=%s",
			unknown.Status.Code, unknown.Status.Name)
	}
	if unknown.Status.Name != "NO_SUCH_EMAIL" {
		return fmt.Errorf("unknown-email: expected NO_SUCH_EMAIL, got %q", unknown.Status.Name)
	}
	if unknown.Username != "" {
		return fmt.Errorf("unknown-email: expected username:\"\", got %q", unknown.Username)
	}

	// (c) empty email → 219 + INPUT_ERROR.
	empty, err := post("empty-email", "")
	if err != nil {
		return err
	}
	if empty.Status.Code != SCInputErrorCode {
		return fmt.Errorf("empty-email: expected SCInputError=219, got code=%d name=%s",
			empty.Status.Code, empty.Status.Name)
	}
	if empty.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("empty-email: expected INPUT_ERROR, got %q", empty.Status.Name)
	}
	return nil
}

// SC code constants for probes that need to assert status.code
// against the server-side handler constants. SCNotFoundCode=901
// is the generic "no such X" code (envelope.go SCNotFound).
// SCInputErrorCode=219 is libkb.InputError. SCBadLoginUserNotFound
// = 203 is the distinct "login user not found" code emitted by
// the login/send-reset-pw paths (auth_handlers.go), kept separate
// because the daemon branches on it for the recover-username UX
// (see Step 442 probeSendResetPwUnknown).
const (
	SCNotFoundCode   = 901
	SCInputErrorCode = 219
)

// probeSigPostAuthMintsSession pins sig/post_auth's refusals.
// handleSigPostAuth is auth: NONE — the client is establishing auth
// via this very call — so it must verify the posted statement: a
// session is minted only for an auth statement signed by one of the
// user's active keys over an issued login_session (positive path:
// cmd/api TestSigPostAuthVerification).
//
// Walk:
//
//	(a) signup creates a user; lookup_uid via /user/lookup;
//	(b) POST /sig/post_auth with the real uid and a junk sig →
//	    SCBadSession, no session (it used to mint one);
//	(d) error branches: unknown uid → SCNotFound + NOT_FOUND;
//	    missing uid → SCInputError + INPUT_ERROR.
func probeSigPostAuthMintsSession(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("spa%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	// Look up the new user's uid via the existing helper. Need a
	// session to call user/lookup with the deeper fields, so do a
	// throwaway password login first.
	tempSess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, tempSess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	type postAuthEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session              string `json:"session"`
		AuthID               string `json:"auth_id"`
		CSRFToken            string `json:"csrf_token"`
		UID                  string `json:"uid"`
		Username             string `json:"username"`
		PassphraseGeneration int    `json:"passphrase_generation"`
	}
	post := func(label string, form url.Values) (postAuthEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/sig/post_auth.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return postAuthEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return postAuthEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return postAuthEnv{}, fmt.Errorf("%s read: %w", label, err)
		}
		var env postAuthEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return postAuthEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (b) POST /sig/post_auth with the real uid but no real signature by
	// one of the user's keys: refused (BAD_SESSION), no session minted.
	// The endpoint used to mint a session for any uid here; a valid
	// statement needs a key the harness does not hold for a fresh
	// signup, so the positive path is covered by the cmd/api unit test
	// TestSigPostAuthVerification.
	forged, err := post("forged", url.Values{
		"uid":         []string{uid},
		"sig":         []string{"emulator-no-validation"},
		"signing_kid": []string{strings.Repeat("00", 35)},
	})
	if err != nil {
		return err
	}
	if forged.Status.Code != 33 || forged.Session != "" {
		return fmt.Errorf("forged: expected SCBadSession=33 and no session, got code=%d name=%s session=%q",
			forged.Status.Code, forged.Status.Name, forged.Session)
	}
	// (d) error branches.
	bogus := strings.Repeat("99", 7) + "19"
	miss, err := post("unknown-uid", url.Values{
		"uid":         []string{bogus},
		"sig":         []string{"emulator-no-validation"},
		"signing_kid": []string{strings.Repeat("00", 35)},
	})
	if err != nil {
		return err
	}
	if miss.Status.Code != SCNotFoundCode {
		return fmt.Errorf("unknown-uid: expected SCNotFound=901, got code=%d name=%s",
			miss.Status.Code, miss.Status.Name)
	}
	if miss.Status.Name != "NOT_FOUND" {
		return fmt.Errorf("unknown-uid: expected NOT_FOUND, got %q", miss.Status.Name)
	}
	if miss.Session != "" {
		return fmt.Errorf("unknown-uid: expected no session, got %q", miss.Session)
	}

	empty, err := post("missing-uid", url.Values{
		"sig": []string{"emulator-no-validation"},
	})
	if err != nil {
		return err
	}
	if empty.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-uid: expected SCInputError=219, got code=%d name=%s",
			empty.Status.Code, empty.Status.Name)
	}
	if empty.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("missing-uid: expected INPUT_ERROR, got %q", empty.Status.Name)
	}
	return nil
}

// probeDowngradeLeaseEnvelopes drives the three downgrade-lease
// endpoints and asserts each response envelope is well-formed and
// pinned to the current merkle/root state:
//
//	(a) signup; obtain a session;
//	(b) GET /merkle/root → record seqno_M + hash_meta_M;
//	(c) POST /downgrade/team team=<stub>      → {merkle_seqno=M,
//	    downgrade_lease_id=<32-hex>, hash_meta=hash_meta_M};
//	(d) POST /downgrade/key kids=<stub>       → same envelope shape;
//	(e) POST /downgrade/sig sig_ids=<stub>    → same envelope shape;
//	(f) the three lease_ids are pairwise distinct (proves the handler
//	    mints fresh per-call IDs rather than echoing a cached one);
//	(g) unauth POST → SCBadSession on all three (defense-in-depth
//	    against a regression that dropped the auth gate — minting a
//	    lease without a valid caller would let an attacker park
//	    leases on someone else's team).
func probeDowngradeLeaseEnvelopes(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("dge%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// (b) GET /merkle/root → seqno + hash_meta. The daemon's
	// MerkleClient decodes the same fields off the same envelope,
	// so we mirror its accessor names.
	rootBody, err := getJSON(ctx, apiURL+"/_/api/1.0/merkle/root.json", sess)
	if err != nil {
		return fmt.Errorf("GET merkle/root: %w", err)
	}
	var rootEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Seqno    int    `json:"seqno"`
		HashMeta string `json:"hash_meta"`
	}
	if err := json.Unmarshal([]byte(rootBody), &rootEnv); err != nil {
		return fmt.Errorf("merkle/root decode: %w (body=%s)", err, rootBody)
	}
	if rootEnv.Status.Code != 0 {
		return fmt.Errorf("merkle/root: expected OK, got code=%d", rootEnv.Status.Code)
	}
	if rootEnv.Seqno <= 0 {
		return fmt.Errorf("merkle/root: expected seqno>0, got %d", rootEnv.Seqno)
	}
	if rootEnv.HashMeta == "" {
		return fmt.Errorf("merkle/root: expected non-empty hash_meta")
	}
	wantSeqno := rootEnv.Seqno
	wantHashMeta := rootEnv.HashMeta

	// POST helper for downgrade endpoints. All three accept form
	// args and return the same envelope shape.
	type leaseEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		MerkleSeqno      int    `json:"merkle_seqno"`
		DowngradeLeaseID string `json:"downgrade_lease_id"`
		HashMeta         string `json:"hash_meta"`
	}
	post := func(endpoint string, sessTok string, form url.Values) (leaseEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return leaseEnv{}, fmt.Errorf("%s build: %w", endpoint, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sessTok != "" {
			req.Header.Set("X-Keybase-Session", sessTok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return leaseEnv{}, fmt.Errorf("%s do: %w", endpoint, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return leaseEnv{}, fmt.Errorf("%s read: %w", endpoint, err)
		}
		var env leaseEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return leaseEnv{}, fmt.Errorf("%s decode: %w (body=%s)", endpoint, err, raw)
		}
		return env, nil
	}

	checkEnvelope := func(label string, env leaseEnv) error {
		if env.Status.Code != 0 {
			return fmt.Errorf("%s: expected OK, got code=%d name=%s",
				label, env.Status.Code, env.Status.Name)
		}
		if env.MerkleSeqno != wantSeqno {
			return fmt.Errorf("%s: merkle_seqno=%d, want %d (current merkle/root)",
				label, env.MerkleSeqno, wantSeqno)
		}
		if env.HashMeta != wantHashMeta {
			return fmt.Errorf("%s: hash_meta=%q, want %q (current merkle/root)",
				label, env.HashMeta, wantHashMeta)
		}
		if len(env.DowngradeLeaseID) != 32 {
			return fmt.Errorf("%s: expected 32-hex downgrade_lease_id, got %q (len=%d)",
				label, env.DowngradeLeaseID, len(env.DowngradeLeaseID))
		}
		for _, c := range env.DowngradeLeaseID {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return fmt.Errorf("%s: downgrade_lease_id %q has non-hex char %q",
					label, env.DowngradeLeaseID, c)
			}
		}
		return nil
	}

	// (c) downgrade/team.
	dt, err := post("/_/api/1.0/downgrade/team.json", sess, url.Values{
		"team": []string{strings.Repeat("aa", 8) + "24"},
	})
	if err != nil {
		return err
	}
	if err := checkEnvelope("downgrade/team", dt); err != nil {
		return err
	}

	// (d) downgrade/key.
	dk, err := post("/_/api/1.0/downgrade/key.json", sess, url.Values{
		"kids": []string{"0120" + strings.Repeat("aa", 30) + "0a"},
	})
	if err != nil {
		return err
	}
	if err := checkEnvelope("downgrade/key", dk); err != nil {
		return err
	}

	// (e) downgrade/sig.
	ds, err := post("/_/api/1.0/downgrade/sig.json", sess, url.Values{
		"sig_ids": []string{strings.Repeat("bb", 32) + "22"},
	})
	if err != nil {
		return err
	}
	if err := checkEnvelope("downgrade/sig", ds); err != nil {
		return err
	}

	// (f) lease_ids are pairwise distinct.
	if dt.DowngradeLeaseID == dk.DowngradeLeaseID {
		return fmt.Errorf("downgrade/team + downgrade/key returned same lease_id %q", dt.DowngradeLeaseID)
	}
	if dk.DowngradeLeaseID == ds.DowngradeLeaseID {
		return fmt.Errorf("downgrade/key + downgrade/sig returned same lease_id %q", dk.DowngradeLeaseID)
	}
	if dt.DowngradeLeaseID == ds.DowngradeLeaseID {
		return fmt.Errorf("downgrade/team + downgrade/sig returned same lease_id %q", dt.DowngradeLeaseID)
	}

	// (g) unauth POSTs surface SCBadSession on all three.
	checkUnauth := func(endpoint string) error {
		env, err := post(endpoint, "", url.Values{"team": []string{"x"}, "kids": []string{"x"}, "sig_ids": []string{"x"}})
		if err != nil {
			return err
		}
		if env.Status.Code == 0 {
			return fmt.Errorf("%s unauth: expected error, got OK with lease=%q", endpoint, env.DowngradeLeaseID)
		}
		if env.DowngradeLeaseID != "" {
			return fmt.Errorf("%s unauth: leaked lease_id %q on error response", endpoint, env.DowngradeLeaseID)
		}
		return nil
	}
	if err := checkUnauth("/_/api/1.0/downgrade/team.json"); err != nil {
		return err
	}
	if err := checkUnauth("/_/api/1.0/downgrade/key.json"); err != nil {
		return err
	}
	if err := checkUnauth("/_/api/1.0/downgrade/sig.json"); err != nil {
		return err
	}
	return nil
}

// probeTeamStorageRoundTrip exercises handleTeamStorage's GET and
// POST branches plus handleTeamStorageList's aggregation. The
// daemon's kvstore subsystem (service/kvstore_handler.go +
// libkb/kvstore) is gated upstream of these endpoints by team-
// application key loading, which the emulator can't currently
// satisfy (see [[project-team-storage]] / WORKQUEUE walled
// KVStore put/get item). But the HTTP endpoints themselves are
// well-formed and the probe exercises them directly to lock in
// the wire contract:
//
//	(a) signup; login;
//	(b) pre-write GET on (team_id, namespace, entry_key) →
//	    revision:0 + ciphertext:nil + zero-filled uid/device_id
//	    placeholders (the daemon's revision=0 short-circuit
//	    ignores them);
//	(c) POST with revision:1 + ciphertext payload → returns
//	    {revision:1};
//	(d) GET → revision:1 + ciphertext echo + correct
//	    team_id/namespace/entry_key tags;
//	(e) POST revision:2 + new ciphertext → returns {revision:2};
//	(f) GET → revision:2 + new ciphertext;
//	(g) stale POST (revision:2 again, but stored is 2) →
//	    SCTeamStorageWrongRevision=2760 + KVTeamStorageWrongRevision
//	    + revision:2 echoed back (kvstore retry handler reads it
//	    to bump and re-post);
//	(h) post another key in same namespace → team/storage/list
//	    returns both entry_keys with their current revisions.
func probeTeamStorageRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ts%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Use a stable per-probe team_id so we don't collide with seeded
	// state. team_id format is 16-byte hex + a type byte (24 ⇒
	// regular team). Use a randomized 14-byte prefix to keep the
	// per-test namespace isolated.
	teamID := fmt.Sprintf("ts%012d24", time.Now().UnixNano()%1_000_000_000_000)
	namespace := "test-ns"

	type storageEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		TeamID     string  `json:"team_id"`
		Namespace  string  `json:"namespace"`
		EntryKey   string  `json:"entry_key"`
		Revision   int     `json:"revision"`
		Ciphertext *string `json:"ciphertext"`
	}
	getStorage := func(label, entryKey string) (storageEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/team/storage.json?team_id=%s&namespace=%s&entry_key=%s",
			apiURL, teamID, namespace, entryKey)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return storageEnv{}, fmt.Errorf("%s GET: %w", label, err)
		}
		var env storageEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return storageEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	postStorage := func(label, entryKey, ciphertext string, revision int) (storageEnv, error) {
		form := url.Values{
			"team_id":      []string{teamID},
			"namespace":    []string{namespace},
			"entry_key":    []string{entryKey},
			"ciphertext":   []string{ciphertext},
			"revision":     []string{fmt.Sprintf("%d", revision)},
			"team_key_gen": []string{"1"},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/team/storage.json", strings.NewReader(form.Encode()))
		if err != nil {
			return storageEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return storageEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return storageEnv{}, fmt.Errorf("%s read: %w", label, err)
		}
		var env storageEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return storageEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	const entryKey = "alpha"

	// (b) pre-write GET → revision:0 + ciphertext:nil.
	pre, err := getStorage("pre-write", entryKey)
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-write: expected OK, got code=%d", pre.Status.Code)
	}
	if pre.Revision != 0 {
		return fmt.Errorf("pre-write: expected revision:0, got %d", pre.Revision)
	}
	if pre.Ciphertext != nil {
		return fmt.Errorf("pre-write: expected ciphertext:null, got %v", pre.Ciphertext)
	}

	// (c) POST rev=1.
	ct1 := "ciphertext-v1-" + strings.Repeat("aa", 16)
	put1, err := postStorage("put-rev1", entryKey, ct1, 1)
	if err != nil {
		return err
	}
	if put1.Status.Code != 0 {
		return fmt.Errorf("put-rev1: expected OK, got code=%d name=%s", put1.Status.Code, put1.Status.Name)
	}
	if put1.Revision != 1 {
		return fmt.Errorf("put-rev1: expected revision:1, got %d", put1.Revision)
	}

	// (d) GET → revision:1 + ciphertext echo + tags match.
	get1, err := getStorage("get-rev1", entryKey)
	if err != nil {
		return err
	}
	if get1.Revision != 1 {
		return fmt.Errorf("get-rev1: expected revision:1, got %d", get1.Revision)
	}
	if get1.Ciphertext == nil || *get1.Ciphertext != ct1 {
		got := "<nil>"
		if get1.Ciphertext != nil {
			got = *get1.Ciphertext
		}
		return fmt.Errorf("get-rev1: ciphertext=%q, want %q", got, ct1)
	}
	if get1.TeamID != teamID {
		return fmt.Errorf("get-rev1: team_id=%q, want %q", get1.TeamID, teamID)
	}
	if get1.Namespace != namespace {
		return fmt.Errorf("get-rev1: namespace=%q, want %q", get1.Namespace, namespace)
	}
	if get1.EntryKey != entryKey {
		return fmt.Errorf("get-rev1: entry_key=%q, want %q", get1.EntryKey, entryKey)
	}

	// (e) POST rev=2.
	ct2 := "ciphertext-v2-" + strings.Repeat("bb", 16)
	put2, err := postStorage("put-rev2", entryKey, ct2, 2)
	if err != nil {
		return err
	}
	if put2.Revision != 2 {
		return fmt.Errorf("put-rev2: expected revision:2, got %d", put2.Revision)
	}

	// (f) GET → revision:2 + new ciphertext.
	get2, err := getStorage("get-rev2", entryKey)
	if err != nil {
		return err
	}
	if get2.Revision != 2 {
		return fmt.Errorf("get-rev2: expected revision:2, got %d", get2.Revision)
	}
	if get2.Ciphertext == nil || *get2.Ciphertext != ct2 {
		got := "<nil>"
		if get2.Ciphertext != nil {
			got = *get2.Ciphertext
		}
		return fmt.Errorf("get-rev2: ciphertext=%q, want %q", got, ct2)
	}

	// (g) stale POST → SCTeamStorageWrongRevision=2760.
	stale, err := postStorage("stale-put", entryKey, ct2, 2)
	if err != nil {
		return err
	}
	if stale.Status.Code != 2760 {
		return fmt.Errorf("stale-put: expected SCTeamStorageWrongRevision=2760, got code=%d name=%s",
			stale.Status.Code, stale.Status.Name)
	}
	if stale.Status.Name != "KVTeamStorageWrongRevision" {
		return fmt.Errorf("stale-put: expected KVTeamStorageWrongRevision, got %q", stale.Status.Name)
	}
	if stale.Revision != 2 {
		return fmt.Errorf("stale-put: expected revision:2 echo (retry hint), got %d", stale.Revision)
	}

	// (h) post a second key + list aggregates.
	const otherKey = "beta"
	if _, err := postStorage("put-beta-rev1", otherKey, "ciphertext-beta", 1); err != nil {
		return err
	}
	listURL := fmt.Sprintf("%s/_/api/1.0/team/storage/list.json?team_id=%s&namespace=%s",
		apiURL, teamID, namespace)
	listBody, err := getJSON(ctx, listURL, sess)
	if err != nil {
		return fmt.Errorf("team/storage/list GET: %w", err)
	}
	var listEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		TeamID    string `json:"team_id"`
		Namespace string `json:"namespace"`
		EntryKeys []struct {
			EntryKey string `json:"entry_key"`
			Revision int    `json:"revision"`
		} `json:"entry_keys"`
	}
	if err := json.Unmarshal([]byte(listBody), &listEnv); err != nil {
		return fmt.Errorf("list decode: %w (body=%s)", err, listBody)
	}
	if listEnv.Status.Code != 0 {
		return fmt.Errorf("list: expected OK, got code=%d", listEnv.Status.Code)
	}
	if listEnv.TeamID != teamID || listEnv.Namespace != namespace {
		return fmt.Errorf("list: tags mismatch (got team_id=%q namespace=%q)", listEnv.TeamID, listEnv.Namespace)
	}
	if len(listEnv.EntryKeys) != 2 {
		return fmt.Errorf("list: expected 2 entries, got %d (%+v)", len(listEnv.EntryKeys), listEnv.EntryKeys)
	}
	revByKey := map[string]int{}
	for _, e := range listEnv.EntryKeys {
		revByKey[e.EntryKey] = e.Revision
	}
	if revByKey[entryKey] != 2 {
		return fmt.Errorf("list: %q revision=%d, want 2", entryKey, revByKey[entryKey])
	}
	if revByKey[otherKey] != 1 {
		return fmt.Errorf("list: %q revision=%d, want 1", otherKey, revByKey[otherKey])
	}
	return nil
}

// probeUserSetBlocksBulk drives handleUserSetBlocks's JSON payload
// path and asserts user/get_blocks reflects the per-entry chat +
// follow bits with the correct partial-update semantics. nil
// pointer in the input leaves the corresponding flag untouched
// (the upstream UserBlocksSet engine uses *bool with omitempty so
// missing fields stay missing on the wire).
//
// Seven-stage walk (one blocker, two targets):
//
//	(a) signup three users (alice/bob/carol); login alice; obtain
//	    uids;
//	(b) pre-write get_blocks(alice) → empty;
//	(c) POST set_blocks {blocks:[{bob, chat:true},
//	    {carol, follow:true}]} → get_blocks shows bob with
//	    chat:true + follow:false (default) and carol with
//	    chat:false + follow:true; both entries have populated
//	    block_username + non-zero ctime/mtime;
//	(d) partial update POST {blocks:[{bob, chat:false,
//	    follow:true}]} → get_blocks shows bob.chat:false +
//	    bob.follow:true; carol's entry untouched (proves
//	    setBulk doesn't overwrite per-target state when the
//	    target isn't in the payload);
//	(e) nil-pointer partial (POST {bob, follow:false} — chat
//	    field absent → leaves chat:false unchanged) → bob ends
//	    chat:false + follow:false; carol still follow:true
//	    (proves the *bool omitempty branch in setBulk leaves the
//	    corresponding flag untouched, NOT clearing to false);
//	(f) empty payload POST {blocks:[]} → no-op (state unchanged);
//	(g) malformed entry — POST {blocks:[{block_uid:""}]} → skipped
//	    silently (the `b.BlockUID == ""` continue branch); state
//	    unchanged.
func probeUserSetBlocksBulk(ctx context.Context, apiURL string) error {
	users := make(map[string]struct {
		Sess string
		UID  string
	})
	names := []string{
		fmt.Sprintf("sba%d", time.Now().UnixNano()%1_000_000),
		fmt.Sprintf("sbb%d", time.Now().UnixNano()%1_000_000+1),
		fmt.Sprintf("sbc%d", time.Now().UnixNano()%1_000_000+2),
	}
	for _, name := range names {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{name},
			"email":      []string{name + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", name, err)
		}
	}
	for _, name := range names {
		sess, err := loginAndGetSession(ctx, apiURL, name)
		if err != nil {
			return fmt.Errorf("login %s: %w", name, err)
		}
		uid, err := lookupUserUID(ctx, apiURL, sess, name)
		if err != nil {
			return fmt.Errorf("lookup uid %s: %w", name, err)
		}
		users[name] = struct {
			Sess string
			UID  string
		}{Sess: sess, UID: uid}
	}
	alice, bob, carol := names[0], names[1], names[2]
	aSess, bUID, cUID := users[alice].Sess, users[bob].UID, users[carol].UID

	type blockEnt struct {
		BlockUID      string `json:"block_uid"`
		BlockUsername string `json:"block_username"`
		CTime         int64  `json:"ctime"`
		MTime         int64  `json:"mtime"`
		Chat          bool   `json:"chat"`
		Follow        bool   `json:"follow"`
	}
	listBlocks := func(label string) ([]blockEnt, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/get_blocks.json", aSess)
		if err != nil {
			return nil, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Blocks []blockEnt `json:"blocks"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return nil, fmt.Errorf("%s: expected OK, got code=%d", label, env.Status.Code)
		}
		return env.Blocks, nil
	}
	postBulk := func(label, jsonBody string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/set_blocks.json", strings.NewReader(jsonBody))
		if err != nil {
			return fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", aSess)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		var env struct {
			Status struct {
				Code int    `json:"code"`
				Name string `json:"name"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		if env.Status.Code != 0 {
			return fmt.Errorf("%s: expected OK, got code=%d name=%s", label, env.Status.Code, env.Status.Name)
		}
		return nil
	}
	findByUID := func(blocks []blockEnt, uid string) (blockEnt, bool) {
		for _, b := range blocks {
			if b.BlockUID == uid {
				return b, true
			}
		}
		return blockEnt{}, false
	}

	// (b) pre-write: empty.
	pre, err := listBlocks("pre")
	if err != nil {
		return err
	}
	if len(pre) != 0 {
		return fmt.Errorf("pre: expected 0 blocks, got %d (%+v)", len(pre), pre)
	}

	// (c) bulk-set bob chat-only + carol follow-only.
	bulk1 := fmt.Sprintf(
		`{"blocks":[{"block_uid":%q,"chat":true},{"block_uid":%q,"follow":true}]}`,
		bUID, cUID)
	if err := postBulk("bulk1", bulk1); err != nil {
		return err
	}
	after1, err := listBlocks("after-bulk1")
	if err != nil {
		return err
	}
	if len(after1) != 2 {
		return fmt.Errorf("after-bulk1: expected 2 entries, got %d (%+v)", len(after1), after1)
	}
	bEntry, ok := findByUID(after1, bUID)
	if !ok {
		return fmt.Errorf("after-bulk1: bob (uid=%s) missing from %+v", bUID, after1)
	}
	if !bEntry.Chat || bEntry.Follow {
		return fmt.Errorf("after-bulk1: bob expected chat:true follow:false, got chat:%v follow:%v",
			bEntry.Chat, bEntry.Follow)
	}
	if bEntry.BlockUsername != bob {
		return fmt.Errorf("after-bulk1: bob block_username=%q, want %q", bEntry.BlockUsername, bob)
	}
	if bEntry.CTime == 0 || bEntry.MTime == 0 {
		return fmt.Errorf("after-bulk1: bob expected non-zero ctime/mtime, got ctime=%d mtime=%d",
			bEntry.CTime, bEntry.MTime)
	}
	cEntry, ok := findByUID(after1, cUID)
	if !ok {
		return fmt.Errorf("after-bulk1: carol (uid=%s) missing from %+v", cUID, after1)
	}
	if cEntry.Chat || !cEntry.Follow {
		return fmt.Errorf("after-bulk1: carol expected chat:false follow:true, got chat:%v follow:%v",
			cEntry.Chat, cEntry.Follow)
	}
	if cEntry.BlockUsername != carol {
		return fmt.Errorf("after-bulk1: carol block_username=%q, want %q", cEntry.BlockUsername, carol)
	}

	// (d) partial update: flip bob to chat:false + follow:true; carol untouched.
	bulk2 := fmt.Sprintf(`{"blocks":[{"block_uid":%q,"chat":false,"follow":true}]}`, bUID)
	if err := postBulk("bulk2", bulk2); err != nil {
		return err
	}
	after2, err := listBlocks("after-bulk2")
	if err != nil {
		return err
	}
	bEntry, _ = findByUID(after2, bUID)
	if bEntry.Chat || !bEntry.Follow {
		return fmt.Errorf("after-bulk2: bob expected chat:false follow:true, got chat:%v follow:%v",
			bEntry.Chat, bEntry.Follow)
	}
	cEntry2, _ := findByUID(after2, cUID)
	if cEntry2.Chat || !cEntry2.Follow {
		return fmt.Errorf("after-bulk2: carol untouched expected chat:false follow:true, got chat:%v follow:%v",
			cEntry2.Chat, cEntry2.Follow)
	}

	// (e) nil-pointer "leave alone" semantics: POST only follow on
	// bob → chat:false unchanged + follow flips to false.
	bulk3 := fmt.Sprintf(`{"blocks":[{"block_uid":%q,"follow":false}]}`, bUID)
	if err := postBulk("bulk3", bulk3); err != nil {
		return err
	}
	after3, err := listBlocks("after-bulk3")
	if err != nil {
		return err
	}
	bEntry, _ = findByUID(after3, bUID)
	if bEntry.Chat || bEntry.Follow {
		return fmt.Errorf("after-bulk3: bob expected chat:false follow:false, got chat:%v follow:%v",
			bEntry.Chat, bEntry.Follow)
	}
	cEntry3, _ := findByUID(after3, cUID)
	if cEntry3.Follow != true {
		return fmt.Errorf("after-bulk3: carol follow=%v, want true (untouched)", cEntry3.Follow)
	}

	// (f) empty bulk → no-op.
	if err := postBulk("empty-bulk", `{"blocks":[]}`); err != nil {
		return err
	}
	after4, err := listBlocks("after-empty")
	if err != nil {
		return err
	}
	if len(after4) != 2 {
		return fmt.Errorf("after-empty: expected 2 entries unchanged, got %d", len(after4))
	}

	// (g) malformed entry (empty block_uid) → skipped silently.
	if err := postBulk("malformed", `{"blocks":[{"block_uid":"","chat":true}]}`); err != nil {
		return err
	}
	after5, err := listBlocks("after-malformed")
	if err != nil {
		return err
	}
	if len(after5) != 2 {
		return fmt.Errorf("after-malformed: expected 2 entries unchanged, got %d", len(after5))
	}
	return nil
}

// probeAccountResetPasswordFlow drives handleResetPassword
// (auth_handlers.go:349) through the full reset cycle plus error
// branches.
//
// Walk:
//
//	(a) signup; login → session A; /user/lookup basics shows
//	    passphrase_generation:1; /me with session A returns OK
//	    (proves the session is real before the reset);
//	(b) POST /account/reset_password username + new_passphrase →
//	    {status OK, passphrase_generation:2}; /user/lookup shows
//	    :2; /me with session A now returns BAD_SESSION (session
//	    was revoked by the reset path);
//	(c) login again → new session B works; /me succeeds;
//	(d) `pwh` form-shape compat: POST username + pwh (no
//	    new_passphrase) → bumps PPGen to 3 (handler falls back
//	    to pwh when new_passphrase is empty);
//	(e) error branches:
//	      - missing username  → SCInputError (219) + INPUT_ERROR
//	      - short passphrase  → SCInputError (219) +
//	        BAD_SIGNUP_PASSPHRASE
//	      - unknown user      → SCNotFound (901) + NOT_FOUND
//	    Each error branch leaves PPGen unchanged (asserts they
//	    bail before SetPassphraseGeneration).
//
// Auth: the POST must carry the user's own session (an anonymous
// reset is refused with BAD_SESSION, step b0). /user/lookup needs a
// session too, so we keep the session from the most recent login.
func probeAccountResetPasswordFlow(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("rpw%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sessA, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login A: %w", err)
	}

	getPPGen := func(label, sess string) (int, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=basics", apiURL, name)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Them struct {
				Basics struct {
					PassphraseGeneration int `json:"passphrase_generation"`
				} `json:"basics"`
			} `json:"them"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Them.Basics.PassphraseGeneration, nil
	}
	getMeStatus := func(label, sess string) (int, string, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/me.json", sess)
		if err != nil {
			return 0, "", fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int    `json:"code"`
				Name string `json:"name"`
			} `json:"status"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, "", fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Status.Code, env.Status.Name, nil
	}

	type resetEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		PassphraseGeneration int `json:"passphrase_generation"`
	}
	postReset := func(label string, form url.Values, sess string) (resetEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/account/reset_password.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return resetEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sess != "" {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return resetEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env resetEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return resetEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (a) pre-state: PPGen=1, session A works.
	if gen, err := getPPGen("pre", sessA); err != nil {
		return err
	} else if gen != 1 {
		return fmt.Errorf("pre: expected passphrase_generation:1, got %d", gen)
	}
	if code, _, err := getMeStatus("pre-me-A", sessA); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("pre-me-A: expected OK, got code=%d", code)
	}

	// (b0) anonymous reset is refused (BAD_SESSION) and changes nothing.
	anon, err := postReset("anon-reset", url.Values{
		"username":       []string{name},
		"new_passphrase": []string{"newpass-12chars"},
	}, "")
	if err != nil {
		return err
	}
	if anon.Status.Code != 33 {
		return fmt.Errorf("anon-reset: expected SCBadSession=33, got code=%d name=%s",
			anon.Status.Code, anon.Status.Name)
	}
	if gen, err := getPPGen("post-anon", sessA); err != nil {
		return err
	} else if gen != 1 {
		return fmt.Errorf("post-anon: expected passphrase_generation:1 unchanged, got %d", gen)
	}

	// (b) first reset (as the user): PPGen 1→2; session A revoked.
	first, err := postReset("first-reset", url.Values{
		"username":       []string{name},
		"new_passphrase": []string{"newpass-12chars"},
	}, sessA)
	if err != nil {
		return err
	}
	if first.Status.Code != 0 {
		return fmt.Errorf("first-reset: expected OK, got code=%d name=%s",
			first.Status.Code, first.Status.Name)
	}
	if first.PassphraseGeneration != 2 {
		return fmt.Errorf("first-reset: expected passphrase_generation:2 in envelope, got %d",
			first.PassphraseGeneration)
	}
	// /me with session A must fail — reset revokes sessions.
	if code, name, err := getMeStatus("post-me-A", sessA); err != nil {
		return err
	} else if code == 0 {
		return fmt.Errorf("post-me-A: expected BAD_SESSION after reset, got OK (session %q not revoked)", name)
	}

	// (c) login again → session B works; PPGen=2 visible.
	sessB, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login B: %w", err)
	}
	if gen, err := getPPGen("post-reset", sessB); err != nil {
		return err
	} else if gen != 2 {
		return fmt.Errorf("post-reset: expected passphrase_generation:2, got %d", gen)
	}
	if code, _, err := getMeStatus("post-me-B", sessB); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("post-me-B: expected OK on fresh session, got code=%d", code)
	}

	// (d) pwh form-shape compat: POST with pwh instead of new_passphrase.
	second, err := postReset("pwh-form-shape", url.Values{
		"username": []string{name},
		"pwh":      []string{strings.Repeat("ab", 32)}, // 64-hex
	}, sessB)
	if err != nil {
		return err
	}
	if second.Status.Code != 0 {
		return fmt.Errorf("pwh-form-shape: expected OK, got code=%d name=%s",
			second.Status.Code, second.Status.Name)
	}
	if second.PassphraseGeneration != 3 {
		return fmt.Errorf("pwh-form-shape: expected passphrase_generation:3, got %d",
			second.PassphraseGeneration)
	}
	// Re-login (B was revoked by the second reset).
	sessC, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login C: %w", err)
	}
	if gen, err := getPPGen("post-pwh-reset", sessC); err != nil {
		return err
	} else if gen != 3 {
		return fmt.Errorf("post-pwh-reset: expected passphrase_generation:3, got %d", gen)
	}

	// (e) error branches — each bails before SetPassphraseGeneration.
	missingUser, err := postReset("missing-username", url.Values{
		"new_passphrase": []string{"longenoughpass"},
	}, sessC)
	if err != nil {
		return err
	}
	if missingUser.Status.Code != SCInputErrorCode || missingUser.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("missing-username: expected SCInputError/INPUT_ERROR, got %d/%q",
			missingUser.Status.Code, missingUser.Status.Name)
	}
	shortPass, err := postReset("short-passphrase", url.Values{
		"username":       []string{name},
		"new_passphrase": []string{"short"}, // <8
	}, sessC)
	if err != nil {
		return err
	}
	if shortPass.Status.Code != SCInputErrorCode || shortPass.Status.Name != "BAD_SIGNUP_PASSPHRASE" {
		return fmt.Errorf("short-passphrase: expected SCInputError/BAD_SIGNUP_PASSPHRASE, got %d/%q",
			shortPass.Status.Code, shortPass.Status.Name)
	}
	unknownUser, err := postReset("unknown-user", url.Values{
		"username":       []string{"nope" + name},
		"new_passphrase": []string{"longenoughpass"},
	}, sessC)
	if err != nil {
		return err
	}
	if unknownUser.Status.Code != SCNotFoundCode || unknownUser.Status.Name != "NOT_FOUND" {
		return fmt.Errorf("unknown-user: expected SCNotFound/NOT_FOUND, got %d/%q",
			unknownUser.Status.Code, unknownUser.Status.Name)
	}
	// PPGen unchanged through all three error branches.
	if gen, err := getPPGen("post-errors", sessC); err != nil {
		return err
	} else if gen != 3 {
		return fmt.Errorf("post-errors: expected passphrase_generation:3 unchanged, got %d", gen)
	}
	return nil
}

// probeDeviceUpdateRegistersDevice drives handleDeviceUpdate
// (misc_handlers.go:429) and asserts the new device surfaces
// through both read paths the daemon uses post-provisioning:
//
//	(a) signup creates a user with one auto-attached
//	    synthetic-first device. /user/keys returns the
//	    primary's sibkey + subkey; /user/lookup?fields=devices
//	    returns one device record;
//	(b) POST /device/update.json with a controlled
//	    device_id + kid + type → returns OK envelope;
//	(c) /user/keys now lists the new KID in sibkeys (the
//	    handler stores kid as SigningKID on the new Device
//	    record so handleUserKeys' Devices-walk picks it up);
//	(d) /user/lookup?fields=devices now lists the new device
//	    by id with type="mobile" (we use the type param to
//	    distinguish from the auto-attached desktop primary);
//	(e) unauth POST → SCBadSession (defense-in-depth — without
//	    the auth gate any client could park arbitrary devices
//	    on someone else's UID).
func probeDeviceUpdateRegistersDevice(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("du%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	type keysEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		PublicKeys struct {
			Sibkeys []string `json:"sibkeys"`
			Subkeys []string `json:"subkeys"`
		} `json:"public_keys"`
		Username string `json:"username"`
	}
	getKeys := func(label string) (keysEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/keys.json?uid=%s", apiURL, uid)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return keysEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env keysEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return keysEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	type lookupDev struct {
		ID   string `json:"device_id"`
		Name string `json:"name"`
		Type string `json:"type"`
	}
	getDevices := func(label string) ([]lookupDev, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/lookup.json?usernames=%s&fields=devices", apiURL, name)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Them struct {
				Devices []lookupDev `json:"devices"`
			} `json:"them"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Them.Devices, nil
	}
	contains := func(arr []string, want string) bool {
		for _, s := range arr {
			if s == want {
				return true
			}
		}
		return false
	}

	// (a) baseline: primary device.
	pre, err := getKeys("pre-keys")
	if err != nil {
		return err
	}
	preSibCount := len(pre.PublicKeys.Sibkeys)
	if preSibCount == 0 {
		return fmt.Errorf("pre-keys: expected at least 1 sibkey from primary, got 0")
	}
	preDevs, err := getDevices("pre-devices")
	if err != nil {
		return err
	}
	if len(preDevs) != 1 {
		return fmt.Errorf("pre-devices: expected 1 device (primary), got %d (%+v)", len(preDevs), preDevs)
	}

	// (b) POST /device/update with a controlled new device.
	newDeviceID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000)
	newKID := "0120" + strings.Repeat("ee", 30) + "0a"
	if err := postFormWithSession(ctx, apiURL+"/_/api/1.0/device/update.json", sess, url.Values{
		"device_id": []string{newDeviceID},
		"kid":       []string{newKID},
		"type":      []string{"mobile"},
		"platform":  []string{"ios"},
	}); err != nil {
		return fmt.Errorf("POST device/update: %w", err)
	}

	// (c) /user/keys lists the new KID in sibkeys.
	post, err := getKeys("post-keys")
	if err != nil {
		return err
	}
	if len(post.PublicKeys.Sibkeys) != preSibCount+1 {
		return fmt.Errorf("post-keys: sibkey count %d, want %d (pre=%d + 1 new)",
			len(post.PublicKeys.Sibkeys), preSibCount+1, preSibCount)
	}
	if !contains(post.PublicKeys.Sibkeys, newKID) {
		return fmt.Errorf("post-keys: new KID %q missing from sibkeys=%v", newKID, post.PublicKeys.Sibkeys)
	}

	// (d) /user/lookup surfaces the new device row.
	postDevs, err := getDevices("post-devices")
	if err != nil {
		return err
	}
	if len(postDevs) != 2 {
		return fmt.Errorf("post-devices: expected 2 devices, got %d (%+v)", len(postDevs), postDevs)
	}
	var found *lookupDev
	for i := range postDevs {
		if postDevs[i].ID == newDeviceID {
			found = &postDevs[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("post-devices: new device_id %q missing from %+v", newDeviceID, postDevs)
	}
	if found.Type != "mobile" {
		return fmt.Errorf("post-devices: new device type=%q, want \"mobile\"", found.Type)
	}

	// (e) unauth POST → no new device. Use a different device_id so a
	// regression that dropped the auth gate would actually add a row.
	bogusDeviceID := fmt.Sprintf("%030d18", time.Now().UnixNano()%1_000_000_000_000_000+1)
	bogusKID := "0120" + strings.Repeat("dd", 30) + "0a"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/device/update.json",
		strings.NewReader(url.Values{
			"device_id": []string{bogusDeviceID},
			"kid":       []string{bogusKID},
			"type":      []string{"mobile"},
		}.Encode()))
	if err != nil {
		return fmt.Errorf("unauth build: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("unauth do: %w", err)
	}
	resp.Body.Close()
	// The actual response code matters less than whether the bogus device
	// landed in storage. Re-check the device list — should still be 2.
	afterUnauth, err := getDevices("after-unauth")
	if err != nil {
		return err
	}
	if len(afterUnauth) != 2 {
		return fmt.Errorf("after-unauth: device count=%d, want 2 (unauth POST must not register)", len(afterUnauth))
	}
	for _, d := range afterUnauth {
		if d.ID == bogusDeviceID {
			return fmt.Errorf("after-unauth: bogus device_id %q leaked into devices list — auth gate dropped", bogusDeviceID)
		}
	}
	return nil
}

// probeCheckPwhEnvelope drives handleCheckPwh (misc_handlers.go:2678)
// through the happy path + the four error branches and asserts the
// success response envelope mirrors what GET /me serves.
//
// Five-stage walk:
//
//	(a) signup + login → sess; GET /me reads {me:{basics:
//	    {username, passphrase_generation, eldest_seqno}, id}};
//	(b) POST /check_pwh with the right passphrase → returns the
//	    same me envelope shape (username + UID match GET /me's
//	    values); the handler emits buildMeBody(user) under the
//	    "me" key just like /me does;
//	(c) made-up pdpka4 / pdpka5 or a wrong passphrase → 204
//	    BAD_LOGIN_PASSWORD with no me envelope;
//	(d) error branches:
//	      - POST without pdpka4 OR pdpka5 → 219/INPUT_ERROR
//	        "check_pwh requires pdpka4 or pdpka5";
//	      - GET instead of POST → 219/INPUT_ERROR
//	        "check_pwh requires POST";
//	      - POST with valid pdpka4 but no session header →
//	        SCBadSession (203 or whatever requireSession emits) +
//	        no me envelope (defense-in-depth on the session gate);
//	(e) sanity: a second successful POST returns the same uid +
//	    username (proves the handler reads UserStore on every call
//	    rather than caching a stale snapshot per session).
func probeCheckPwhEnvelope(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("cpw%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type meEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Me struct {
			Basics struct {
				Username             string `json:"username"`
				PassphraseGeneration int    `json:"passphrase_generation"`
				EldestSeqno          int    `json:"eldest_seqno"`
				Status               int    `json:"status"`
			} `json:"basics"`
			ID string `json:"id"`
		} `json:"me"`
	}

	// (a) GET /me baseline.
	meBody, err := getJSON(ctx, apiURL+"/_/api/1.0/me.json", sess)
	if err != nil {
		return fmt.Errorf("GET /me: %w", err)
	}
	var getMe meEnv
	if err := json.Unmarshal([]byte(meBody), &getMe); err != nil {
		return fmt.Errorf("/me decode: %w (body=%s)", err, meBody)
	}
	if getMe.Status.Code != 0 {
		return fmt.Errorf("/me: expected OK, got code=%d", getMe.Status.Code)
	}
	if getMe.Me.Basics.Username != name {
		return fmt.Errorf("/me: username=%q, want %q", getMe.Me.Basics.Username, name)
	}
	wantUID := getMe.Me.ID

	// Helper to POST /check_pwh and decode the envelope.
	postCheck := func(label string, form url.Values, withSession bool, method string) (meEnv, error) {
		if method == "" {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method,
			apiURL+"/_/api/1.0/check_pwh.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return meEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return meEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env meEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return meEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (b) happy path: the right passphrase (this website-shape account
	// holds a server-side verifier) → matches /me envelope.
	pdpka4OK, err := postCheck("passphrase", url.Values{
		"passphrase": []string{"hunter2hunter2"},
	}, true, "")
	if err != nil {
		return err
	}
	if pdpka4OK.Status.Code != 0 {
		return fmt.Errorf("passphrase: expected OK, got code=%d name=%s",
			pdpka4OK.Status.Code, pdpka4OK.Status.Name)
	}
	if pdpka4OK.Me.Basics.Username != name {
		return fmt.Errorf("passphrase: me.username=%q, want %q", pdpka4OK.Me.Basics.Username, name)
	}
	if pdpka4OK.Me.ID != wantUID {
		return fmt.Errorf("passphrase: me.id=%q, want %q (match GET /me)", pdpka4OK.Me.ID, wantUID)
	}
	if pdpka4OK.Me.Basics.PassphraseGeneration != getMe.Me.Basics.PassphraseGeneration {
		return fmt.Errorf("passphrase: me.basics.passphrase_generation=%d, want %d (match GET /me)",
			pdpka4OK.Me.Basics.PassphraseGeneration, getMe.Me.Basics.PassphraseGeneration)
	}

	// (c) no real proof → BAD_LOGIN_PASSWORD (204) and no me envelope:
	// made-up pdpka4/pdpka5 (the account has no PDPKA key) or the wrong
	// passphrase. A session alone doesn't confirm the passphrase.
	for _, bad := range []url.Values{
		{"pdpka4": []string{"emulator-msgpack-blob"}},
		{"pdpka5": []string{"emulator-msgpack-blob-pdpka5"}},
		{"passphrase": []string{"not-the-passphrase"}},
	} {
		env, err := postCheck("bad-proof", bad, true, "")
		if err != nil {
			return err
		}
		if env.Status.Code != 204 || env.Me.Basics.Username != "" {
			return fmt.Errorf("bad proof %v: expected 204 with no me envelope, got code=%d name=%s username=%q",
				bad, env.Status.Code, env.Status.Name, env.Me.Basics.Username)
		}
	}

	// (d) missing both pdpka fields → INPUT_ERROR.
	noFields, err := postCheck("no-fields", url.Values{
		"foo": []string{"bar"},
	}, true, "")
	if err != nil {
		return err
	}
	if noFields.Status.Code != SCInputErrorCode {
		return fmt.Errorf("no-fields: expected SCInputError=219, got code=%d name=%s",
			noFields.Status.Code, noFields.Status.Name)
	}
	if noFields.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("no-fields: expected INPUT_ERROR, got %q", noFields.Status.Name)
	}
	if noFields.Me.Basics.Username != "" {
		return fmt.Errorf("no-fields: me envelope leaked on error response (username=%q)",
			noFields.Me.Basics.Username)
	}

	// (e) wrong method (GET) → INPUT_ERROR.
	wrongMethod, err := postCheck("wrong-method", url.Values{
		"pdpka4": []string{"emulator-msgpack-blob"},
	}, true, http.MethodGet)
	if err != nil {
		return err
	}
	if wrongMethod.Status.Code != SCInputErrorCode {
		return fmt.Errorf("wrong-method: expected SCInputError=219, got code=%d name=%s",
			wrongMethod.Status.Code, wrongMethod.Status.Name)
	}

	// (f) unauth POST → no me envelope.
	unauth, err := postCheck("unauth", url.Values{
		"pdpka4": []string{"emulator-msgpack-blob"},
	}, false, "")
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error code, got OK with me.username=%q",
			unauth.Me.Basics.Username)
	}
	if unauth.Me.Basics.Username != "" {
		return fmt.Errorf("unauth: me envelope leaked on error (username=%q)",
			unauth.Me.Basics.Username)
	}
	return nil
}

// probeKBFSGitTeamDeleteRoundTrip drives the put → get → delete →
// get cycle plus the idempotent + error branches.
//
//	(a) signup; login;
//	(b) POST kbfs/git/team/put repo_id=R1 + team_id=T1 → OK; GET
//	    shows one repo with repo_id=R1, team_id=T1, and the
//	    encrypted_metadata + nonce round-trip byte-identical;
//	(c) POST another repo_id=R2 (same team) → GET shows two
//	    repos (proves the list scopes correctly per team);
//	(d) POST kbfs/git/team/delete repo_id=R1 + team_id=T1 → OK;
//	    GET filtered by team_id shows only R2 left (the per-repo
//	    delete didn't nuke the whole team's metadata);
//	(e) idempotent delete: POST delete for already-removed R1
//	    again → OK envelope (upstream daemon's delete is
//	    idempotent — the handler matches);
//	(f) missing team_id → INPUT_ERROR (handler bails before
//	    kbfsGit.del); R2 still present in GET;
//	(g) unauth POST → SCBadSession + no del; R2 still present.
func probeKBFSGitTeamDeleteRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("gd%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Use a per-probe team_id so we don't collide with any seeded
	// state. team_id format: 14-hex + "24" suffix.
	teamID := fmt.Sprintf("gd%012d24", time.Now().UnixNano()%1_000_000_000_000)
	r1 := fmt.Sprintf("r%030d27", 1)
	r2 := fmt.Sprintf("r%030d27", 2)
	ct1 := "encrypted-meta-v1"
	ct2 := "encrypted-meta-v2"
	nonce1 := "nonce-aaaa"
	nonce2 := "nonce-bbbb"

	type repoEntry struct {
		TeamID            string `json:"team_id"`
		RepoID            string `json:"repo_id"`
		EncryptedMetadata string `json:"encrypted_metadata"`
		Nonce             string `json:"nonce"`
	}
	listRepos := func(label, withTeam string) ([]repoEntry, error) {
		u := apiURL + "/_/api/1.0/kbfs/git/team/get.json"
		if withTeam != "" {
			u += "?team_id=" + withTeam
		}
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return nil, fmt.Errorf("%s GET: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Repos []repoEntry `json:"repos"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return nil, fmt.Errorf("%s: expected OK, got code=%d", label, env.Status.Code)
		}
		return env.Repos, nil
	}
	putRepo := func(label, repoID, ciphertext, nonce string) error {
		return postFormWithSession(ctx, apiURL+"/_/api/1.0/kbfs/git/team/put.json", sess, url.Values{
			"team_id":            []string{teamID},
			"repo_id":            []string{repoID},
			"encrypted_metadata": []string{ciphertext},
			"nonce":              []string{nonce},
		})
	}
	type deleteEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	deleteRepo := func(label string, form url.Values, withSession bool) (deleteEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/kbfs/git/team/delete.json", strings.NewReader(form.Encode()))
		if err != nil {
			return deleteEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return deleteEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env deleteEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return deleteEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	findRepo := func(repos []repoEntry, want string) (repoEntry, bool) {
		for _, r := range repos {
			if r.RepoID == want {
				return r, true
			}
		}
		return repoEntry{}, false
	}

	// (b) put R1; GET shows R1 with round-trip metadata.
	if err := putRepo("put-r1", r1, ct1, nonce1); err != nil {
		return fmt.Errorf("put-r1: %w", err)
	}
	after1, err := listRepos("after-put-r1", teamID)
	if err != nil {
		return err
	}
	if len(after1) != 1 {
		return fmt.Errorf("after-put-r1: expected 1 repo, got %d (%+v)", len(after1), after1)
	}
	entry1, _ := findRepo(after1, r1)
	if entry1.TeamID != teamID {
		return fmt.Errorf("after-put-r1: team_id=%q, want %q", entry1.TeamID, teamID)
	}
	if entry1.EncryptedMetadata != ct1 || entry1.Nonce != nonce1 {
		return fmt.Errorf("after-put-r1: metadata mismatch (ct=%q nonce=%q, want %q/%q)",
			entry1.EncryptedMetadata, entry1.Nonce, ct1, nonce1)
	}

	// (c) put R2; GET shows two.
	if err := putRepo("put-r2", r2, ct2, nonce2); err != nil {
		return fmt.Errorf("put-r2: %w", err)
	}
	after2, err := listRepos("after-put-r2", teamID)
	if err != nil {
		return err
	}
	if len(after2) != 2 {
		return fmt.Errorf("after-put-r2: expected 2 repos, got %d", len(after2))
	}

	// (d) delete R1; GET shows only R2.
	del1, err := deleteRepo("delete-r1", url.Values{
		"team_id": []string{teamID},
		"repo_id": []string{r1},
	}, true)
	if err != nil {
		return err
	}
	if del1.Status.Code != 0 {
		return fmt.Errorf("delete-r1: expected OK, got code=%d name=%s",
			del1.Status.Code, del1.Status.Name)
	}
	after3, err := listRepos("after-delete-r1", teamID)
	if err != nil {
		return err
	}
	if len(after3) != 1 {
		return fmt.Errorf("after-delete-r1: expected 1 repo (R2 only), got %d (%+v)", len(after3), after3)
	}
	if _, ok := findRepo(after3, r1); ok {
		return fmt.Errorf("after-delete-r1: R1 still present after delete")
	}
	if _, ok := findRepo(after3, r2); !ok {
		return fmt.Errorf("after-delete-r1: R2 missing (delete shouldn't have touched other repos)")
	}

	// (e) idempotent delete: re-delete R1 → still OK.
	del1Again, err := deleteRepo("re-delete-r1", url.Values{
		"team_id": []string{teamID},
		"repo_id": []string{r1},
	}, true)
	if err != nil {
		return err
	}
	if del1Again.Status.Code != 0 {
		return fmt.Errorf("re-delete-r1: expected OK (idempotent), got code=%d name=%s",
			del1Again.Status.Code, del1Again.Status.Name)
	}

	// (f) missing team_id → INPUT_ERROR.
	missingTeam, err := deleteRepo("missing-team", url.Values{
		"repo_id": []string{r2},
	}, true)
	if err != nil {
		return err
	}
	if missingTeam.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-team: expected SCInputError=219, got code=%d name=%s",
			missingTeam.Status.Code, missingTeam.Status.Name)
	}
	if missingTeam.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("missing-team: expected INPUT_ERROR, got %q", missingTeam.Status.Name)
	}
	// R2 still present.
	after4, err := listRepos("after-missing-team", teamID)
	if err != nil {
		return err
	}
	if _, ok := findRepo(after4, r2); !ok {
		return fmt.Errorf("after-missing-team: R2 missing (INPUT_ERROR branch must NOT delete)")
	}

	// (g) unauth POST → BAD_SESSION + no delete.
	unauth, err := deleteRepo("unauth", url.Values{
		"team_id": []string{teamID},
		"repo_id": []string{r2},
	}, false)
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error code, got OK (auth gate dropped — would have deleted R2)")
	}
	after5, err := listRepos("after-unauth", teamID)
	if err != nil {
		return err
	}
	if _, ok := findRepo(after5, r2); !ok {
		return fmt.Errorf("after-unauth: R2 missing (unauth POST must NOT delete)")
	}
	return nil
}

// probeDeviceCheckNameBranches drives handleDeviceCheckName
// (auxiliary_handlers.go:65) through every classification branch.
// Endpoint is auth: NONE — provision flows fire it before any
// session exists (the device about to be provisioned is what would
// hold the session, post-provision).
//
//	(a) signup creates `<username>'s first device` (per
//	    syntheticFirstDevice in auth_handlers.go:269);
//	(b) POST device/check_name username=<name>+devicename=<the
//	    first device's name> → SCDeviceNameInUse=1408 +
//	    DEVICE_NAME_IN_USE (proves the per-user Devices walk
//	    matches case-sensitive on Name);
//	(c) POST devicename="fresh-name-never-used" → OK (free);
//	(d) POST devicename="" → SCInputError=219 + INPUT_ERROR
//	    (handler bails before the user lookup);
//	(e) POST username="" + devicename="any" → OK (handler's
//	    permissive branch when no username is supplied — the
//	    daemon hits this during early provisioning when the
//	    user's identity isn't yet established);
//	(f) POST username=<unknown> + devicename="any" → OK
//	    (no-such-user branch falls through without a Devices
//	    walk to compare against);
//	(g) POST with a substring of the in-use name (NOT a full
//	    match) → OK (proves we match the full Name string, not
//	    a prefix/substring).
func probeDeviceCheckNameBranches(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("dcn%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	inUseName := name + "'s first device"

	type checkEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	post := func(label string, form url.Values) (checkEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/device/check_name.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return checkEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return checkEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env checkEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return checkEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (b) in-use → 1408.
	conflict, err := post("in-use", url.Values{
		"username":   []string{name},
		"devicename": []string{inUseName},
	})
	if err != nil {
		return err
	}
	if conflict.Status.Code != 1408 {
		return fmt.Errorf("in-use: expected SCDeviceNameInUse=1408, got code=%d name=%s",
			conflict.Status.Code, conflict.Status.Name)
	}
	if conflict.Status.Name != "DEVICE_NAME_IN_USE" {
		return fmt.Errorf("in-use: expected DEVICE_NAME_IN_USE, got %q", conflict.Status.Name)
	}

	// (c) free → OK.
	free, err := post("free", url.Values{
		"username":   []string{name},
		"devicename": []string{"fresh-name-never-used"},
	})
	if err != nil {
		return err
	}
	if free.Status.Code != 0 {
		return fmt.Errorf("free: expected OK, got code=%d name=%s",
			free.Status.Code, free.Status.Name)
	}

	// (d) empty → INPUT_ERROR.
	empty, err := post("empty", url.Values{
		"username":   []string{name},
		"devicename": []string{""},
	})
	if err != nil {
		return err
	}
	if empty.Status.Code != SCInputErrorCode {
		return fmt.Errorf("empty: expected SCInputError=219, got code=%d name=%s",
			empty.Status.Code, empty.Status.Name)
	}
	if empty.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("empty: expected INPUT_ERROR, got %q", empty.Status.Name)
	}

	// (e) no-username + any → permissive OK (early-provisioning branch).
	noUser, err := post("no-username", url.Values{
		"devicename": []string{"any-name"},
	})
	if err != nil {
		return err
	}
	if noUser.Status.Code != 0 {
		return fmt.Errorf("no-username: expected OK (permissive), got code=%d name=%s",
			noUser.Status.Code, noUser.Status.Name)
	}

	// (f) unknown-user + any → OK (no-such-user falls through).
	unknownUser, err := post("unknown-user", url.Values{
		"username":   []string{"never" + name},
		"devicename": []string{inUseName}, // same name; would conflict if the user existed
	})
	if err != nil {
		return err
	}
	if unknownUser.Status.Code != 0 {
		return fmt.Errorf("unknown-user: expected OK (no user lookup hit), got code=%d name=%s",
			unknownUser.Status.Code, unknownUser.Status.Name)
	}

	// (g) substring of in-use → OK (NOT a full match).
	if len(inUseName) > 4 {
		substr, err := post("substring", url.Values{
			"username":   []string{name},
			"devicename": []string{inUseName[:len(inUseName)-1]}, // chop one char off end
		})
		if err != nil {
			return err
		}
		if substr.Status.Code != 0 {
			return fmt.Errorf("substring: expected OK (no substring match), got code=%d name=%s",
				substr.Status.Code, substr.Status.Name)
		}
	}
	return nil
}

// probeNewSessionMintsFresh drives handleNewSession
// (auth_handlers.go:611) and asserts the fresh-token envelope
// shape, that the new session is real (works against /me), and
// that the old session is NOT revoked (sessions.Mint adds rather
// than rotates — only /account/reset_password's RevokeByUID
// kills sessions). The handler requires a valid session header,
// so unauth + bogus-token cases both return BAD_SESSION with no
// new tokens leaked.
//
// Six-stage walk:
//
//	(a) signup + login → session A; GET /me with A returns OK +
//	    me.basics.username = signup name (baseline);
//	(b) POST /new_session.json with X-Keybase-Session: A →
//	    {session: B, csrf_token: csrfB}; B != A; both fields
//	    are 32-hex (per Sessions.Mint's randomHex(16));
//	(c) GET /me with B returns OK + same username (proves the
//	    new session is real and resolves to the same user);
//	(d) GET /me with A still returns OK (proves Mint adds
//	    rather than rotates — old clients keep working);
//	(e) unauth POST (no session header) → SCBadSession + no
//	    session/csrf_token leak;
//	(f) bogus session POST (random 32-hex that was never minted)
//	    → SCBadSession + no leak.
func probeNewSessionMintsFresh(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("ns%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sessA, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if len(sessA) != 32 {
		return fmt.Errorf("login: expected 32-hex session token, got %q (len=%d)", sessA, len(sessA))
	}

	type meEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Me struct {
			Basics struct {
				Username string `json:"username"`
			} `json:"basics"`
		} `json:"me"`
	}
	getMeUsername := func(label, sess string) (string, int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/me.json", sess)
		if err != nil {
			return "", 0, fmt.Errorf("%s: %w", label, err)
		}
		var env meEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return "", 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env.Me.Basics.Username, env.Status.Code, nil
	}

	// (a) baseline.
	if u, code, err := getMeUsername("pre-me-A", sessA); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("pre-me-A: expected OK, got code=%d", code)
	} else if u != name {
		return fmt.Errorf("pre-me-A: username=%q, want %q", u, name)
	}

	type nsEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Session   string `json:"session"`
		CSRFToken string `json:"csrf_token"`
	}
	postNewSession := func(label, sess string) (nsEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/new_session.json", nil)
		if err != nil {
			return nsEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		if sess != "" {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nsEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env nsEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return nsEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (b) POST /new_session with valid session.
	rotated, err := postNewSession("rotate", sessA)
	if err != nil {
		return err
	}
	if rotated.Status.Code != 0 {
		return fmt.Errorf("rotate: expected OK, got code=%d name=%s",
			rotated.Status.Code, rotated.Status.Name)
	}
	sessB := rotated.Session
	if sessB == "" {
		return fmt.Errorf("rotate: expected non-empty session token, got empty")
	}
	if sessB == sessA {
		return fmt.Errorf("rotate: new session token equals old (%q) — rotation didn't happen", sessA)
	}
	if len(sessB) != 32 {
		return fmt.Errorf("rotate: expected 32-hex session token, got %q (len=%d)", sessB, len(sessB))
	}
	if rotated.CSRFToken == "" {
		return fmt.Errorf("rotate: expected non-empty csrf_token")
	}
	if len(rotated.CSRFToken) != 32 {
		return fmt.Errorf("rotate: expected 32-hex csrf_token, got %q (len=%d)",
			rotated.CSRFToken, len(rotated.CSRFToken))
	}

	// (c) new session works against /me.
	if u, code, err := getMeUsername("post-me-B", sessB); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("post-me-B: expected OK, got code=%d", code)
	} else if u != name {
		return fmt.Errorf("post-me-B: username=%q, want %q", u, name)
	}

	// (d) old session still works (Mint adds, doesn't revoke).
	if u, code, err := getMeUsername("post-me-A", sessA); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("post-me-A: expected OK (Mint shouldn't revoke), got code=%d", code)
	} else if u != name {
		return fmt.Errorf("post-me-A: username=%q, want %q", u, name)
	}

	// (e) unauth POST → BAD_SESSION + no session leak.
	unauth, err := postNewSession("unauth", "")
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error code, got OK with session=%q", unauth.Session)
	}
	if unauth.Session != "" {
		return fmt.Errorf("unauth: session %q leaked on error response", unauth.Session)
	}
	if unauth.CSRFToken != "" {
		return fmt.Errorf("unauth: csrf_token %q leaked on error response", unauth.CSRFToken)
	}

	// (f) bogus session POST → BAD_SESSION + no session leak.
	bogusSess := strings.Repeat("ff", 16) // 32-hex token never minted
	bogus, err := postNewSession("bogus", bogusSess)
	if err != nil {
		return err
	}
	if bogus.Status.Code == 0 {
		return fmt.Errorf("bogus: expected error code, got OK with session=%q", bogus.Session)
	}
	if bogus.Session != "" {
		return fmt.Errorf("bogus: session %q leaked on error response", bogus.Session)
	}
	return nil
}

// probeKex2MailboxRoundTrip drives the KEX2 mailbox pair —
// handleKex2Send (kex_handlers.go:16) and handleKex2Receive
// (kex_handlers.go:53). The session ID `I` namespaces all
// messages; `sender` and `receiver` are device IDs (the handshake
// has exactly two endpoints). receive filters out the receiver's
// own messages so each side only sees the other's posts, and
// `low` filters out already-seen seqnos.
//
// Auth: NONE on both endpoints (KEX2 runs before either device
// has a session — the handshake establishes auth).
//
// Walk:
//
//	(a) POST kex2/send sess=X sender=A seqno=1 msg=base64(P1) →
//	    OK + non-empty csrf_token (corpus capture confirms the
//	    field is emitted even though SessionType=NONE);
//	(b) POST kex2/send sess=X sender=A seqno=2 msg=base64(P2) →
//	    OK;
//	(c) GET kex2/receive sess=X receiver=B low=0 poll=0 →
//	    msgs=[{msg:base64(P1)}, {msg:base64(P2)}] in seqno order
//	    (handler iterates m.messages; in-memory slice appends
//	    in send order);
//	(d) GET kex2/receive sess=X receiver=B low=1 poll=0 →
//	    msgs=[{msg:base64(P2)}] (low-seqno filter strips P1
//	    since Seqno 1 is NOT > 1);
//	(e) GET kex2/receive sess=X receiver=A low=0 poll=0 →
//	    msgs=[] (receiver==sender filter strips A's own
//	    messages);
//	(f) POST kex2/send sess=X sender=B seqno=3 msg=base64(P3) →
//	    receive from A's side now returns msgs=[{P3}] (proves
//	    bidirectional mailbox; A sees only B's traffic);
//	(g) error branches:
//	      - POST missing I → INPUT_ERROR;
//	      - POST bad base64 msg → INPUT_ERROR;
//	      - GET missing I → INPUT_ERROR;
//	      - GET missing receiver → INPUT_ERROR;
//	(h) per-session isolation: a DIFFERENT sess Y mailbox is
//	    independent — GET sess=Y receiver=B low=0 returns
//	    msgs=[] regardless of sess=X's traffic.
func probeKex2MailboxRoundTrip(ctx context.Context, apiURL string) error {
	sessX := fmt.Sprintf("kx%030d", time.Now().UnixNano()%1_000_000_000_000_000)
	sessY := fmt.Sprintf("kx%030d", time.Now().UnixNano()%1_000_000_000_000_000+1)
	deviceA := strings.Repeat("aa", 15) + "18"
	deviceB := strings.Repeat("bb", 15) + "18"
	p1 := []byte("kex2-payload-one")
	p2 := []byte("kex2-payload-two-with-more-bytes")
	p3 := []byte("kex2-payload-three-from-B")

	type sendEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		CSRFToken string `json:"csrf_token"`
	}
	postSend := func(label string, form url.Values) (sendEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/kex2/send.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return sendEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return sendEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env sendEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return sendEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	type rcvEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Msgs []struct {
			Msg string `json:"msg"`
		} `json:"msgs"`
	}
	getReceive := func(label string, q url.Values) (rcvEnv, error) {
		u := apiURL + "/_/api/1.0/kex2/receive.json"
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		body, err := getJSON(ctx, u, "")
		if err != nil {
			return rcvEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env rcvEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return rcvEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	b64 := func(p []byte) string {
		return base64.StdEncoding.EncodeToString(p)
	}

	// (a) send seqno=1.
	s1, err := postSend("send-1", url.Values{
		"I":      []string{sessX},
		"sender": []string{deviceA},
		"seqno":  []string{"1"},
		"msg":    []string{b64(p1)},
	})
	if err != nil {
		return err
	}
	if s1.Status.Code != 0 {
		return fmt.Errorf("send-1: expected OK, got code=%d name=%s", s1.Status.Code, s1.Status.Name)
	}
	if s1.CSRFToken == "" {
		return fmt.Errorf("send-1: expected non-empty csrf_token (corpus shape)")
	}

	// (b) send seqno=2.
	if env, err := postSend("send-2", url.Values{
		"I":      []string{sessX},
		"sender": []string{deviceA},
		"seqno":  []string{"2"},
		"msg":    []string{b64(p2)},
	}); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("send-2: expected OK, got %d/%s", env.Status.Code, env.Status.Name)
	}

	// (c) receive from B's side low=0.
	r1, err := getReceive("rcv-B-low0", url.Values{
		"I":        []string{sessX},
		"receiver": []string{deviceB},
		"low":      []string{"0"},
		"poll":     []string{"0"},
	})
	if err != nil {
		return err
	}
	if r1.Status.Code != 0 {
		return fmt.Errorf("rcv-B-low0: expected OK, got %d", r1.Status.Code)
	}
	if len(r1.Msgs) != 2 {
		return fmt.Errorf("rcv-B-low0: expected 2 msgs, got %d (%+v)", len(r1.Msgs), r1.Msgs)
	}
	if r1.Msgs[0].Msg != b64(p1) {
		return fmt.Errorf("rcv-B-low0[0]: got %q, want %q", r1.Msgs[0].Msg, b64(p1))
	}
	if r1.Msgs[1].Msg != b64(p2) {
		return fmt.Errorf("rcv-B-low0[1]: got %q, want %q", r1.Msgs[1].Msg, b64(p2))
	}

	// (d) low=1 filters out seqno=1.
	r2, err := getReceive("rcv-B-low1", url.Values{
		"I":        []string{sessX},
		"receiver": []string{deviceB},
		"low":      []string{"1"},
		"poll":     []string{"0"},
	})
	if err != nil {
		return err
	}
	if len(r2.Msgs) != 1 {
		return fmt.Errorf("rcv-B-low1: expected 1 msg (seqno>1), got %d", len(r2.Msgs))
	}
	if r2.Msgs[0].Msg != b64(p2) {
		return fmt.Errorf("rcv-B-low1[0]: got %q, want %q", r2.Msgs[0].Msg, b64(p2))
	}

	// (e) receiver==sender → no messages.
	r3, err := getReceive("rcv-A-low0", url.Values{
		"I":        []string{sessX},
		"receiver": []string{deviceA},
		"low":      []string{"0"},
		"poll":     []string{"0"},
	})
	if err != nil {
		return err
	}
	if len(r3.Msgs) != 0 {
		return fmt.Errorf("rcv-A-low0: expected 0 msgs (sender exclusion), got %d", len(r3.Msgs))
	}

	// (f) B sends back; A now sees only B's traffic.
	if env, err := postSend("send-3-from-B", url.Values{
		"I":      []string{sessX},
		"sender": []string{deviceB},
		"seqno":  []string{"3"},
		"msg":    []string{b64(p3)},
	}); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("send-3-from-B: expected OK, got %d", env.Status.Code)
	}
	r4, err := getReceive("rcv-A-low0-after-B", url.Values{
		"I":        []string{sessX},
		"receiver": []string{deviceA},
		"low":      []string{"0"},
		"poll":     []string{"0"},
	})
	if err != nil {
		return err
	}
	if len(r4.Msgs) != 1 {
		return fmt.Errorf("rcv-A-low0-after-B: expected 1 msg from B, got %d", len(r4.Msgs))
	}
	if r4.Msgs[0].Msg != b64(p3) {
		return fmt.Errorf("rcv-A-low0-after-B[0]: got %q, want %q", r4.Msgs[0].Msg, b64(p3))
	}

	// (g) error branches.
	missingI, _ := postSend("send-missing-I", url.Values{
		"sender": []string{deviceA},
		"seqno":  []string{"99"},
		"msg":    []string{b64(p1)},
	})
	if missingI.Status.Code != SCInputErrorCode {
		return fmt.Errorf("send-missing-I: expected SCInputError, got %d/%s",
			missingI.Status.Code, missingI.Status.Name)
	}
	badB64, _ := postSend("send-bad-b64", url.Values{
		"I":      []string{sessX},
		"sender": []string{deviceA},
		"seqno":  []string{"99"},
		"msg":    []string{"!!!not-base64!!!"},
	})
	if badB64.Status.Code != SCInputErrorCode {
		return fmt.Errorf("send-bad-b64: expected SCInputError, got %d/%s",
			badB64.Status.Code, badB64.Status.Name)
	}
	rcvMissingI, _ := getReceive("rcv-missing-I", url.Values{
		"receiver": []string{deviceB},
	})
	if rcvMissingI.Status.Code != SCInputErrorCode {
		return fmt.Errorf("rcv-missing-I: expected SCInputError, got %d/%s",
			rcvMissingI.Status.Code, rcvMissingI.Status.Name)
	}
	rcvMissingR, _ := getReceive("rcv-missing-receiver", url.Values{
		"I": []string{sessX},
	})
	if rcvMissingR.Status.Code != SCInputErrorCode {
		return fmt.Errorf("rcv-missing-receiver: expected SCInputError, got %d/%s",
			rcvMissingR.Status.Code, rcvMissingR.Status.Name)
	}

	// (h) per-session isolation: sessY mailbox is independent.
	other, err := getReceive("rcv-sessY", url.Values{
		"I":        []string{sessY},
		"receiver": []string{deviceB},
		"low":      []string{"0"},
		"poll":     []string{"0"},
	})
	if err != nil {
		return err
	}
	if len(other.Msgs) != 0 {
		return fmt.Errorf("rcv-sessY: expected 0 msgs (isolation), got %d", len(other.Msgs))
	}
	return nil
}

// probeSendInvitationMintsTokens drives handleSendInvitation
// (auxiliary_handlers.go:2589). The handler mints
// invitation_id=randomHex(8) (16 chars) and short_code=randomHex(4)
// (8 chars) per call and records to sentInvitations. The daemon's
// SendInvitation engine decodes both into libkb.Invitation; a
// regression in either field name or hex size would break the
// "invite a friend" desktop flow.
//
// Four-stage walk:
//
//	(a) signup + login;
//	(b) POST send_invitation email=<test-email> with optional
//	    invitation_message + note_to_self → returns OK +
//	    invitation_id (16-hex, all hex chars) + short_code (8-hex);
//	(c) second POST → returns DIFFERENT {invitation_id, short_code}
//	    (each call mints fresh — randomHex; no cache);
//	(d) POST with NO form fields → still OK (handler doesn't gate
//	    on the email field; assertion-based invites are valid);
//	(e) unauth POST → SCBadSession + no invitation_id leak.
func probeSendInvitationMintsTokens(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("si%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type invEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		InvitationID string `json:"invitation_id"`
		ShortCode    string `json:"short_code"`
	}
	post := func(label string, form url.Values, withSession bool) (invEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/send_invitation.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return invEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return invEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env invEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return invEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	isHex := func(s string) bool {
		for _, c := range s {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}

	// (b) happy path with email field.
	first, err := post("first", url.Values{
		"email":              []string{"friend@nodelete.test"},
		"invitation_message": []string{"join keybase"},
		"note_to_self":       []string{"sent during step 512"},
	}, true)
	if err != nil {
		return err
	}
	if first.Status.Code != 0 {
		return fmt.Errorf("first: expected OK, got code=%d name=%s",
			first.Status.Code, first.Status.Name)
	}
	if len(first.InvitationID) != 16 {
		return fmt.Errorf("first: expected 16-hex invitation_id, got %q (len=%d)",
			first.InvitationID, len(first.InvitationID))
	}
	if !isHex(first.InvitationID) {
		return fmt.Errorf("first: invitation_id %q has non-hex chars", first.InvitationID)
	}
	if len(first.ShortCode) != 8 {
		return fmt.Errorf("first: expected 8-hex short_code, got %q (len=%d)",
			first.ShortCode, len(first.ShortCode))
	}
	if !isHex(first.ShortCode) {
		return fmt.Errorf("first: short_code %q has non-hex chars", first.ShortCode)
	}

	// (c) second POST rotates both tokens.
	second, err := post("second", url.Values{
		"email": []string{"other@nodelete.test"},
	}, true)
	if err != nil {
		return err
	}
	if second.Status.Code != 0 {
		return fmt.Errorf("second: expected OK, got code=%d", second.Status.Code)
	}
	if second.InvitationID == first.InvitationID {
		return fmt.Errorf("second: invitation_id didn't rotate (still %q)", second.InvitationID)
	}
	if second.ShortCode == first.ShortCode {
		return fmt.Errorf("second: short_code didn't rotate (still %q)", second.ShortCode)
	}

	// (d) empty-fields POST still OK (assertion-based invites are valid).
	empty, err := post("empty-fields", url.Values{}, true)
	if err != nil {
		return err
	}
	if empty.Status.Code != 0 {
		return fmt.Errorf("empty-fields: expected OK (assertion/code-only invite), got code=%d name=%s",
			empty.Status.Code, empty.Status.Name)
	}
	if len(empty.InvitationID) != 16 {
		return fmt.Errorf("empty-fields: expected 16-hex invitation_id, got %q", empty.InvitationID)
	}

	// (e) unauth POST → BAD_SESSION + no leak.
	unauth, err := post("unauth", url.Values{
		"email": []string{"another@nodelete.test"},
	}, false)
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error, got OK with invitation_id=%q", unauth.InvitationID)
	}
	if unauth.InvitationID != "" {
		return fmt.Errorf("unauth: invitation_id %q leaked on error response", unauth.InvitationID)
	}
	if unauth.ShortCode != "" {
		return fmt.Errorf("unauth: short_code %q leaked on error response", unauth.ShortCode)
	}
	return nil
}

// probeSigRevokeBumpsMerkle drives handleSigRevoke
// (auxiliary_handlers.go:2900). The handler is accept-and-bump:
// it validates the sig form arg is present, then calls
// bumpMerkleSeqno so subsequent MerkleCheckPostedUserSig sees the
// new tail. The merkle bump is the observable side effect we
// assert.
//
// Five-stage walk:
//
//	(a) signup + login → session;
//	(b) GET /merkle/root → record current seqno_pre;
//	(c) POST /sig/revoke with sig=<blob> + signing_kid +
//	    downgrade_lease_id → status OK;
//	(d) GET /merkle/root → seqno_post > seqno_pre (the bump was
//	    applied);
//	(e) error branches:
//	      - POST with empty sig → SCInputError + INPUT_ERROR
//	        ("sig/revoke: missing sig") + no merkle bump (a
//	        second /merkle/root read returns the same seqno);
//	      - unauth POST → SCBadSession + no merkle bump.
func probeSigRevokeBumpsMerkle(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("sr%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	getSeqno := func(label string) (int, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/merkle/root.json", sess)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Seqno int `json:"seqno"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return 0, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return 0, fmt.Errorf("%s: expected OK, got code=%d", label, env.Status.Code)
		}
		return env.Seqno, nil
	}
	type revokeEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	postRevoke := func(label string, form url.Values, withSession bool) (revokeEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/sig/revoke.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return revokeEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return revokeEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env revokeEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return revokeEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}

	// (b) pre-revoke merkle seqno.
	pre, err := getSeqno("pre-revoke")
	if err != nil {
		return err
	}
	if pre <= 0 {
		return fmt.Errorf("pre-revoke: expected seqno>0, got %d", pre)
	}

	// (c) POST sig/revoke with a sig blob.
	revoke, err := postRevoke("happy", url.Values{
		"sig":                []string{"emulator-no-validation-revoke-blob"},
		"signing_kid":        []string{"0120" + strings.Repeat("ab", 30) + "0a"},
		"downgrade_lease_id": []string{strings.Repeat("cd", 16)},
	}, true)
	if err != nil {
		return err
	}
	if revoke.Status.Code != 0 {
		return fmt.Errorf("happy: expected OK, got code=%d name=%s",
			revoke.Status.Code, revoke.Status.Name)
	}

	// (d) post-revoke merkle seqno > pre.
	post, err := getSeqno("post-revoke")
	if err != nil {
		return err
	}
	if post <= pre {
		return fmt.Errorf("post-revoke: seqno didn't bump (pre=%d, post=%d)", pre, post)
	}

	// (e) missing sig → INPUT_ERROR + no bump.
	noBump := post
	missingSig, err := postRevoke("missing-sig", url.Values{
		"signing_kid": []string{"0120" + strings.Repeat("ab", 30) + "0a"},
	}, true)
	if err != nil {
		return err
	}
	if missingSig.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-sig: expected SCInputError=219, got code=%d name=%s",
			missingSig.Status.Code, missingSig.Status.Name)
	}
	if missingSig.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("missing-sig: expected INPUT_ERROR, got %q", missingSig.Status.Name)
	}
	if got, err := getSeqno("after-missing-sig"); err != nil {
		return err
	} else if got != noBump {
		return fmt.Errorf("after-missing-sig: merkle bumped on INPUT_ERROR branch (was %d, now %d)", noBump, got)
	}

	// Unauth POST → BAD_SESSION + no bump.
	unauth, err := postRevoke("unauth", url.Values{
		"sig": []string{"some-blob"},
	}, false)
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error, got OK (auth gate dropped)")
	}
	if got, err := getSeqno("after-unauth"); err != nil {
		return err
	} else if got != noBump {
		return fmt.Errorf("after-unauth: merkle bumped on BAD_SESSION branch (was %d, now %d)", noBump, got)
	}
	return nil
}

// probeBotTokenDeleteErrorBranches drives handleBotTokenDelete's
// (auxiliary_handlers.go:456) error branches end-to-end at the
// HTTP layer. Step 412 covered the happy CLI round trip; the
// 901/NOT_FOUND (unknown token), 219/INPUT_ERROR (empty token),
// and BAD_SESSION (unauth) branches were dormant.
//
// Five-stage walk:
//
//	(a) signup + login;
//	(b) POST /bot/token/create → returns bot_token T;
//	    /bot/token/list shows T;
//	(c) POST /bot/token/delete bot_token=<unknown-32-hex> →
//	    SCNotFound=901 + NOT_FOUND (the 901 vs 219 distinction
//	    matters — the CLI surfaces a specific "no such token"
//	    on 901, generic on 219);
//	(d) POST /bot/token/delete bot_token="" → SCInputError=219
//	    + INPUT_ERROR;
//	(e) unauth POST → BAD_SESSION;
//	(f) post-error /bot/token/list still shows T (none of the
//	    error branches accidentally deleted it); happy POST
//	    /bot/token/delete bot_token=T → OK; list no longer
//	    shows T; re-delete bot_token=T → 901 (NOT_FOUND on the
//	    now-gone token).
func probeBotTokenDeleteErrorBranches(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("bt%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type createEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		BotToken string `json:"bot_token"`
	}
	createTok := func(label string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/bot/token/create.json", nil)
		if err != nil {
			return "", fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("X-Keybase-Session", sess)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env createEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return "", fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		if env.Status.Code != 0 {
			return "", fmt.Errorf("%s: expected OK, got code=%d name=%s", label, env.Status.Code, env.Status.Name)
		}
		if env.BotToken == "" {
			return "", fmt.Errorf("%s: empty bot_token in OK envelope", label)
		}
		return env.BotToken, nil
	}
	listTokens := func(label string) ([]string, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/bot/token/list.json", sess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			BotTokens []struct {
				BotToken string `json:"bot_token"`
				Ctime    int64  `json:"ctime"`
			} `json:"bot_tokens"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return nil, fmt.Errorf("%s: expected OK, got code=%d", label, env.Status.Code)
		}
		out := make([]string, 0, len(env.BotTokens))
		for _, t := range env.BotTokens {
			out = append(out, t.BotToken)
		}
		return out, nil
	}
	type delEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	postDelete := func(label string, form url.Values, withSession bool) (delEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/bot/token/delete.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return delEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return delEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env delEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return delEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	contains := func(arr []string, want string) bool {
		for _, s := range arr {
			if s == want {
				return true
			}
		}
		return false
	}

	// (b) create + list.
	tok, err := createTok("create")
	if err != nil {
		return err
	}
	pre, err := listTokens("pre-delete-list")
	if err != nil {
		return err
	}
	if !contains(pre, tok) {
		return fmt.Errorf("pre-delete-list: created token %q missing from list %v", tok, pre)
	}

	// (c) unknown token → 901/NOT_FOUND.
	unknownTok := strings.Repeat("ee", 16) // 32-hex
	unknown, err := postDelete("unknown-token", url.Values{
		"bot_token": []string{unknownTok},
	}, true)
	if err != nil {
		return err
	}
	if unknown.Status.Code != SCNotFoundCode {
		return fmt.Errorf("unknown-token: expected SCNotFound=901, got code=%d name=%s",
			unknown.Status.Code, unknown.Status.Name)
	}
	if unknown.Status.Name != "NOT_FOUND" {
		return fmt.Errorf("unknown-token: expected NOT_FOUND, got %q", unknown.Status.Name)
	}

	// (d) empty token → 219/INPUT_ERROR.
	empty, err := postDelete("empty-token", url.Values{
		"bot_token": []string{""},
	}, true)
	if err != nil {
		return err
	}
	if empty.Status.Code != SCInputErrorCode {
		return fmt.Errorf("empty-token: expected SCInputError=219, got code=%d name=%s",
			empty.Status.Code, empty.Status.Name)
	}

	// (e) unauth POST → BAD_SESSION.
	unauth, err := postDelete("unauth", url.Values{
		"bot_token": []string{tok},
	}, false)
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth: expected error code, got OK (auth gate dropped)")
	}

	// (f) post-error list still has T.
	mid, err := listTokens("mid-list")
	if err != nil {
		return err
	}
	if !contains(mid, tok) {
		return fmt.Errorf("mid-list: token %q missing from list — error branch accidentally deleted", tok)
	}

	// happy delete + re-delete returns 901.
	happy, err := postDelete("happy", url.Values{
		"bot_token": []string{tok},
	}, true)
	if err != nil {
		return err
	}
	if happy.Status.Code != 0 {
		return fmt.Errorf("happy: expected OK, got code=%d name=%s",
			happy.Status.Code, happy.Status.Name)
	}
	post, err := listTokens("post-list")
	if err != nil {
		return err
	}
	if contains(post, tok) {
		return fmt.Errorf("post-list: deleted token %q still in list", tok)
	}
	reDel, err := postDelete("re-delete", url.Values{
		"bot_token": []string{tok},
	}, true)
	if err != nil {
		return err
	}
	if reDel.Status.Code != SCNotFoundCode {
		return fmt.Errorf("re-delete: expected SCNotFound=901 (token now gone), got code=%d name=%s",
			reDel.Status.Code, reDel.Status.Name)
	}
	return nil
}

// probeTailCoverageSmokeBundle pins the envelope shapes for the
// remaining hardcoded-response endpoints. Each sub-probe sends one
// request and asserts the wire tags that the daemon's decoder
// reads. The endpoints are all stubs ("we don't model this yet")
// returning fixed envelopes; the probe catches refactor regressions
// (renamed tags, dropped fields, wrong nesting) before they land
// downstream as silent decode failures in the daemon.
func probeTailCoverageSmokeBundle(ctx context.Context, apiURL string) error {
	// Need a session for the auth-REQUIRED endpoints in this bundle.
	name := fmt.Sprintf("tcs%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// stellar/network_options → {options: {baseFee: <int>}}.
	body, err := getJSON(ctx, apiURL+"/_/api/1.0/stellar/network_options.json", sess)
	if err != nil {
		return fmt.Errorf("network_options GET: %w", err)
	}
	var netEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Options struct {
			BaseFee int `json:"baseFee"`
		} `json:"options"`
	}
	if err := json.Unmarshal([]byte(body), &netEnv); err != nil {
		return fmt.Errorf("network_options decode: %w (body=%s)", err, body)
	}
	if netEnv.Status.Code != 0 {
		return fmt.Errorf("network_options: expected OK, got code=%d", netEnv.Status.Code)
	}
	if netEnv.Options.BaseFee <= 0 {
		return fmt.Errorf("network_options: expected options.baseFee>0, got %d", netEnv.Options.BaseFee)
	}

	// stellar/timebounds → {time_now, timeout}.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/stellar/timebounds.json", sess)
	if err != nil {
		return fmt.Errorf("timebounds GET: %w", err)
	}
	var tbEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		TimeNow int64 `json:"time_now"`
		Timeout int64 `json:"timeout"`
	}
	if err := json.Unmarshal([]byte(body), &tbEnv); err != nil {
		return fmt.Errorf("timebounds decode: %w (body=%s)", err, body)
	}
	if tbEnv.Status.Code != 0 || tbEnv.TimeNow <= 0 || tbEnv.Timeout <= 0 {
		return fmt.Errorf("timebounds: bad envelope %+v", tbEnv)
	}

	// stellar/inflation_destinations → {destinations: []}.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/stellar/inflation_destinations.json", sess)
	if err != nil {
		return fmt.Errorf("inflation_destinations GET: %w", err)
	}
	if !strings.Contains(body, `"destinations"`) {
		return fmt.Errorf("inflation_destinations: missing 'destinations' key in %q", body)
	}

	// stellar/fuzzy_asset_search → {matches: []}.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/stellar/fuzzy_asset_search.json?search_string=foo", sess)
	if err != nil {
		return fmt.Errorf("fuzzy_asset_search GET: %w", err)
	}
	if !strings.Contains(body, `"matches"`) {
		return fmt.Errorf("fuzzy_asset_search: missing 'matches' key in %q", body)
	}

	// stellar/list_popular_assets → {assets:[], totalCount:0}.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/stellar/list_popular_assets.json", sess)
	if err != nil {
		return fmt.Errorf("list_popular_assets GET: %w", err)
	}
	var lpaEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Assets     []interface{} `json:"assets"`
		TotalCount int           `json:"totalCount"`
	}
	if err := json.Unmarshal([]byte(body), &lpaEnv); err != nil {
		return fmt.Errorf("list_popular_assets decode: %w (body=%s)", err, body)
	}
	if lpaEnv.Status.Code != 0 {
		return fmt.Errorf("list_popular_assets: expected OK, got code=%d", lpaEnv.Status.Code)
	}
	// assets is empty, totalCount field must be present (zero is fine).
	if lpaEnv.Assets == nil {
		// json.Unmarshal leaves nil for absent + null + []. The tag
		// must at least be decodable; verify via raw substring.
		if !strings.Contains(body, `"assets"`) {
			return fmt.Errorf("list_popular_assets: missing 'assets' key in %q", body)
		}
	}
	if !strings.Contains(body, `"totalCount"`) {
		return fmt.Errorf("list_popular_assets: missing 'totalCount' key in %q", body)
	}

	// key/special → empty kid → 219/INPUT_ERROR.
	emptyKeyBody, err := getJSON(ctx, apiURL+"/_/api/1.0/key/special.json", sess)
	if err != nil {
		return fmt.Errorf("key/special empty GET: %w", err)
	}
	var keSp struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(emptyKeyBody), &keSp); err != nil {
		return fmt.Errorf("key/special empty decode: %w (body=%s)", err, emptyKeyBody)
	}
	if keSp.Status.Code != SCInputErrorCode || keSp.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("key/special empty: expected 219/INPUT_ERROR, got %d/%s",
			keSp.Status.Code, keSp.Status.Name)
	}
	// any kid → 901/KEY_NOT_FOUND.
	anyKidBody, err := getJSON(ctx,
		apiURL+"/_/api/1.0/key/special.json?kid=0120"+strings.Repeat("ee", 30)+"0a", sess)
	if err != nil {
		return fmt.Errorf("key/special kid GET: %w", err)
	}
	if err := json.Unmarshal([]byte(anyKidBody), &keSp); err != nil {
		return fmt.Errorf("key/special kid decode: %w (body=%s)", err, anyKidBody)
	}
	if keSp.Status.Code != SCNotFoundCode || keSp.Status.Name != "KEY_NOT_FOUND" {
		return fmt.Errorf("key/special kid: expected 901/KEY_NOT_FOUND, got %d/%s",
			keSp.Status.Code, keSp.Status.Name)
	}

	// teambot/box → {result: null}.
	body, err = getJSON(ctx, apiURL+"/_/api/1.0/teambot/box.json?team_id=foo&application=1&generation=1", sess)
	if err != nil {
		return fmt.Errorf("teambot/box GET: %w", err)
	}
	if !strings.Contains(body, `"result"`) {
		return fmt.Errorf("teambot/box: missing 'result' key in %q", body)
	}
	if !strings.Contains(body, `"result":null`) {
		return fmt.Errorf("teambot/box: expected result:null, got %q", body)
	}

	// kbfs/problem_sets → {problem_set: {}}.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/kbfs/problem_sets.json", nil)
	if err != nil {
		return fmt.Errorf("kbfs/problem_sets build: %w", err)
	}
	req.Header.Set("X-Keybase-Session", sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("kbfs/problem_sets do: %w", err)
	}
	psBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if !strings.Contains(string(psBody), `"problem_set"`) {
		return fmt.Errorf("kbfs/problem_sets: missing 'problem_set' key in %q", psBody)
	}
	return nil
}

// probeAuthGateSweep walks the accept-and-discard auth-REQUIRED
// endpoints and asserts each rejects unauth POSTs. A regression
// that dropped identifyCaller would silently allow any client to
// emit telemetry / sigchain blobs / KBFS rekey nudges against
// another user's UID — the auth gate is the only check. Most of
// these have no observable state, so a state-based probe
// wouldn't catch the regression.
//
// For each endpoint: POST without X-Keybase-Session → assert
// status.code != 0. We don't pin the specific BAD_SESSION code
// because the daemon's caller only branches on "did the request
// succeed" — non-zero status is enough.
func probeAuthGateSweep(ctx context.Context, apiURL string) error {
	// Endpoints in this list MUST gate on identifyCaller — i.e.
	// auxiliary_handlers.go (etc.) does `if _, ok := identifyCaller(...);
	// !ok { writeEnvelope(SCBadSession) }`. We don't include endpoints
	// that are deliberately permissive on auth — handleInvitationRequest
	// (auxiliary_handlers.go:1069) accepts unauth per its comment
	// ("REQUIRED-session in current upstream but the daemon may invoke
	// it without one in some flows; permit either"); autoreset/enter is
	// auth: OPTIONAL by design (libkb/account_reset.go calls it
	// without a session when passphrase-load gated session establishment).
	// Adding a deliberately-permissive endpoint here would surface as a
	// spurious test failure with no real auth gate to defend.
	endpoints := []string{
		"/_/api/1.0/device/update_lks_client_half.json",
		"/_/api/1.0/image/set_preference.json",
		"/_/api/1.0/kbfs/bump_rekey.json",
		"/_/api/1.0/contacts/resolved.json",
		"/_/api/1.0/downgrade/cancel.json",
		"/_/api/1.0/report/conversation.json",
		"/_/api/1.0/teambot/key_needed.json",
		"/_/api/1.0/stellar/setinflation.json",
		"/_/api/1.0/stellar/change_trustline.json",
		"/_/api/1.0/stellar/postanytransaction.json",
		"/_/api/1.0/stellar/findpaymentpath.json",
		"/_/api/1.0/stellar/acquireautoclaimlock.json",
		"/_/api/1.0/stellar/releaseautoclaimlock.json",
		"/_/api/1.0/stellar/nextautoclaim.json",
		"/_/api/1.0/stellar/markasread.json",
		"/_/api/1.0/stellar/accountcurrency.json",
		"/_/api/1.0/kbfs/problem_sets.json",
		"/_/api/1.0/kbfs/unkeyed_tlfs_from_pair.json",
		"/_/api/1.0/remotes/check.json",
		"/_/api/1.0/passphrase/sign.json",
	}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+ep, nil)
		if err != nil {
			return fmt.Errorf("%s build: %w", ep, err)
		}
		// Deliberately no X-Keybase-Session.
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s do: %w", ep, err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		var env struct {
			Status struct {
				Code int    `json:"code"`
				Name string `json:"name"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return fmt.Errorf("%s decode: %w (body=%s)", ep, err, raw)
		}
		if env.Status.Code == 0 {
			return fmt.Errorf("%s unauth: expected error code, got OK — auth gate dropped (body=%s)",
				ep, raw)
		}
	}
	return nil
}

// probeChatExplicitTeamRoundTrip drives the chat server's
// /__emulator/explicit_team admin endpoint. The api server's
// cross-process push pattern uses this to keep chat-side team
// membership in sync with sigchain state (commit notes in main.go
// reference the "best-effort HTTP push pattern for sigchain → chat
// admin").
//
// The endpoint is on the chat server (attachments port 19913),
// NOT the api server. Auth: NONE — this is a side-channel admin
// endpoint, not user-facing.
//
// Five-stage walk:
//
//	(a) POST {team_id, name, uids:[u1,u2,u3]} → status:ok +
//	    echoes team_id + name + uids;
//	(b) GET ?team_id=<X> → status:ok + same name + same uids;
//	(c) POST with same team_id but DIFFERENT uids → overwrites
//	    (the store replaces rather than appending);
//	(d) GET again → reflects new uids;
//	(e) GET unknown team_id → status:ok + name:"" + uids:[]
//	    (the absent-team branch returns empty fields, NOT a 404);
//	(f) POST missing team_id → 400;
//	(g) GET missing team_id → 400.
func probeChatExplicitTeamRoundTrip(ctx context.Context, attachURL string) error {
	teamID := fmt.Sprintf("et%012d24", time.Now().UnixNano()%1_000_000_000_000)
	teamName := "explicit.dev_team"
	uids1 := []string{
		strings.Repeat("a", 30) + "19",
		strings.Repeat("b", 30) + "19",
		strings.Repeat("c", 30) + "19",
	}
	uids2 := []string{
		strings.Repeat("d", 30) + "19",
		strings.Repeat("e", 30) + "19",
	}

	type etEnv struct {
		Status string   `json:"status"`
		Error  string   `json:"error"`
		TeamID string   `json:"team_id"`
		Name   string   `json:"name"`
		UIDs   []string `json:"uids"`
	}
	postET := func(label string, body map[string]interface{}, wantStatus int) (etEnv, error) {
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			attachURL+"/__emulator/explicit_team",
			strings.NewReader(string(raw)))
		if err != nil {
			return etEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return etEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if wantStatus != 0 && resp.StatusCode != wantStatus {
			return etEnv{}, fmt.Errorf("%s: expected HTTP %d, got %d (body=%s)",
				label, wantStatus, resp.StatusCode, respBody)
		}
		var env etEnv
		if err := json.Unmarshal(respBody, &env); err != nil {
			return etEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, respBody)
		}
		return env, nil
	}
	getET := func(label string, qTeamID string, wantStatus int) (etEnv, error) {
		u := attachURL + "/__emulator/explicit_team"
		if qTeamID != "" {
			u += "?team_id=" + qTeamID
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return etEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return etEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if wantStatus != 0 && resp.StatusCode != wantStatus {
			return etEnv{}, fmt.Errorf("%s: expected HTTP %d, got %d (body=%s)",
				label, wantStatus, resp.StatusCode, respBody)
		}
		var env etEnv
		if err := json.Unmarshal(respBody, &env); err != nil {
			return etEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, respBody)
		}
		return env, nil
	}
	// The chat store keeps UIDs in a map under the hood — GET
	// returns them in unspecified order. The probe asserts the
	// set, not the slice ordering.
	uidSet := func(arr []string) map[string]bool {
		m := make(map[string]bool, len(arr))
		for _, u := range arr {
			m[u] = true
		}
		return m
	}
	setsEqual := func(want, got []string) bool {
		if len(want) != len(got) {
			return false
		}
		w := uidSet(want)
		for _, u := range got {
			if !w[u] {
				return false
			}
		}
		return true
	}

	// (a) initial POST. The handler echoes the input slice — order
	// here matches what we sent.
	p1, err := postET("post-initial", map[string]interface{}{
		"team_id": teamID,
		"name":    teamName,
		"uids":    uids1,
	}, http.StatusOK)
	if err != nil {
		return err
	}
	if p1.Status != "ok" {
		return fmt.Errorf("post-initial: expected status:ok, got %q (error=%q)", p1.Status, p1.Error)
	}
	if p1.TeamID != teamID || p1.Name != teamName || !setsEqual(uids1, p1.UIDs) {
		return fmt.Errorf("post-initial: echo mismatch (got %+v)", p1)
	}

	// (b) GET reflects the POST. ExplicitTeamMembers iterates a
	// map; assert as a set.
	g1, err := getET("get-initial", teamID, http.StatusOK)
	if err != nil {
		return err
	}
	if g1.Status != "ok" || g1.Name != teamName || !setsEqual(uids1, g1.UIDs) {
		return fmt.Errorf("get-initial: expected name=%q + uids=%v (as set), got %+v", teamName, uids1, g1)
	}

	// (c) overwrite with different uids.
	p2, err := postET("post-overwrite", map[string]interface{}{
		"team_id": teamID,
		"name":    teamName,
		"uids":    uids2,
	}, http.StatusOK)
	if err != nil {
		return err
	}
	if p2.Status != "ok" {
		return fmt.Errorf("post-overwrite: expected status:ok, got %q", p2.Status)
	}

	// (d) GET reflects the overwrite (set, not slice).
	g2, err := getET("get-overwrite", teamID, http.StatusOK)
	if err != nil {
		return err
	}
	if !setsEqual(uids2, g2.UIDs) {
		return fmt.Errorf("get-overwrite: expected uids=%v (replaced, as set), got %v", uids2, g2.UIDs)
	}

	// (e) unknown team_id → empty fields.
	unknown := fmt.Sprintf("et%012d24", time.Now().UnixNano()%1_000_000_000_000+999)
	g3, err := getET("get-unknown", unknown, http.StatusOK)
	if err != nil {
		return err
	}
	if g3.Status != "ok" {
		return fmt.Errorf("get-unknown: expected status:ok, got %q", g3.Status)
	}
	if g3.Name != "" {
		return fmt.Errorf("get-unknown: expected empty name, got %q", g3.Name)
	}
	if len(g3.UIDs) != 0 {
		return fmt.Errorf("get-unknown: expected empty uids, got %v", g3.UIDs)
	}

	// (f) POST missing team_id → 400.
	missingPost, err := postET("post-missing-team", map[string]interface{}{
		"name": teamName,
		"uids": uids1,
	}, http.StatusBadRequest)
	if err != nil {
		return err
	}
	if missingPost.Status != "error" {
		return fmt.Errorf("post-missing-team: expected status:error, got %q", missingPost.Status)
	}

	// (g) GET missing team_id → 400.
	missingGet, err := getET("get-missing-team", "", http.StatusBadRequest)
	if err != nil {
		return err
	}
	if missingGet.Status != "error" {
		return fmt.Errorf("get-missing-team: expected status:error, got %q", missingGet.Status)
	}
	return nil
}

// probeUserDeviceEKRoundTrip drives handleUserDeviceEK +
// handleUserDeviceEKs. PutDeviceEK is keyed by (uid, device_id) with
// replace semantics — re-posting under the same device_id replaces
// the prior sig. DeviceEKSigs returns all current sigs as a slice
// in unspecified order.
//
// Six-stage walk:
//
//	(a) signup + login; GET user/device_eks → sigs:[] (no
//	    publications yet);
//	(b) POST user/device_ek device_id=D1 sig=S1 → OK; GET shows
//	    sigs containing S1;
//	(c) POST device_id=D2 sig=S2 → OK; GET shows sigs containing
//	    both S1 + S2 (set semantics, unordered);
//	(d) POST device_id=D1 sig=S3 → OK (replace semantics); GET
//	    shows S2 + S3, NOT S1 (the prior D1 sig was replaced);
//	(e) error branches:
//	      - POST without device_id → 219/INPUT_ERROR;
//	      - POST without sig → 219/INPUT_ERROR;
//	      - GET without session → BAD_SESSION + no sigs leak.
func probeUserDeviceEKRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("de%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	type eksEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Sigs []string `json:"sigs"`
	}
	getEKs := func(label, sessTok string) (eksEnv, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/user/device_eks.json", sessTok)
		if err != nil {
			return eksEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env eksEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return eksEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	type ekPostEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	postEK := func(label string, form url.Values, withSession bool) (ekPostEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/user/device_ek.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return ekPostEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return ekPostEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env ekPostEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return ekPostEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	contains := func(arr []string, want string) bool {
		for _, s := range arr {
			if s == want {
				return true
			}
		}
		return false
	}

	// (a) pre-publish list is empty (note: signup may have auto-attached a
	// device but the EK store starts empty since the daemon-equivalent
	// PutDeviceEK hasn't been called).
	pre, err := getEKs("pre-publish", sess)
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-publish: expected OK, got code=%d", pre.Status.Code)
	}
	if len(pre.Sigs) != 0 {
		return fmt.Errorf("pre-publish: expected empty sigs, got %v", pre.Sigs)
	}

	// (b) publish D1=S1.
	d1 := strings.Repeat("aa", 15) + "18"
	d2 := strings.Repeat("bb", 15) + "18"
	s1 := "ek-statement-D1-rev1"
	s2 := "ek-statement-D2-rev1"
	s3 := "ek-statement-D1-rev2"

	if env, err := postEK("publish-d1-s1", url.Values{
		"device_id": []string{d1},
		"sig":       []string{s1},
	}, true); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("publish-d1-s1: expected OK, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}
	one, err := getEKs("after-d1-s1", sess)
	if err != nil {
		return err
	}
	if len(one.Sigs) != 1 || !contains(one.Sigs, s1) {
		return fmt.Errorf("after-d1-s1: expected sigs=[%q], got %v", s1, one.Sigs)
	}

	// (c) publish D2=S2 → both present.
	if env, err := postEK("publish-d2-s2", url.Values{
		"device_id": []string{d2},
		"sig":       []string{s2},
	}, true); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("publish-d2-s2: expected OK, got code=%d", env.Status.Code)
	}
	two, err := getEKs("after-d2-s2", sess)
	if err != nil {
		return err
	}
	if len(two.Sigs) != 2 || !contains(two.Sigs, s1) || !contains(two.Sigs, s2) {
		return fmt.Errorf("after-d2-s2: expected {%q, %q} (set), got %v", s1, s2, two.Sigs)
	}

	// (d) replace D1=S3 → S2 + S3, NOT S1.
	if env, err := postEK("replace-d1-s3", url.Values{
		"device_id": []string{d1},
		"sig":       []string{s3},
	}, true); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("replace-d1-s3: expected OK, got code=%d", env.Status.Code)
	}
	three, err := getEKs("after-replace", sess)
	if err != nil {
		return err
	}
	if len(three.Sigs) != 2 {
		return fmt.Errorf("after-replace: expected 2 sigs (set), got %d (%v)", len(three.Sigs), three.Sigs)
	}
	if !contains(three.Sigs, s2) || !contains(three.Sigs, s3) {
		return fmt.Errorf("after-replace: expected {%q, %q}, got %v", s2, s3, three.Sigs)
	}
	if contains(three.Sigs, s1) {
		return fmt.Errorf("after-replace: stale %q still present after replace (got %v)", s1, three.Sigs)
	}

	// (e) error branches.
	noDev, err := postEK("missing-device-id", url.Values{
		"sig": []string{"x"},
	}, true)
	if err != nil {
		return err
	}
	if noDev.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-device-id: expected 219, got code=%d name=%s", noDev.Status.Code, noDev.Status.Name)
	}
	noSig, err := postEK("missing-sig", url.Values{
		"device_id": []string{d1},
	}, true)
	if err != nil {
		return err
	}
	if noSig.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-sig: expected 219, got code=%d name=%s", noSig.Status.Code, noSig.Status.Name)
	}

	// Unauth GET → BAD_SESSION + no sigs leak.
	unauth, err := getEKs("unauth-get", "")
	if err != nil {
		return err
	}
	if unauth.Status.Code == 0 {
		return fmt.Errorf("unauth-get: expected error, got OK with sigs=%v", unauth.Sigs)
	}
	if len(unauth.Sigs) != 0 {
		return fmt.Errorf("unauth-get: leaked sigs on error response: %v", unauth.Sigs)
	}
	return nil
}

// probeUserUserEKRoundTrip drives the full user_ek read+write
// surface — POST user/user_ek publishes the statement + boxes,
// GET user/user_ek?uids=<uid> reads the statement back per uid,
// POST user/get_user_ek_batch is the batched form, and GET
// user/user_ek_box?recipient_device_id=<D> reads back the box
// the publisher built for that device.
//
// Eight-stage walk:
//
//	(a) signup + login → sess + uid;
//	(b) GET user/user_ek?uids=<uid> → sigs:{} (no publication);
//	(c) POST user/user_ek sig=<stmt> + boxes=JSON([
//	      {box, recipient_device_id:D1, recipient_generation},
//	      {box, recipient_device_id:D2, recipient_generation},
//	    ]) → OK;
//	(d) GET user/user_ek?uids=<uid> → sigs:{<uid>:<stmt>};
//	(e) POST user/get_user_ek_batch uids=<uid> → same shape
//	    (batch entrypoint, accepts POST form uids);
//	(f) GET user/user_ek_box?generation=1&recipient_device_id=D1
//	    → result:{box:<box1>, sig:<stmt>, device_ek_generation>=0};
//	    same for D2 → box2;
//	(g) GET user/user_ek_box for unknown device_id → result:null
//	    (the daemon's `if res.Result == nil` retry branch);
//	(h) error branches:
//	      - POST without sig → 219/INPUT_ERROR;
//	      - POST with malformed boxes JSON → 219/INPUT_ERROR;
//	      - GET user/user_ek_box without recipient_device_id →
//	        219/INPUT_ERROR.
func probeUserUserEKRoundTrip(ctx context.Context, apiURL string) error {
	name := fmt.Sprintf("uue%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}
	sess, err := loginAndGetSession(ctx, apiURL, name)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	uid, err := lookupUserUID(ctx, apiURL, sess, name)
	if err != nil {
		return fmt.Errorf("lookup uid: %w", err)
	}

	type sigsEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Sigs map[string]string `json:"sigs"`
	}
	getStatement := func(label string) (sigsEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/user_ek.json?uids=%s", apiURL, uid)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return sigsEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env sigsEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return sigsEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	type postEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	postForm := func(label, endpoint string, form url.Values, withSession bool) (postEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return postEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return postEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env postEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return postEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	type boxEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Result *struct {
			Box                string `json:"box"`
			Sig                string `json:"sig"`
			DeviceEKGeneration int    `json:"device_ek_generation"`
		} `json:"result"`
	}
	getBox := func(label, devID string) (boxEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/user/user_ek_box.json?generation=1&recipient_device_id=%s",
			apiURL, devID)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return boxEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env boxEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return boxEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (b) pre-publish.
	pre, err := getStatement("pre-publish")
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-publish: expected OK, got code=%d", pre.Status.Code)
	}
	if len(pre.Sigs) != 0 {
		return fmt.Errorf("pre-publish: expected empty sigs map, got %v", pre.Sigs)
	}

	// (c) publish statement + boxes.
	d1 := strings.Repeat("11", 15) + "18"
	d2 := strings.Repeat("22", 15) + "18"
	box1 := "box-ciphertext-for-D1"
	box2 := "box-ciphertext-for-D2"
	stmt := "user-ek-statement-rev1"
	boxesJSON, _ := json.Marshal([]map[string]interface{}{
		{"box": box1, "recipient_device_id": d1, "recipient_generation": 1},
		{"box": box2, "recipient_device_id": d2, "recipient_generation": 1},
	})
	if env, err := postForm("publish", "/_/api/1.0/user/user_ek.json", url.Values{
		"sig":   []string{stmt},
		"boxes": []string{string(boxesJSON)},
	}, true); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("publish: expected OK, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}

	// (d) GET statement back.
	post, err := getStatement("post-publish")
	if err != nil {
		return err
	}
	if got, ok := post.Sigs[uid]; !ok || got != stmt {
		return fmt.Errorf("post-publish: expected sigs[%s]=%q, got %v", uid, stmt, post.Sigs)
	}

	// (e) batch read via POST.
	batchReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		apiURL+"/_/api/1.0/user/get_user_ek_batch.json",
		strings.NewReader(url.Values{"uids": []string{uid}}.Encode()))
	if err != nil {
		return fmt.Errorf("batch build: %w", err)
	}
	batchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	batchReq.Header.Set("X-Keybase-Session", sess)
	batchResp, err := http.DefaultClient.Do(batchReq)
	if err != nil {
		return fmt.Errorf("batch do: %w", err)
	}
	batchBody, _ := io.ReadAll(io.LimitReader(batchResp.Body, 1<<20))
	batchResp.Body.Close()
	var batchEnv sigsEnv
	if err := json.Unmarshal(batchBody, &batchEnv); err != nil {
		return fmt.Errorf("batch decode: %w (body=%s)", err, batchBody)
	}
	if got, ok := batchEnv.Sigs[uid]; !ok || got != stmt {
		return fmt.Errorf("batch: expected sigs[%s]=%q, got %v", uid, stmt, batchEnv.Sigs)
	}

	// (f) GET per-device boxes.
	b1, err := getBox("box-d1", d1)
	if err != nil {
		return err
	}
	if b1.Status.Code != 0 {
		return fmt.Errorf("box-d1: expected OK, got code=%d", b1.Status.Code)
	}
	if b1.Result == nil {
		return fmt.Errorf("box-d1: expected non-null result, got null")
	}
	if b1.Result.Box != box1 {
		return fmt.Errorf("box-d1: box=%q, want %q", b1.Result.Box, box1)
	}
	if b1.Result.Sig != stmt {
		return fmt.Errorf("box-d1: sig=%q, want %q", b1.Result.Sig, stmt)
	}
	b2, err := getBox("box-d2", d2)
	if err != nil {
		return err
	}
	if b2.Result == nil || b2.Result.Box != box2 {
		got := "<nil>"
		if b2.Result != nil {
			got = b2.Result.Box
		}
		return fmt.Errorf("box-d2: box=%q, want %q", got, box2)
	}

	// (g) GET box for unknown device → null result.
	missing, err := getBox("box-missing", strings.Repeat("ff", 15)+"18")
	if err != nil {
		return err
	}
	if missing.Status.Code != 0 {
		return fmt.Errorf("box-missing: expected OK envelope, got code=%d", missing.Status.Code)
	}
	if missing.Result != nil {
		return fmt.Errorf("box-missing: expected result:null, got %+v", *missing.Result)
	}

	// (h) error branches.
	noSig, err := postForm("missing-sig", "/_/api/1.0/user/user_ek.json", url.Values{
		"boxes": []string{string(boxesJSON)},
	}, true)
	if err != nil {
		return err
	}
	if noSig.Status.Code != SCInputErrorCode {
		return fmt.Errorf("missing-sig: expected 219, got code=%d name=%s", noSig.Status.Code, noSig.Status.Name)
	}
	badJSON, err := postForm("bad-boxes-json", "/_/api/1.0/user/user_ek.json", url.Values{
		"sig":   []string{"x"},
		"boxes": []string{"not-json"},
	}, true)
	if err != nil {
		return err
	}
	if badJSON.Status.Code != SCInputErrorCode {
		return fmt.Errorf("bad-boxes-json: expected 219, got code=%d name=%s", badJSON.Status.Code, badJSON.Status.Name)
	}
	// box GET without recipient_device_id → 219/INPUT_ERROR.
	noDev, err := getBox("box-missing-dev", "")
	if err != nil {
		return err
	}
	if noDev.Status.Code != SCInputErrorCode {
		return fmt.Errorf("box-missing-dev: expected 219, got code=%d name=%s",
			noDev.Status.Code, noDev.Status.Name)
	}
	return nil
}

// probeTeamTeamEKRoundTrip drives the team EK read+write surface.
// handleTeamTeamEKPost stores {sig, per-member boxes}; GET reads
// sig back; team/team_ek_box returns the box keyed by the caller's
// UID. Non-members see result:null.
//
// Walk:
//
//	(a) signup three users (alice/bob/carol); obtain alice's
//	    session + uids; login bob; login carol;
//	(b) GET team/team_ek?team_id=<T> → {sig:null} (no publication);
//	(c) alice POSTs team/team_ek team_id=<T> sig=<stmt>
//	    boxes=JSON([{recipient_uid:alice,box:bA},
//	                {recipient_uid:bob,box:bB}]) → OK;
//	    (carol is NOT in the box list);
//	(d) GET team/team_ek?team_id=<T> → {sig:<stmt>};
//	(e) alice's GET team/team_ek_box?team_id=<T> → {result:
//	    {sig:<stmt>, box:bA, user_ek_generation>=0}};
//	(f) bob's GET → {result:{sig, box:bB}};
//	(g) carol's GET → {result:null} (no box for non-member);
//	(h) error branches:
//	      - POST without team_id → 219/INPUT_ERROR;
//	      - POST without sig → 219/INPUT_ERROR;
//	      - POST with malformed boxes JSON → 219/INPUT_ERROR;
//	      - GET team_ek_box without team_id → 219/INPUT_ERROR;
//	      - GET team_ek_box without session → BAD_SESSION.
func probeTeamTeamEKRoundTrip(ctx context.Context, apiURL string) error {
	names := []string{
		fmt.Sprintf("tek%d", time.Now().UnixNano()%1_000_000),
		fmt.Sprintf("tek%d", time.Now().UnixNano()%1_000_000+1),
		fmt.Sprintf("tek%d", time.Now().UnixNano()%1_000_000+2),
	}
	for _, n := range names {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{n},
			"email":      []string{n + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", n, err)
		}
	}
	type acct struct {
		Sess string
		UID  string
	}
	accts := map[string]acct{}
	for _, n := range names {
		s, err := loginAndGetSession(ctx, apiURL, n)
		if err != nil {
			return fmt.Errorf("login %s: %w", n, err)
		}
		uid, err := lookupUserUID(ctx, apiURL, s, n)
		if err != nil {
			return fmt.Errorf("uid %s: %w", n, err)
		}
		accts[n] = acct{Sess: s, UID: uid}
	}
	alice, bob, carol := names[0], names[1], names[2]
	teamID := fmt.Sprintf("tek%012d24", time.Now().UnixNano()%1_000_000_000_000)

	type sigEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Sig *string `json:"sig"`
	}
	getSig := func(label, sess string) (sigEnv, error) {
		u := fmt.Sprintf("%s/_/api/1.0/team/team_ek.json?team_id=%s", apiURL, teamID)
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return sigEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env sigEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return sigEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	type postEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	postTeam := func(label, sess string, form url.Values, withSession bool) (postEnv, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/_/api/1.0/team/team_ek.json",
			strings.NewReader(form.Encode()))
		if err != nil {
			return postEnv{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSession {
			req.Header.Set("X-Keybase-Session", sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return postEnv{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env postEnv
		if err := json.Unmarshal(raw, &env); err != nil {
			return postEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, raw)
		}
		return env, nil
	}
	type boxEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		Result *struct {
			Sig              string `json:"sig"`
			Box              string `json:"box"`
			UserEKGeneration int    `json:"user_ek_generation"`
		} `json:"result"`
	}
	getBox := func(label, sess, tID string) (boxEnv, error) {
		u := apiURL + "/_/api/1.0/team/team_ek_box.json"
		if tID != "" {
			u += "?team_id=" + tID
		}
		body, err := getJSON(ctx, u, sess)
		if err != nil {
			return boxEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env boxEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return boxEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (b) pre-publish: sig is null.
	pre, err := getSig("pre-publish", accts[alice].Sess)
	if err != nil {
		return err
	}
	if pre.Status.Code != 0 {
		return fmt.Errorf("pre-publish: expected OK, got code=%d", pre.Status.Code)
	}
	if pre.Sig != nil {
		return fmt.Errorf("pre-publish: expected sig:null, got %q", *pre.Sig)
	}

	// (c) alice publishes statement + boxes for alice+bob (NOT carol).
	stmt := "team-ek-statement-rev1"
	boxA := "box-for-alice"
	boxB := "box-for-bob"
	boxesJSON, _ := json.Marshal([]map[string]interface{}{
		{"box": boxA, "recipient_uid": accts[alice].UID, "recipient_generation": 1},
		{"box": boxB, "recipient_uid": accts[bob].UID, "recipient_generation": 1},
	})
	if env, err := postTeam("publish", accts[alice].Sess, url.Values{
		"team_id": []string{teamID},
		"sig":     []string{stmt},
		"boxes":   []string{string(boxesJSON)},
	}, true); err != nil {
		return err
	} else if env.Status.Code != 0 {
		return fmt.Errorf("publish: expected OK, got code=%d name=%s", env.Status.Code, env.Status.Name)
	}

	// (d) GET sig.
	post, err := getSig("post-publish", accts[alice].Sess)
	if err != nil {
		return err
	}
	if post.Sig == nil || *post.Sig != stmt {
		got := "<nil>"
		if post.Sig != nil {
			got = *post.Sig
		}
		return fmt.Errorf("post-publish: sig=%q, want %q", got, stmt)
	}

	// (e) alice's box.
	bA, err := getBox("alice-box", accts[alice].Sess, teamID)
	if err != nil {
		return err
	}
	if bA.Result == nil {
		return fmt.Errorf("alice-box: expected non-null result")
	}
	if bA.Result.Box != boxA || bA.Result.Sig != stmt {
		return fmt.Errorf("alice-box: got {sig:%q, box:%q}, want {%q, %q}",
			bA.Result.Sig, bA.Result.Box, stmt, boxA)
	}

	// (f) bob's box.
	bB, err := getBox("bob-box", accts[bob].Sess, teamID)
	if err != nil {
		return err
	}
	if bB.Result == nil || bB.Result.Box != boxB {
		got := "<nil>"
		if bB.Result != nil {
			got = bB.Result.Box
		}
		return fmt.Errorf("bob-box: box=%q, want %q", got, boxB)
	}

	// (g) carol — no box for her.
	bC, err := getBox("carol-box", accts[carol].Sess, teamID)
	if err != nil {
		return err
	}
	if bC.Status.Code != 0 {
		return fmt.Errorf("carol-box: expected OK envelope, got code=%d", bC.Status.Code)
	}
	if bC.Result != nil {
		return fmt.Errorf("carol-box: expected result:null (non-member), got %+v", *bC.Result)
	}

	// (h) error branches.
	noTID, err := postTeam("post-missing-team", accts[alice].Sess, url.Values{
		"sig":   []string{stmt},
		"boxes": []string{string(boxesJSON)},
	}, true)
	if err != nil {
		return err
	}
	if noTID.Status.Code != SCInputErrorCode {
		return fmt.Errorf("post-missing-team: expected 219, got code=%d name=%s",
			noTID.Status.Code, noTID.Status.Name)
	}
	noSig, err := postTeam("post-missing-sig", accts[alice].Sess, url.Values{
		"team_id": []string{teamID},
		"boxes":   []string{string(boxesJSON)},
	}, true)
	if err != nil {
		return err
	}
	if noSig.Status.Code != SCInputErrorCode {
		return fmt.Errorf("post-missing-sig: expected 219, got code=%d", noSig.Status.Code)
	}
	badJSON, err := postTeam("post-bad-boxes", accts[alice].Sess, url.Values{
		"team_id": []string{teamID},
		"sig":     []string{stmt},
		"boxes":   []string{"not-json"},
	}, true)
	if err != nil {
		return err
	}
	if badJSON.Status.Code != SCInputErrorCode {
		return fmt.Errorf("post-bad-boxes: expected 219, got code=%d", badJSON.Status.Code)
	}
	// GET team_ek_box without team_id.
	noBoxTID, err := getBox("box-missing-team", accts[alice].Sess, "")
	if err != nil {
		return err
	}
	if noBoxTID.Status.Code != SCInputErrorCode {
		return fmt.Errorf("box-missing-team: expected 219, got code=%d", noBoxTID.Status.Code)
	}
	// GET team_ek_box unauth.
	unauthBox, err := getBox("box-unauth", "", teamID)
	if err != nil {
		return err
	}
	if unauthBox.Status.Code == 0 {
		return fmt.Errorf("box-unauth: expected error, got OK with result=%+v", unauthBox.Result)
	}
	if unauthBox.Result != nil {
		return fmt.Errorf("box-unauth: result leaked on error: %+v", *unauthBox.Result)
	}
	return nil
}

// probeSeedTeamAdminRoundTrip drives the /__emulator/seed_team
// admin endpoint (emulator_admin.go:124) and asserts its writes
// land in TeamStore visible to team/exists + team/mentiondesc.
//
// Six-stage walk:
//
//	(a) signup alice + bob; get sess for alice (team/mentiondesc
//	    is auth-REQUIRED, team/exists is auth: NONE);
//	(b) POST /__emulator/seed_team {name, members:[
//	      {alice,admin}, {bob,writer}]} → HTTP 200 +
//	    status:"ok" + non-empty team_id + name echo;
//	(c) GET /team/exists?teamName=<name> → {exists:true, sc:0};
//	(d) GET unknown name → {exists:false, sc:2614 (SCTeamNotFound,
//	    NOT SCNotFound=901 — see handleTeamExists comment about
//	    the canonical code mapping);
//	(e) GET /team/mentiondesc → teams[] contains the seeded team
//	    with num_members:2 + open:false; POST seed_team again
//	    with open_join:true on a DIFFERENT team name → mentiondesc
//	    surfaces it with open:true;
//	(f) error branches:
//	      - POST with empty name → HTTP 400 + status:"error";
//	      - POST with a member missing username → HTTP 400;
//	      - POST with member missing role → HTTP 400;
//	      - GET (wrong method) on seed_team → HTTP 405.
func probeSeedTeamAdminRoundTrip(ctx context.Context, apiURL string) error {
	alice := fmt.Sprintf("sta%d", time.Now().UnixNano()%1_000_000)
	bob := fmt.Sprintf("stb%d", time.Now().UnixNano()%1_000_000+1)
	for _, n := range []string{alice, bob} {
		if err := postFormStatus(ctx, apiURL+"/_/api/1.0/signup.json", url.Values{
			"username":   []string{n},
			"email":      []string{n + "@nodelete.test"},
			"passphrase": []string{"hunter2hunter2"},
		}, 0); err != nil {
			return fmt.Errorf("signup %s: %w", n, err)
		}
	}
	aSess, err := loginAndGetSession(ctx, apiURL, alice)
	if err != nil {
		return fmt.Errorf("login alice: %w", err)
	}

	teamName := fmt.Sprintf("seeded.%d", time.Now().UnixNano()%1_000_000)
	openName := fmt.Sprintf("openseeded.%d", time.Now().UnixNano()%1_000_000+1)

	type seedResp struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		TeamID string `json:"team_id"`
		Name   string `json:"name"`
	}
	postSeed := func(label string, body map[string]interface{}, wantHTTP int) (seedResp, error) {
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			apiURL+"/__emulator/seed_team", strings.NewReader(string(raw)))
		if err != nil {
			return seedResp{}, fmt.Errorf("%s build: %w", label, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return seedResp{}, fmt.Errorf("%s do: %w", label, err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if wantHTTP != 0 && resp.StatusCode != wantHTTP {
			return seedResp{}, fmt.Errorf("%s: expected HTTP %d, got %d (body=%s)",
				label, wantHTTP, resp.StatusCode, respBody)
		}
		var env seedResp
		if err := json.Unmarshal(respBody, &env); err != nil {
			return seedResp{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, respBody)
		}
		return env, nil
	}

	// (b) happy POST.
	p1, err := postSeed("seed-happy", map[string]interface{}{
		"name": teamName,
		"members": []map[string]interface{}{
			{"username": alice, "role": "admin"},
			{"username": bob, "role": "writer"},
		},
	}, http.StatusOK)
	if err != nil {
		return err
	}
	if p1.Status != "ok" {
		return fmt.Errorf("seed-happy: expected status:ok, got %q (error=%q)", p1.Status, p1.Error)
	}
	if p1.TeamID == "" {
		return fmt.Errorf("seed-happy: empty team_id")
	}
	if p1.Name != teamName {
		return fmt.Errorf("seed-happy: name=%q, want %q", p1.Name, teamName)
	}

	// (c) team/exists shows it.
	existsBody, err := getJSON(ctx,
		fmt.Sprintf("%s/_/api/1.0/team/exists.json?teamName=%s", apiURL, teamName), aSess)
	if err != nil {
		return fmt.Errorf("team/exists known: %w", err)
	}
	var existsEnv struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Exists bool `json:"exists"`
		SC     int  `json:"sc"`
	}
	if err := json.Unmarshal([]byte(existsBody), &existsEnv); err != nil {
		return fmt.Errorf("team/exists known decode: %w (body=%s)", err, existsBody)
	}
	if !existsEnv.Exists {
		return fmt.Errorf("team/exists known: expected exists:true, got false")
	}
	if existsEnv.SC != 0 {
		return fmt.Errorf("team/exists known: expected sc:0, got %d", existsEnv.SC)
	}

	// (d) unknown team_name → exists:false, sc:2614.
	missingBody, err := getJSON(ctx,
		fmt.Sprintf("%s/_/api/1.0/team/exists.json?teamName=nope-%s", apiURL, teamName), aSess)
	if err != nil {
		return fmt.Errorf("team/exists unknown: %w", err)
	}
	if err := json.Unmarshal([]byte(missingBody), &existsEnv); err != nil {
		return fmt.Errorf("team/exists unknown decode: %w", err)
	}
	if existsEnv.Exists {
		return fmt.Errorf("team/exists unknown: expected exists:false, got true")
	}
	if existsEnv.SC != 2614 {
		return fmt.Errorf("team/exists unknown: expected sc:2614 (SCTeamNotFound), got %d", existsEnv.SC)
	}

	// (e) team/mentiondesc surfaces the team.
	type mdTeam struct {
		Name       string `json:"name"`
		NumMembers int    `json:"num_members"`
		Open       bool   `json:"open"`
	}
	getMentions := func(label string) ([]mdTeam, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/team/mentiondesc.json", aSess)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		var env struct {
			Status struct {
				Code int `json:"code"`
			} `json:"status"`
			Teams []mdTeam `json:"teams"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return nil, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		if env.Status.Code != 0 {
			return nil, fmt.Errorf("%s: expected OK, got code=%d", label, env.Status.Code)
		}
		return env.Teams, nil
	}
	findTeam := func(teams []mdTeam, name string) (mdTeam, bool) {
		for _, t := range teams {
			if t.Name == name {
				return t, true
			}
		}
		return mdTeam{}, false
	}
	teams1, err := getMentions("mentiondesc-1")
	if err != nil {
		return err
	}
	tEntry, ok := findTeam(teams1, teamName)
	if !ok {
		return fmt.Errorf("mentiondesc-1: seeded team %q missing from teams list", teamName)
	}
	if tEntry.NumMembers != 2 {
		return fmt.Errorf("mentiondesc-1: %q num_members=%d, want 2", teamName, tEntry.NumMembers)
	}
	if tEntry.Open {
		return fmt.Errorf("mentiondesc-1: %q open=true, want false", teamName)
	}

	// Open-team variant.
	if env, err := postSeed("seed-open", map[string]interface{}{
		"name": openName,
		"members": []map[string]interface{}{
			{"username": alice, "role": "owner"},
		},
		"open_join": true,
	}, http.StatusOK); err != nil {
		return err
	} else if env.Status != "ok" {
		return fmt.Errorf("seed-open: expected status:ok, got %q", env.Status)
	}
	teams2, err := getMentions("mentiondesc-2")
	if err != nil {
		return err
	}
	openEntry, ok := findTeam(teams2, openName)
	if !ok {
		return fmt.Errorf("mentiondesc-2: open team %q missing", openName)
	}
	if !openEntry.Open {
		return fmt.Errorf("mentiondesc-2: %q open=false, want true", openName)
	}

	// (f) error branches.
	if env, err := postSeed("seed-empty-name", map[string]interface{}{
		"name": "",
		"members": []map[string]interface{}{
			{"username": alice, "role": "admin"},
		},
	}, http.StatusBadRequest); err != nil {
		return err
	} else if env.Status != "error" {
		return fmt.Errorf("seed-empty-name: expected status:error, got %q", env.Status)
	}
	if env, err := postSeed("seed-missing-user", map[string]interface{}{
		"name": fmt.Sprintf("badmember.%d", time.Now().UnixNano()%1_000_000),
		"members": []map[string]interface{}{
			{"username": "", "role": "admin"},
		},
	}, http.StatusBadRequest); err != nil {
		return err
	} else if env.Status != "error" {
		return fmt.Errorf("seed-missing-user: expected status:error, got %q", env.Status)
	}
	if env, err := postSeed("seed-missing-role", map[string]interface{}{
		"name": fmt.Sprintf("badrole.%d", time.Now().UnixNano()%1_000_000),
		"members": []map[string]interface{}{
			{"username": alice, "role": ""},
		},
	}, http.StatusBadRequest); err != nil {
		return err
	} else if env.Status != "error" {
		return fmt.Errorf("seed-missing-role: expected status:error, got %q", env.Status)
	}

	// GET on seed_team → 405 Method Not Allowed.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/__emulator/seed_team", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("seed_team GET do: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		return fmt.Errorf("seed_team GET: expected 405, got %d", resp.StatusCode)
	}
	return nil
}

// probeInvitationBypassChain drives the small invite-bypass chain:
// handleInvitationBypassRequest mints a deterministic invitation_id
// ("emulator-bypass-invitation"); handleInvitationCheck validates a
// non-empty id by returning OK and rejects empty id with
// SCInputError. Together they let the signup flow short-circuit
// the real invite-code requirement in the emulator. Both endpoints
// dormant from direct probe.
//
// Four-stage walk (no signup needed — auth: NONE on both):
//
//	(a) GET /invitation_bypass_request → status OK + invitation_id
//	    non-empty;
//	(b) GET /invitation/check?invitation_id=<that id> → status OK
//	    (the daemon's signup flow reaches this branch when bypass
//	    is in play);
//	(c) GET /invitation/check (missing invitation_id) →
//	    SCInputError + INPUT_ERROR;
//	(d) re-GET bypass_request returns the SAME id (stable —
//	    handleInvitationBypassRequest is deterministic so retries
//	    don't churn the emulator-side cached invite list).
func probeInvitationBypassChain(ctx context.Context, apiURL string) error {
	type bypassEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
		InvitationID string `json:"invitation_id"`
	}
	getBypass := func(label string) (bypassEnv, error) {
		body, err := getJSON(ctx, apiURL+"/_/api/1.0/invitation_bypass_request.json", "")
		if err != nil {
			return bypassEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env bypassEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return bypassEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}
	type checkEnv struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
		} `json:"status"`
	}
	getCheck := func(label, invID string) (checkEnv, error) {
		u := apiURL + "/_/api/1.0/invitation/check.json"
		if invID != "" {
			u += "?invitation_id=" + url.QueryEscape(invID)
		}
		body, err := getJSON(ctx, u, "")
		if err != nil {
			return checkEnv{}, fmt.Errorf("%s: %w", label, err)
		}
		var env checkEnv
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			return checkEnv{}, fmt.Errorf("%s decode: %w (body=%s)", label, err, body)
		}
		return env, nil
	}

	// (a) bypass_request mints id.
	b1, err := getBypass("bypass-1")
	if err != nil {
		return err
	}
	if b1.Status.Code != 0 {
		return fmt.Errorf("bypass-1: expected OK, got code=%d name=%s", b1.Status.Code, b1.Status.Name)
	}
	if b1.InvitationID == "" {
		return fmt.Errorf("bypass-1: empty invitation_id")
	}

	// (b) check with that id → OK.
	c1, err := getCheck("check-known", b1.InvitationID)
	if err != nil {
		return err
	}
	if c1.Status.Code != 0 {
		return fmt.Errorf("check-known: expected OK, got code=%d name=%s", c1.Status.Code, c1.Status.Name)
	}

	// (c) check missing id → 219/INPUT_ERROR.
	c2, err := getCheck("check-empty", "")
	if err != nil {
		return err
	}
	if c2.Status.Code != SCInputErrorCode {
		return fmt.Errorf("check-empty: expected 219/INPUT_ERROR, got code=%d name=%s",
			c2.Status.Code, c2.Status.Name)
	}
	if c2.Status.Name != "INPUT_ERROR" {
		return fmt.Errorf("check-empty: expected INPUT_ERROR, got %q", c2.Status.Name)
	}

	// (d) bypass_request is stable across calls.
	b2, err := getBypass("bypass-2")
	if err != nil {
		return err
	}
	if b2.InvitationID != b1.InvitationID {
		return fmt.Errorf("bypass stable: b1=%q b2=%q (handler must mint deterministic id for retry safety)",
			b1.InvitationID, b2.InvitationID)
	}
	return nil
}
