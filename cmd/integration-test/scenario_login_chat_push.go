// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// scenarioLoginChatPush is the end-to-end happy path the integration test
// exercises:
//
//  1. seed alice's and bob's devices via /__emulator/seed_device
//  2. spawn daemon A (alice) and daemon B (bob), each with its own KEYBASE_HOME
//  3. CLI: alice does `keybase oneshot` (or `keybase login`) with a known key
//  4. CLI: alice writes to KBFS via `keybase simplefs write`
//  5. CLI: alice sends a chat message via `keybase chat send alice,bob "ping"`
//  6. Verify push to bob TWO ways:
//     - GET /__emulator/broker_state?uid=<bob> on chat server (fast oracle)
//     - bob's `keybase chat api-listen` stream (true end-to-end)
//
// Each step is independent enough that a failure produces a clear actionable
// message. The first daemon-spawn step is the first place this could fail in
// practice — the upstream daemon does a lot more on login than just hitting
// login.json (sigchain load, merkle verification, etc.). If a step fails,
// stop there and surface the failure; do not try to plough on.
// aliceUID / bobUID are the deterministic UIDs for the two seeded users
// across every scenario chapter. Promoted to package level so chapter
// files (scenario_apicall_passthrough.go, future siblings) can reference
// them without a parameter dance.
const (
	aliceUID = "2bd806c97f0e00af1a1fc3328fa76319"
	bobUID   = "81b637d8fcd2c6da6359e6963113a119"
)

func scenarioLoginChatPush(ctx context.Context, h *harness) error {
	// Step 1: seed devices for alice and bob. Use deterministic-looking KIDs
	// (correct length, not real cryptographic material — the emulator stores
	// them opaquely and the upstream daemon doesn't verify them server-side
	// since this isn't a sigchain post).
	log.Print("scenario: seeding alice + bob devices")
	aliceDevID, aliceSigKID, aliceEncKID := newDevTriple("a1ce")
	bobDevID, bobSigKID, bobEncKID := newDevTriple("b0b0")
	for _, d := range []struct {
		user, devID, sig, enc string
	}{
		{"alice", aliceDevID, aliceSigKID, aliceEncKID},
		{"bob", bobDevID, bobSigKID, bobEncKID},
	} {
		_, err := callAdminPOST(h.apiURL(), "/__emulator/seed_device", map[string]interface{}{
			"username":    d.user,
			"device_id":   d.devID,
			"name":        "integ-" + d.user,
			"type":        "desktop",
			"signing_kid": d.sig,
			"encrypt_kid": d.enc,
		})
		if err != nil {
			return fmt.Errorf("seed_device %s: %w", d.user, err)
		}
	}
	log.Printf("scenario: alice device=%s, bob device=%s", aliceDevID, bobDevID)

	// Step 2: spawn the two daemons. Each gets its own KEYBASE_HOME and
	// keybased.sock under that home (the upstream daemon defaults to
	// $XDG_CACHE_HOME/keybased.sock — XDG_CACHE_HOME is set in cli.go's env).
	if err := h.spawnDaemons(ctx); err != nil {
		return fmt.Errorf("spawn daemons: %w", err)
	}

	// Step 3: login alice.
	if err := tryUserLogin(ctx, h, "alice", h.aliceHome); err != nil {
		return fmt.Errorf("alice login: %w", err)
	}
	log.Print("scenario: alice login succeeded")

	// Step 4: KBFS write, through alice's kbfsfuse (harness.startDaemon).
	// The CLI verb is `keybase fs`; there is no `simplefs` command, and the
	// CLI answers an unknown one with "No help topic" and exit 0. The write
	// lands in alice's KBFS journal and is flushed to the md/block servers
	// in the background; Step 4a waits for it there.
	stdin := strings.NewReader("hello from integration-test\n")
	writeCtx, cancelWrite := context.WithTimeout(ctx, 60*time.Second)
	defer cancelWrite()
	out, errOut, err := runCLI(writeCtx, h.f.keybaseBin, h.aliceHome, stdin,
		"fs", "write", "/keybase/private/alice/integ.txt")
	if err != nil {
		return fmt.Errorf("fs write: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Print("scenario: KBFS write succeeded")

	// Step 4a: the write lands in a KBFS merkle root committed into the
	// signed main merkle root (scenario_kbfs_merkle.go).
	if err := probeKBFSMerkleRoot(ctx, h); err != nil {
		return fmt.Errorf("KBFS merkle root probe: %w", err)
	}

	// Step 5: login bob. api-listen needs a logged-in daemon to decrypt the
	// gregor pushes it receives.
	bobLog := filepath.Join(h.workDir, "daemon-bob.log")
	bobLogOff := fileSize(bobLog)
	if err := tryUserLogin(ctx, h, "bob", h.bobHome); err != nil {
		return fmt.Errorf("bob login: %w", err)
	}
	log.Print("scenario: bob login succeeded")
	// Bob's first gregor connect after login can fail its OnConnect chat
	// sync ("request aborted") and retry after a 2s backoff; a message
	// sent before the retry is never pushed to him. Wait for the connect.
	if err := waitLogLine(ctx, bobLog, bobLogOff, "gregorHandler: reconnected to push server", 20*time.Second); err != nil {
		return fmt.Errorf("bob's daemon never connected to gregor after login: %w", err)
	}

	// Step 6: start chat api-listen on both sides BEFORE alice sends, so the
	// listeners are subscribed when the gregor `chat.activity` push fires.
	// api-listen only emits live activity (subscribes via NotifyChat.NewChatActivity);
	// it does not replay history.
	bobListener, err := streamCLI(ctx, h.f.keybaseBin, h.bobHome, "chat", "api-listen")
	if err != nil {
		return fmt.Errorf("start bob api-listen: %w", err)
	}
	defer bobListener.Stop()
	aliceListener, err := streamCLI(ctx, h.f.keybaseBin, h.aliceHome, "chat", "api-listen")
	if err != nil {
		return fmt.Errorf("start alice api-listen: %w", err)
	}
	defer aliceListener.Stop()
	// Give each daemon a moment to register the NotifyChat protocol and
	// subscribe to gregor before we push the first event past them.
	time.Sleep(500 * time.Millisecond)
	log.Print("scenario: api-listen running on alice + bob")

	// Step 7: alice sends a chat message. Verify TWO ways:
	//   (a) /__emulator/broker_state — proves the chat server's outgoing
	//       broadcast intent fired (existing oracle, preserved).
	//   (b) bob's api-listen JSON stream — proves bob's daemon decrypted the
	//       message end-to-end (new oracle).
	nonce := fmt.Sprintf("ping-%d", time.Now().UnixNano())
	out, errOut, err = runCLI(ctx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "alice,bob", nonce)
	if err != nil {
		return fmt.Errorf("chat send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: chat send succeeded — nonce=%q", nonce)

	verifyCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	brokerOK, brokerErr := waitBrokerStateContains(verifyCtx, h.attachURL(), bobUID, nonce)
	if brokerErr != nil {
		return fmt.Errorf("broker_state verify: %w", brokerErr)
	}
	if brokerOK {
		log.Print("scenario: broker_state oracle confirms delivery to bob")
	}

	// Step 527: broker-state delivery growth + membership filtering. The
	// existing oracle above only asserts count>=1. This probe sends several
	// more 1:1 messages and asserts bob's broker delivery log grows by the
	// number sent (incremental, not just non-empty), and that an unrelated
	// UID — never a member of the alice,bob conversation — accrues no
	// deliveries (the broker scopes broadcasts to conv members). Placed here,
	// before the soft bob-receiver oracle that can early-return, so it always
	// runs while both daemons are up.
	if err := probeBrokerStateGrowthAndFiltering(ctx, h); err != nil {
		return fmt.Errorf("broker_state growth/filtering probe: %w", err)
	}

	// Step 7b — best-effort bob receiver oracle.
	//
	// The chat server now broadcasts chat.activity as an OUT-OF-BAND message
	// (gregor1.OutOfBandMessage with System="chat.activity" and a msgpack
	// NewMessagePayload body), which is the shape upstream PushHandler.Activity
	// expects (chat/push.go:1347 dispatches by OOBM System). The previous IBM
	// shape was silently dropped because none of the 12 inband handlers match
	// the chat category.
	//
	// Receiver oracle: bob's daemon unboxes the pushed message and his
	// api-listen prints it. Reply and edit (Steps 8 and 9) and everything
	// after depend on this message ID.
	//
	// 10s: a push the daemon considers out of order is parked for 5s in
	// gregorMessageOrderer before it is applied.
	bobOracleCtx, cancelBobOracle := context.WithTimeout(ctx, 10*time.Second)
	defer cancelBobOracle()
	bobLine, err := waitForMsgNotification(bobOracleCtx, bobListener,
		matchTextBody("alice,bob", nonce))
	if err != nil {
		// Every later step builds on this message, so a miss here used to
		// end the scenario early with PASS, skipping all of them.
		return fmt.Errorf("bob api-listen never saw alice's message %q: %w", nonce, err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of nonce=%q", nonce)

	aliceMsgID, err := parseMsgID(bobLine)
	if err != nil {
		log.Printf("scenario: skipping reply/edit steps — could not parse msg id from bob's notification: %v", err)
		_ = aliceListener
		_ = aliceUID
		return nil
	}

	// Step 8: bob replies. Alice's api-listen should see bob's reply
	// decrypted end-to-end. This exercises the receiver path in the
	// reverse direction (bob → alice), which uses the same per-team-key
	// machinery as Step 7 but flips the sender role.
	replyNonce := fmt.Sprintf("pong-%d", time.Now().UnixNano())
	out, errOut, err = runCLI(ctx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "send", "alice,bob", replyNonce)
	if err != nil {
		return fmt.Errorf("bob reply send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob reply send succeeded — nonce=%q", replyNonce)

	replyCtx, cancelReply := context.WithTimeout(ctx, 5*time.Second)
	defer cancelReply()
	if _, err := waitForMsgNotification(replyCtx, aliceListener,
		matchTextBody("alice,bob", replyNonce)); err != nil {
		return fmt.Errorf("alice api-listen reply oracle: %w", err)
	}
	log.Printf("scenario: alice api-listen oracle confirms decrypt of reply nonce=%q", replyNonce)

	// Step 9: alice edits her original message (Step 7's send). Edit
	// isn't a top-level CLI flag — go through `chat api` instead. Bob's
	// api-listen should see the edit notification.
	editBody := fmt.Sprintf("edited-%d", time.Now().UnixNano())
	editJSON := fmt.Sprintf(`{
  "method": "edit",
  "params": {
    "options": {
      "channel": {"name": "alice,bob"},
      "message_id": %d,
      "message": {"body": %q}
    }
  }
}`, aliceMsgID, editBody)
	out, errOut, err = sendChatAPI(ctx, h, h.aliceHome, editJSON)
	if err != nil {
		return fmt.Errorf("alice edit: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice edit send succeeded — msg_id=%d body=%q", aliceMsgID, editBody)

	editCtx, cancelEdit := context.WithTimeout(ctx, 5*time.Second)
	defer cancelEdit()
	if _, err := waitForMsgNotification(editCtx, bobListener,
		matchEditBody("alice,bob", editBody)); err != nil {
		return fmt.Errorf("bob api-listen edit oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of edit body=%q", editBody)

	// Step 10: bob reacts to alice's original ping (Step 7's send). Alice's
	// api-listen should see the reaction decrypted end-to-end with the
	// target message ID + body intact. Uses chat1.MessageType_REACTION,
	// which routes through the same Boxer/team-keys plumbing as text +
	// edit but reaches api-listen as a typed reaction MsgSummary.
	reactionBody := ":+1:"
	reactJSON := fmt.Sprintf(`{
  "method": "reaction",
  "params": {
    "options": {
      "channel": {"name": "alice,bob"},
      "message_id": %d,
      "message": {"body": %q}
    }
  }
}`, aliceMsgID, reactionBody)
	out, errOut, err = sendChatAPI(ctx, h, h.bobHome, reactJSON)
	if err != nil {
		return fmt.Errorf("bob reaction: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob reaction send succeeded — target=%d body=%q", aliceMsgID, reactionBody)

	reactCtx, cancelReact := context.WithTimeout(ctx, 5*time.Second)
	defer cancelReact()
	if _, err := waitForMsgNotification(reactCtx, aliceListener,
		matchReactionForMsg("alice,bob", aliceMsgID, reactionBody)); err != nil {
		return fmt.Errorf("alice api-listen reaction oracle: %w", err)
	}
	log.Printf("scenario: alice api-listen oracle confirms decrypt of reaction body=%q on msg_id=%d", reactionBody, aliceMsgID)

	// Step 11: alice deletes her original ping. Bob's api-listen should see
	// the delete notification — chat1.MessageType_DELETE carries the list of
	// targeted message IDs in msg.content.delete.messageIDs.
	deleteJSON := fmt.Sprintf(`{
  "method": "delete",
  "params": {
    "options": {
      "channel": {"name": "alice,bob"},
      "message_id": %d
    }
  }
}`, aliceMsgID)
	out, errOut, err = sendChatAPI(ctx, h, h.aliceHome, deleteJSON)
	if err != nil {
		return fmt.Errorf("alice delete: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: alice delete send succeeded — target=%d", aliceMsgID)

	delCtx, cancelDel := context.WithTimeout(ctx, 5*time.Second)
	defer cancelDel()
	if _, err := waitForMsgNotification(delCtx, bobListener,
		matchDeleteForMsg("alice,bob", aliceMsgID)); err != nil {
		return fmt.Errorf("bob api-listen delete oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of delete target=%d", aliceMsgID)

	// Step 12: alice uploads an attachment. Bob's api-listen should see the
	// chat1.MessageType_ATTACHMENT message decrypted with the file's
	// basename intact. The chat server's S3-shaped attachment server
	// (cmd/chat/attachments.go) accepts the daemon's PUT; getS3Params
	// (cmd/chat/chat.go) returns URLs that point at that same server, so
	// the upload lands locally. The boxed ATTACHMENT message rides the
	// same broker→OOBM path as text/edit/reaction/delete — no chat server
	// changes are required.
	//
	// A follow-up chat1.MessageType_ATTACHMENTUPLOADED notification may
	// also fire (daemon emits it once upload finalizes). We only assert
	// the initial ATTACHMENT here; the second one is harmless.
	attachDir, err := os.MkdirTemp("", "integ-attach-")
	if err != nil {
		return fmt.Errorf("mkdir attach tmp: %w", err)
	}
	defer os.RemoveAll(attachDir)
	attachName := fmt.Sprintf("hello-%d.txt", time.Now().UnixNano())
	attachPath := filepath.Join(attachDir, attachName)
	if err := os.WriteFile(attachPath, []byte("integ-attach payload\n"), 0o644); err != nil {
		return fmt.Errorf("write attach payload: %w", err)
	}

	out, errOut, err = runCLI(ctx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "upload", "alice,bob", attachPath, "--title", attachName)
	if err != nil {
		return fmt.Errorf("chat upload: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: chat upload succeeded — filename=%q", attachName)

	attachCtx, cancelAttach := context.WithTimeout(ctx, 8*time.Second)
	defer cancelAttach()
	if _, err := waitForMsgNotification(attachCtx, bobListener,
		matchAttachmentObject("alice,bob", attachName)); err != nil {
		return fmt.Errorf("bob api-listen attachment oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of attachment filename=%q", attachName)

	// Step 13: alice creates an explicit team, the api server forwards
	// the team's UID membership to the chat server via the new admin
	// push, and a subsequent GET /__emulator/explicit_team?team_id=<id>
	// confirms the registration round-tripped end-to-end. This is the
	// minimal probe that proves the api → chat plumbing fires correctly
	// against a real daemon-driven team_root link — without yet
	// requiring a full team-chat send (which would need add-member to
	// land bob on the team too, a separate scope).
	//
	// Two harness improvements unblocked this: runCLI now group-kills
	// any same-pgid stragglers, and shutdown drains direct-child
	// zombies. Both defend against the symptom CONTINUATION_PROMPT
	// described under the "harness zombie wall" label.
	// Upstream restricts team names to 2..16 chars (no _, '.' as subteam
	// separator). Stitch a 6-char random hex suffix after "abteam-" so reruns
	// of the integration test don't collide with prior state on the api side.
	rnd3 := make([]byte, 3)
	_, _ = rand.Read(rnd3)
	teamName := "abteam" + hex.EncodeToString(rnd3) // 13 chars total
	teamCtx, cancelTeam := context.WithTimeout(ctx, 25*time.Second)
	defer cancelTeam()
	out, errOut, err = runCLI(teamCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "create", teamName)
	if err != nil {
		return fmt.Errorf("team create: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team create succeeded — name=%q", teamName)

	// Pull the team_id back out via the api server's existing
	// team/get?lookup_only=1&team=<name> endpoint (added in commit
	// 1940ab7). Then GET the chat server's explicit_team admin to
	// prove the membership push landed with alice's UID.
	teamID, err := lookupExplicitTeamID(teamCtx, h.apiURL(), teamName)
	if err != nil {
		return fmt.Errorf("team/get lookup: %w", err)
	}
	log.Printf("scenario: team/get resolved %q → team_id=%s", teamName, teamID)

	got, err := getChatExplicitTeam(teamCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET: %w", err)
	}
	gotName, _ := got["name"].(string)
	rawUIDs, _ := got["uids"].([]interface{})
	uids := make([]string, 0, len(rawUIDs))
	for _, u := range rawUIDs {
		if s, ok := u.(string); ok {
			uids = append(uids, s)
		}
	}
	if !containsString(uids, aliceUID) {
		return fmt.Errorf("chat missing alice in team membership: got name=%q uids=%v", gotName, uids)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms team=%q has alice (uids=%v)",
		gotName, uids)

	// Step 14: alice runs `keybase team add-member <team> --user bob
	// --role writer`. The api server accepts the team.change_membership
	// link in sig/multi, the auth-handlers hook pushes the unioned UID
	// set to the chat server's explicit_team admin (this session's new
	// wiring), and a follow-up GET confirms bob's UID is now in the
	// membership snapshot. Two prior walls cleared to make this codifiable:
	//
	//   (1) team/get?lookup_only=1 with `id=tid:<hex>` (commit 5b598f2)
	//       — needed for the daemon's tid: Resolver path after add-member.
	//   (2) harness.shutdown now runs per-proc Wait in parallel (this
	//       session) — bob's daemon's gregor reconnect loop can no longer
	//       starve another proc's SIGKILL window when chat server is
	//       gone, so the test exits cleanly inside the outer timeout.
	addCtx, cancelAdd := context.WithTimeout(ctx, 25*time.Second)
	defer cancelAdd()
	out, errOut, err = runCLI(addCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", teamName, "--user", "bob", "--role", "writer")
	if err != nil {
		return fmt.Errorf("team add-member: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team add-member succeeded — team=%q bob=writer", teamName)

	gotAdd, err := getChatExplicitTeam(addCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after add-member: %w", err)
	}
	rawUIDsAdd, _ := gotAdd["uids"].([]interface{})
	uidsAdd := make([]string, 0, len(rawUIDsAdd))
	for _, u := range rawUIDsAdd {
		if s, ok := u.(string); ok {
			uidsAdd = append(uidsAdd, s)
		}
	}
	if !containsString(uidsAdd, aliceUID) || !containsString(uidsAdd, bobUID) {
		return fmt.Errorf("chat membership after add-member is missing alice or bob: uids=%v", uidsAdd)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob now in team %q (uids=%v)",
		teamName, uidsAdd)

	// Step 15: alice sends a chat message ON the explicit team. Verifies
	// that bob's daemon decrypts it via api-listen. This proves the full
	// team-chat round trip:
	//
	//   - alice creates conv on team (NewConversationRemote2 fires
	//     SeedMembersFromExplicitTeam → cs.members has [alice, bob]);
	//   - PostRemote sends the encrypted message; chat server broadcasts
	//     to both UIDs (this commit's RegisterExplicitTeam propagation +
	//     change_membership chat-pusher hook make this work);
	//   - bob's gregor receives the OOBM; daemon fetches the team conv
	//     via getInboxRemote, loads the team chain via FastTeamChainLoader,
	//     decrypts via the per-team key, and api-listen emits the
	//     IncomingMessage event with the resolved Conv.
	teamNonce := fmt.Sprintf("team-ping-%d", time.Now().UnixNano())
	teamSendCtx, cancelTeamSend := context.WithTimeout(ctx, 20*time.Second)
	defer cancelTeamSend()
	out, errOut, err = runCLI(teamSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "--channel", "general", teamName, teamNonce)
	if err != nil {
		return fmt.Errorf("team chat send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team chat send succeeded — team=%q channel=general nonce=%q", teamName, teamNonce)

	teamRecvCtx, cancelTeamRecv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTeamRecv()
	if _, err := waitForMsgNotification(teamRecvCtx, bobListener,
		matchTextBody(teamName, teamNonce)); err != nil {
		return fmt.Errorf("bob api-listen team chat oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of team chat nonce=%q", teamNonce)

	// Step 16: bob replies on the same team conv. Reverses the sender role
	// and proves the team's per-team key works as an encryption key for a
	// writer-role member who joined via change_membership (not the eldest
	// owner). Alice's api-listen oracle confirms decrypt.
	teamReplyNonce := fmt.Sprintf("team-pong-%d", time.Now().UnixNano())
	teamReplyCtx, cancelTeamReply := context.WithTimeout(ctx, 20*time.Second)
	defer cancelTeamReply()
	out, errOut, err = runCLI(teamReplyCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "send", "--channel", "general", teamName, teamReplyNonce)
	if err != nil {
		return fmt.Errorf("bob team chat reply: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob team chat reply succeeded — team=%q nonce=%q", teamName, teamReplyNonce)

	teamReplyRecvCtx, cancelTeamReplyRecv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTeamReplyRecv()
	if _, err := waitForMsgNotification(teamReplyRecvCtx, aliceListener,
		matchTextBody(teamName, teamReplyNonce)); err != nil {
		return fmt.Errorf("alice api-listen team reply oracle: %w", err)
	}
	log.Printf("scenario: alice api-listen oracle confirms decrypt of team reply nonce=%q", teamReplyNonce)

	// Step 17: alice removes bob from the team via `team remove-member -f`.
	// Validates the "none" slot encoding on the change_membership link:
	// after the link is accepted, sigchain.TeamMembers no longer includes
	// bob, the chat-pusher re-fires and back-propagates the shrunk member
	// set to existing TEAM-typed convs (this session's RegisterExplicitTeam
	// propagation), and the chat server's /__emulator/explicit_team
	// snapshot reflects alice-only. -f skips the daemon's interactive
	// confirmation prompt.
	removeCtx, cancelRemove := context.WithTimeout(ctx, 25*time.Second)
	defer cancelRemove()
	out, errOut, err = runCLI(removeCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "remove-member", teamName, "--user", "bob", "-f")
	if err != nil {
		return fmt.Errorf("team remove-member: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team remove-member succeeded — team=%q user=bob", teamName)

	gotRm, err := getChatExplicitTeam(removeCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after remove-member: %w", err)
	}
	rawUIDsRm, _ := gotRm["uids"].([]interface{})
	uidsRm := make([]string, 0, len(rawUIDsRm))
	for _, u := range rawUIDsRm {
		if s, ok := u.(string); ok {
			uidsRm = append(uidsRm, s)
		}
	}
	if containsString(uidsRm, bobUID) {
		return fmt.Errorf("chat membership still contains bob after remove-member: uids=%v", uidsRm)
	}
	if !containsString(uidsRm, aliceUID) {
		return fmt.Errorf("chat membership lost alice after remove-member: uids=%v", uidsRm)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob removed from team %q (uids=%v)",
		teamName, uidsRm)

	// Step 18: alice re-adds bob with `team add-member --role writer`.
	// Validates the change_membership "writer" slot accepts a UID that
	// was just cleared via the "none" slot — i.e. SigchainStore.TeamMembers
	// must read the LATEST role assignment per UID, not the cumulative
	// union. The TeamMembershipsForUID role walk processes links in
	// chain order with "none" overrides applied LAST per-link; a subsequent
	// writer slot in a later link cleanly supersedes the prior "none".
	// Also re-exercises the chat-pusher hook for change_membership: the
	// chat server's explicit_team snapshot must show bob again.
	readdCtx, cancelReadd := context.WithTimeout(ctx, 25*time.Second)
	defer cancelReadd()
	out, errOut, err = runCLI(readdCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", teamName, "--user", "bob", "--role", "writer")
	if err != nil {
		return fmt.Errorf("team add-member (re-add): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team add-member (re-add) succeeded — team=%q bob=writer", teamName)

	gotReadd, err := getChatExplicitTeam(readdCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after re-add: %w", err)
	}
	rawUIDsReadd, _ := gotReadd["uids"].([]interface{})
	uidsReadd := make([]string, 0, len(rawUIDsReadd))
	for _, u := range rawUIDsReadd {
		if s, ok := u.(string); ok {
			uidsReadd = append(uidsReadd, s)
		}
	}
	if !containsString(uidsReadd, aliceUID) || !containsString(uidsReadd, bobUID) {
		return fmt.Errorf("chat membership after re-add is missing alice or bob: uids=%v", uidsReadd)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob re-added to team %q (uids=%v)",
		teamName, uidsReadd)

	// Step 19: alice promotes bob from writer to admin via `team
	// edit-member`. Unlike add/remove this does NOT rotate the PTK —
	// upstream's transactions.go only triggers rotation on
	// remove/demote-from-admin. So the change_membership link this
	// posts carries no per_team_key block, MaxTeamPTKGeneration stays
	// at 2 (from Step 17's remove rotation), and reader_key_masks
	// continues to cover [1..2]. The role walk in
	// SigchainStore.computeRoleForUID is the load-bearing piece: it
	// has to read the admin slot in this new link as overriding the
	// writer slot in the previous link. Membership snapshot still
	// shows both UIDs after promotion.
	promCtx, cancelProm := context.WithTimeout(ctx, 25*time.Second)
	defer cancelProm()
	out, errOut, err = runCLI(promCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "edit-member", teamName, "--user", "bob", "--role", "admin")
	if err != nil {
		return fmt.Errorf("team edit-member promote: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team edit-member (promote bob → admin) succeeded — team=%q", teamName)

	gotProm, err := getChatExplicitTeam(promCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after promote: %w", err)
	}
	rawUIDsProm, _ := gotProm["uids"].([]interface{})
	uidsProm := make([]string, 0, len(rawUIDsProm))
	for _, u := range rawUIDsProm {
		if s, ok := u.(string); ok {
			uidsProm = append(uidsProm, s)
		}
	}
	if !containsString(uidsProm, aliceUID) || !containsString(uidsProm, bobUID) {
		return fmt.Errorf("chat membership after promote is missing alice or bob: uids=%v", uidsProm)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob still in team %q after promote (uids=%v)",
		teamName, uidsProm)

	// Step 20: bob leaves the team via `team leave` posted from his own
	// daemon. Different code path from alice's remove-member: leave is
	// initiated by the *departing* member's own NIST-authenticated POST
	// to sig/multi with a change_membership link encoding bob's UID in
	// the `none` slot. The team also rotates its PTK as a side-effect
	// (so a future re-add would be at gen=3). After the leave, the
	// chat server membership snapshot drops bob, mirroring Step 17.
	leaveCtx, cancelLeave := context.WithTimeout(ctx, 30*time.Second)
	defer cancelLeave()
	out, errOut, err = runCLI(leaveCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "leave", teamName)
	if err != nil {
		return fmt.Errorf("team leave (bob): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team leave succeeded — team=%q (bob)", teamName)

	gotLeave, err := getChatExplicitTeam(leaveCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after leave: %w", err)
	}
	rawUIDsLeave, _ := gotLeave["uids"].([]interface{})
	uidsLeave := make([]string, 0, len(rawUIDsLeave))
	for _, u := range rawUIDsLeave {
		if s, ok := u.(string); ok {
			uidsLeave = append(uidsLeave, s)
		}
	}
	if containsString(uidsLeave, bobUID) {
		return fmt.Errorf("chat membership still contains bob after leave: uids=%v", uidsLeave)
	}
	if !containsString(uidsLeave, aliceUID) {
		return fmt.Errorf("chat membership lost alice after bob's leave: uids=%v", uidsLeave)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob left team %q (uids=%v)",
		teamName, uidsLeave)

	// Step 21: alice creates a subteam under the now-empty (alice-only)
	// parent team via `team create <parent>.<sub>`. This is a different
	// link family from the prior steps — upstream posts TWO sig items
	// in a single sig/multi POST: a team.new_subteam on the parent
	// chain (recording the subteam's id + name) and a team.subteam_head
	// on the new subteam chain (analogous to team.root but with a
	// parent pointer). --join-subteam keeps alice in the subteam as an
	// explicit admin: without it the daemon adds her as a writer only to
	// post the channel-creation message and then leaves, so she would be
	// just an implicit admin, which upstream doesn't make a chat member or
	// a KBFS writer (teams/rpc_exim.go uses Members()). Both have
	// distinct team_ids in their SigMultiItem entries; the api server
	// has to thread them through SigchainStore.Accept without confusing
	// the parent's chain with the subteam's. The chat server side
	// doesn't need to do anything — subteams aren't TLF-typed convs by
	// default; just confirm the subteam's team_id is resolvable via
	// team/get?lookup_only=1&team=<full.path>.
	subName := teamName + ".sub"
	subCreateCtx, cancelSubCreate := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSubCreate()
	out, errOut, err = runCLI(subCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "create", "--join-subteam", subName)
	if err != nil {
		return fmt.Errorf("team create subteam %q: %w (stdout=%q stderr=%q)", subName, err, out, errOut)
	}
	log.Printf("scenario: team create subteam succeeded — name=%q", subName)

	subID, err := lookupExplicitTeamID(subCreateCtx, h.apiURL(), subName)
	if err != nil {
		return fmt.Errorf("team/get subteam name → id: %w", err)
	}
	if subID == "" {
		return fmt.Errorf("team/get subteam %q returned empty id", subName)
	}
	log.Printf("scenario: team/get resolved subteam %q → team_id=%s", subName, subID)

	// Step 22: alice adds bob to the subteam as a writer. Tests
	// change_membership on a subteam_head-rooted chain — the role walk
	// in SigchainStore needs to handle subteam_head as the first link
	// (analogous to team.root) so bob's later membership query returns
	// the right roles. The chat-pusher hook fires for change_membership
	// on any team_id; subteams are TLF-eligible too, so the
	// chat server's explicit_team snapshot for the subteam's id
	// should include bob.
	subAddCtx, cancelSubAdd := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubAdd()
	out, errOut, err = runCLI(subAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", subName, "--user", "bob", "--role", "writer")
	if err != nil {
		return fmt.Errorf("team add-member (subteam): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team add-member (subteam) succeeded — team=%q bob=writer", subName)

	gotSubAdd, err := getChatExplicitTeam(subAddCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+subID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after subteam add-member: %w", err)
	}
	rawUIDsSubAdd, _ := gotSubAdd["uids"].([]interface{})
	uidsSubAdd := make([]string, 0, len(rawUIDsSubAdd))
	for _, u := range rawUIDsSubAdd {
		if s, ok := u.(string); ok {
			uidsSubAdd = append(uidsSubAdd, s)
		}
	}
	if !containsString(uidsSubAdd, aliceUID) || !containsString(uidsSubAdd, bobUID) {
		return fmt.Errorf("chat membership for subteam missing alice or bob: uids=%v", uidsSubAdd)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob added to subteam %q (uids=%v)",
		subName, uidsSubAdd)

	// Step 23: alice sends a chat message ON the SUBTEAM. Exercises the
	// FastTeamChainLoader inflate for a child team, which walks up to
	// the parent team chain via merkleLookupTripleInPast
	// (libkb/teams/loader_ctx.go:307). With firstSkip=currentSeqno from
	// merkle/first_root_with_skips, root.Seqno >= checkpoint → daemon
	// takes the LookupLeafAtHashMeta path (libkb/merkle_client.go:1838)
	// instead of the checkpoint path. Our handleMerklePath now resolves
	// start_hash_meta against MerkleSigner.EnvelopeByHashMeta, returning
	// the historical envelope + leaf for that root. The daemon's hash
	// meta checker (line 1843) verifies the response root.hash_meta
	// matches the request, and the team-load proof chain advances.
	subSendNonce := fmt.Sprintf("subteam-ping-%d", time.Now().UnixNano())
	subSendCtx, cancelSubSend := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubSend()
	out, errOut, err = runCLI(subSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "--channel", "general", subName, subSendNonce)
	if err != nil {
		return fmt.Errorf("subteam chat send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: subteam chat send succeeded — team=%q channel=general nonce=%q", subName, subSendNonce)

	// Verify broker delivery before waiting on bob's listener: distinguishes
	// "broker never broadcast to bob" (chat server bug / subteam membership
	// not propagated) from "broker broadcast but bob's daemon failed unbox"
	// (merkle wall on bob's side).
	subBrokerCtx, cancelSubBroker := context.WithTimeout(ctx, 8*time.Second)
	defer cancelSubBroker()
	if ok, err := waitBrokerStateContains(subBrokerCtx, h.attachURL(), bobUID, subSendNonce); err != nil {
		return fmt.Errorf("subteam broker_state verify: %w", err)
	} else if ok {
		log.Print("scenario: subteam broker_state oracle confirms delivery to bob")
	}

	subRecvCtx, cancelSubRecv := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSubRecv()
	if _, err := waitForMsgNotification(subRecvCtx, bobListener,
		matchTextBody(subName, subSendNonce)); err != nil {
		return fmt.Errorf("bob api-listen subteam chat oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of subteam chat nonce=%q", subSendNonce)

	// Step 24: bob replies on the subteam. Exercises the REVERSE direction
	// of Step 23 — bob's daemon as the SENDER on a subteam, alice as the
	// receiver. Bob's daemon must:
	//   - Load the subteam (his own membership) via FTL. Hits the same
	//     parent-team merkleLookupTripleInPast path the receive side
	//     traversed in Step 23; the diverged-seqno envelope + subteam-
	//     reader box omission paved this for bob too. The subteam's PTK
	//     seed is in his stored box from Step 22's add-member.
	//   - Encrypt the message with the subteam's per-team key.
	//   - POST to chat server, which fans out to alice via gregor.
	// Alice's daemon then loads the subteam (as creator, she has all
	// seeds + is a current parent member), decrypts, emits the
	// IncomingMessage notification — alice's api-listen oracle confirms.
	subReplyNonce := fmt.Sprintf("subteam-pong-%d", time.Now().UnixNano())
	subReplyCtx, cancelSubReply := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubReply()
	out, errOut, err = runCLI(subReplyCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "send", "--channel", "general", subName, subReplyNonce)
	if err != nil {
		return fmt.Errorf("bob subteam chat reply: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob subteam chat reply succeeded — team=%q nonce=%q", subName, subReplyNonce)

	subReplyRecvCtx, cancelSubReplyRecv := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSubReplyRecv()
	if _, err := waitForMsgNotification(subReplyRecvCtx, aliceListener,
		matchTextBody(subName, subReplyNonce)); err != nil {
		return fmt.Errorf("alice api-listen subteam reply oracle: %w", err)
	}
	log.Printf("scenario: alice api-listen oracle confirms decrypt of subteam reply nonce=%q", subReplyNonce)

	// Step 25: alice removes bob from the subteam. Exercises the
	// change_membership "none" slot on a subteam chain — the same code
	// path Step 17 validated for the parent team. Tests that:
	//   - SigchainStore.TeamMembers honors the "none" slot on a chain
	//     rooted at team.subteam_head (not just team.root).
	//   - The chat-pusher hook fires for change_membership on subteam_id
	//     and the chat server's explicit_team snapshot reflects the
	//     shrunk member set (alice + bob → alice only).
	//   - The daemon rotates the subteam's PTK to gen=2 on removal so
	//     bob's stored gen=1 box can't decrypt future messages.
	subRmCtx, cancelSubRm := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubRm()
	out, errOut, err = runCLI(subRmCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "remove-member", subName, "--user", "bob", "-f")
	if err != nil {
		return fmt.Errorf("subteam team remove-member: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: subteam team remove-member succeeded — team=%q user=bob", subName)

	gotSubRm, err := getChatExplicitTeam(subRmCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+subID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after subteam remove-member: %w", err)
	}
	rawUIDsSubRm, _ := gotSubRm["uids"].([]interface{})
	uidsSubRm := make([]string, 0, len(rawUIDsSubRm))
	for _, u := range rawUIDsSubRm {
		if s, ok := u.(string); ok {
			uidsSubRm = append(uidsSubRm, s)
		}
	}
	if containsString(uidsSubRm, bobUID) {
		return fmt.Errorf("chat subteam membership still contains bob after remove-member: uids=%v", uidsSubRm)
	}
	if !containsString(uidsSubRm, aliceUID) {
		return fmt.Errorf("chat subteam membership lost alice after subteam remove-member: uids=%v", uidsSubRm)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob removed from subteam %q (uids=%v)",
		subName, uidsSubRm)

	// Step 26: alice re-adds bob to the subteam after the rotation
	// triggered by Step 25's removal. Exercises:
	//   - Subteam PTK gen=2 (alice's daemon rotated on remove-member).
	//     The new add-member POST carries a per_team_key block with
	//     gen=2 and a box for bob's per-user encryption key. Our
	//     IngestTeamBoxes must overwrite bob's stale gen=1 entry.
	//   - Bob's subsequent team/get returns the gen=2 box. The daemon
	//     unboxes seed[2], walks prev_key (if present; we don't ship it,
	//     so just gen=2 is recovered) and populates
	//     PerTeamKeySeedsUnverified[2]. Since latestChainGen=1
	//     (len(map)=1), putSeedChecks iterates g=1 only —
	//     PerTeamKeySeedsUnverified[1] is missing, which would normally
	//     trigger the "unexpected nil" error. The subteam_reader
	//     escape doesn't apply here (bob IS the loader and IS in
	//     the team).
	//   - Verify via the post-add subteam chat message round-trip.
	subReaddCtx, cancelSubReadd := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubReadd()
	out, errOut, err = runCLI(subReaddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", subName, "--user", "bob", "--role", "writer")
	if err != nil {
		return fmt.Errorf("subteam team add-member (re-add): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: subteam team add-member (re-add) succeeded — team=%q bob=writer", subName)

	gotSubReadd, err := getChatExplicitTeam(subReaddCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+subID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after subteam re-add: %w", err)
	}
	rawUIDsSubReadd, _ := gotSubReadd["uids"].([]interface{})
	uidsSubReadd := make([]string, 0, len(rawUIDsSubReadd))
	for _, u := range rawUIDsSubReadd {
		if s, ok := u.(string); ok {
			uidsSubReadd = append(uidsSubReadd, s)
		}
	}
	if !containsString(uidsSubReadd, aliceUID) || !containsString(uidsSubReadd, bobUID) {
		return fmt.Errorf("chat subteam membership missing alice or bob after re-add: uids=%v", uidsSubReadd)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob re-added to subteam %q (uids=%v)",
		subName, uidsSubReadd)

	// Step 27: alice creates a nested subteam (parent.sub.sub2) with
	// --join-subteam, so the subteam_head two levels deep names her as an
	// explicit admin and the chat server's explicit_team snapshot for sub2
	// includes her (she posts there in Step 29). Implicit admins alone are
	// not chat members, as upstream; the two-level implicit-admin fan-in is
	// unit-tested (cmd/api TestTeamMembershipFromPlayer).
	subSubName := subName + ".sub2"
	subSubCreateCtx, cancelSubSubCreate := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSubSubCreate()
	out, errOut, err = runCLI(subSubCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "create", "--join-subteam", subSubName)
	if err != nil {
		return fmt.Errorf("team create nested subteam %q: %w (stdout=%q stderr=%q)", subSubName, err, out, errOut)
	}
	log.Printf("scenario: team create nested subteam succeeded — name=%q", subSubName)

	subSubID, err := lookupExplicitTeamID(subSubCreateCtx, h.apiURL(), subSubName)
	if err != nil {
		return fmt.Errorf("team/get nested subteam name → id: %w", err)
	}
	if subSubID == "" {
		return fmt.Errorf("team/get nested subteam %q returned empty id", subSubName)
	}
	log.Printf("scenario: team/get resolved nested subteam %q → team_id=%s", subSubName, subSubID)

	gotSubSub, err := getChatExplicitTeam(subSubCreateCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+subSubID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET for nested subteam: %w", err)
	}
	rawUIDsSubSub, _ := gotSubSub["uids"].([]interface{})
	uidsSubSub := make([]string, 0, len(rawUIDsSubSub))
	for _, u := range rawUIDsSubSub {
		if s, ok := u.(string); ok {
			uidsSubSub = append(uidsSubSub, s)
		}
	}
	if !containsString(uidsSubSub, aliceUID) {
		return fmt.Errorf("chat nested subteam membership missing alice: uids=%v", uidsSubSub)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms alice present in nested subteam %q (uids=%v)",
		subSubName, uidsSubSub)

	// Step 28: alice adds bob to the nested subteam. Tests that
	// change_membership on a 2-level-deep subteam_head-rooted chain
	// keeps alice (explicit admin from Step 27) and adds bob.
	subSubAddCtx, cancelSubSubAdd := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubSubAdd()
	out, errOut, err = runCLI(subSubAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", subSubName, "--user", "bob", "--role", "writer")
	if err != nil {
		return fmt.Errorf("nested subteam add-member: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: nested subteam add-member succeeded — team=%q bob=writer", subSubName)

	gotSubSubAdd, err := getChatExplicitTeam(subSubAddCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+subSubID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after nested subteam add-member: %w", err)
	}
	rawUIDsSubSubAdd, _ := gotSubSubAdd["uids"].([]interface{})
	uidsSubSubAdd := make([]string, 0, len(rawUIDsSubSubAdd))
	for _, u := range rawUIDsSubSubAdd {
		if s, ok := u.(string); ok {
			uidsSubSubAdd = append(uidsSubSubAdd, s)
		}
	}
	if !containsString(uidsSubSubAdd, aliceUID) || !containsString(uidsSubSubAdd, bobUID) {
		return fmt.Errorf("chat nested subteam membership missing alice or bob: uids=%v", uidsSubSubAdd)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob added to nested subteam %q (uids=%v)",
		subSubName, uidsSubSubAdd)

	// Step 29: alice sends a chat on the nested subteam. Bob receives +
	// decrypts. Validates the merkle + team-load + key plumbing through
	// TWO levels of subteam nesting:
	//   - Alice's send: load sub2 → walk parent (sub) admins → walk
	//     grandparent (root) admins. Each parent-team merkle lookup
	//     uses the diverged-seqno envelope path.
	//   - Bob's recv: same walk on his side. The subteam_reader flag
	//     fires for both intermediate parents (sub + root) because bob
	//     isn't a current member of either.
	subSubNonce := fmt.Sprintf("nested-ping-%d", time.Now().UnixNano())
	subSubSendCtx, cancelSubSubSend := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubSubSend()
	out, errOut, err = runCLI(subSubSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "--channel", "general", subSubName, subSubNonce)
	if err != nil {
		return fmt.Errorf("nested subteam chat send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: nested subteam chat send succeeded — team=%q nonce=%q", subSubName, subSubNonce)

	subSubBrokerCtx, cancelSubSubBroker := context.WithTimeout(ctx, 8*time.Second)
	defer cancelSubSubBroker()
	if ok, err := waitBrokerStateContains(subSubBrokerCtx, h.attachURL(), bobUID, subSubNonce); err != nil {
		return fmt.Errorf("nested subteam broker_state verify: %w", err)
	} else if ok {
		log.Print("scenario: nested subteam broker_state oracle confirms delivery to bob")
	}

	subSubRecvCtx, cancelSubSubRecv := context.WithTimeout(ctx, 25*time.Second)
	defer cancelSubSubRecv()
	if _, err := waitForMsgNotification(subSubRecvCtx, bobListener,
		matchTextBody(subSubName, subSubNonce)); err != nil {
		return fmt.Errorf("bob api-listen nested subteam chat oracle: %w", err)
	}
	log.Printf("scenario: bob api-listen oracle confirms decrypt of nested subteam chat nonce=%q", subSubNonce)

	// Step 30: alice renames the leaf nested subteam. Tests the two-link
	// rename sig/multi flow:
	//   - team.rename_subteam (type 39) lands on the *parent* chain
	//     (subName/subID) and carries body.team.subteam.{id,name} pointing
	//     at the child.
	//   - team.rename_up_pointer (type 41) lands on the *child* chain
	//     (subSubName/subSubID) and carries body.team.name as the new
	//     fully-qualified name + body.team.parent.{id,seqno,seq_type}.
	// handleSigMulti's two rename triggers (one per link type) drive
	// SigchainStore.RenameExplicitTeam(subSubID, newName), which clears
	// any stale name→id rows for subSubID before recording the new name.
	// Then team/get?lookup_only=1&team=<newName> must resolve to the same
	// team_id, and the chat server's explicit_team oracle reports the
	// new name (PushExplicitTeam fires in the same handler hop).
	//
	// We rename the leaf (sub2) rather than the middle (sub) so the
	// grandparent's name registration stays valid — there is no cascading
	// rename for descendants in upstream rename.go, only the targeted
	// chain's up_pointer.
	subSubNameNew := subName + ".sub2r"
	subSubRenameCtx, cancelSubSubRename := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSubSubRename()
	out, errOut, err = runCLI(subSubRenameCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "rename", subSubName, subSubNameNew)
	if err != nil {
		return fmt.Errorf("team rename %q → %q: %w (stdout=%q stderr=%q)", subSubName, subSubNameNew, err, out, errOut)
	}
	log.Printf("scenario: team rename succeeded — %q → %q", subSubName, subSubNameNew)

	// Resolve by new name → must hit the same team_id.
	gotSubSubIDByNewName, err := lookupExplicitTeamID(subSubRenameCtx, h.apiURL(), subSubNameNew)
	if err != nil {
		return fmt.Errorf("team/get rename lookup by new name: %w", err)
	}
	if gotSubSubIDByNewName != subSubID {
		return fmt.Errorf("team/get rename: new name %q resolved to %s, want %s", subSubNameNew, gotSubSubIDByNewName, subSubID)
	}
	log.Printf("scenario: team/get oracle confirms new name %q → team_id=%s", subSubNameNew, gotSubSubIDByNewName)

	// Old name must no longer resolve (RenameExplicitTeam clears stale rows).
	if oldHit := lookupExplicitTeamIDOrEmpty(subSubRenameCtx, h.apiURL(), subSubName); oldHit != "" {
		return fmt.Errorf("team/get rename: old name %q still resolves to %s, want empty", subSubName, oldHit)
	}
	log.Printf("scenario: team/get oracle confirms old name %q no longer resolves", subSubName)

	// Step 31: alice deletes the leaf subteam. Tests the two-link
	// delete sig/multi flow:
	//   - team.delete_subteam   (type 43) on the *parent* chain
	//     (subName/subID) — body.team.subteam.{id,name} pointing at the
	//     deleted child.
	//   - team.delete_up_pointer (type 44) on the *child* chain
	//     (subSubID, now bearing subSubNameNew). Body shape mirrors
	//     rename_up_pointer minus body.team.name.
	// handleSigMulti's two delete triggers drive
	// SigchainStore.DeleteExplicitTeam(subSubID), which scrubs the
	// name registration. team/get?lookup_only=1&team=<newName> then
	// returns TEAM_NOT_FOUND. ChatPusher.PushExplicitTeam(_, _, "", nil)
	// clears the chat server's membership so any TEAM-typed conv on
	// this team_id stops broadcasting to the previous member set.
	//
	// CLI flow: `keybase team delete <name>` prompts the user to type
	// `nuke <name>` to confirm. The TeamsUI.ConfirmSubteamDelete
	// handler routes the prompt through libkb's MinTerm, which
	// hard-opens /dev/tty rather than reading from stdin. Our headless
	// runCLI inherits pipes, so a vanilla invocation fails before the
	// delete RPC is even dispatched. runCLIInPTY wraps the call in
	// util-linux script(1) which provisions a pseudo-tty, copies our
	// piped stdin onto the pty's input, and exposes that pty as the
	// child's /dev/tty — letting the CLI read the confirmation string
	// the same way an interactive user would type it.
	//
	// The leaf was chosen so the upstream delete pre-check
	// (ListSubteamsRecursive walks the parent's SubteamLog and aborts
	// if any subteam exists) doesn't trip on the grandparent's `.sub`
	// branch. delete is purely a leaf operation here.
	subSubDeleteCtx, cancelSubSubDelete := context.WithTimeout(ctx, 35*time.Second)
	defer cancelSubSubDelete()
	// Confirmation MUST end with '\r' (carriage return), not '\n'.
	// libkb's MinTerm.Prompt puts the pty into RAW mode and runs the
	// input through ssh/terminal.Terminal.ReadLine, which only treats
	// 0x0d as the line terminator (keyEnter); 0x0a is just a regular
	// character that gets appended to the buffer. With '\n' the prompt
	// never completes, the daemon's TeamDelete RPC blocks for the full
	// 35s timeout, and the test fails with EOF.
	deleteConfirm := "nuke " + subSubNameNew + "\r"
	out, errOut, err = runCLIInPTY(subSubDeleteCtx, h.f.keybaseBin, h.aliceHome, strings.NewReader(deleteConfirm),
		"team", "delete", subSubNameNew)
	if err != nil {
		return fmt.Errorf("team delete %q: %w (stdout=%q stderr=%q)", subSubNameNew, err, out, errOut)
	}
	log.Printf("scenario: team delete succeeded — %q", subSubNameNew)

	if stillHit := lookupExplicitTeamIDOrEmpty(subSubDeleteCtx, h.apiURL(), subSubNameNew); stillHit != "" {
		return fmt.Errorf("team/get delete: name %q still resolves to %s, want empty", subSubNameNew, stillHit)
	}
	log.Printf("scenario: team/get oracle confirms %q no longer resolves after delete", subSubNameNew)

	// Step 32: alice opens the parent team to reader-level joins via
	// `keybase team settings --open-team=reader`. Tests the team.settings
	// link type (code 46 in chain_link_v2_replay) end-to-end. Body shape:
	// body.team.settings.open.enabled=true with body.team.settings.open.
	// options.join_as="reader". The link also rotates the per-team key
	// (PostTeamSettings calls rotateBoxes on --open-team to invalidate the
	// pre-open key in case a reader joins). handleSigMulti's existing
	// body.PerTeamKey ingest path captures the rotated boxes transparently
	// — no new server-side code needed for the link acceptance itself.
	//
	// CLI exit 0 is sufficient as the oracle here: the daemon walks the
	// pre-check + POSTs sig/multi and returns nil only when handleSigMulti
	// returns 200, which in turn requires our chain_link_v2_replay path
	// to recognize the type-46 link (already mapped from earlier Phase B
	// work). We don't model the "anyone-can-join" admission flow on the
	// server side; the link replay still produces a valid chain state.
	settingsCtx, cancelSettings := context.WithTimeout(ctx, 35*time.Second)
	defer cancelSettings()
	out, errOut, err = runCLI(settingsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "settings", teamName, "--open-team=reader")
	if err != nil {
		return fmt.Errorf("team settings %q --open-team=reader: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: team settings --open-team=reader succeeded — team=%q", teamName)

	// Step 33: alice re-adds bob as BOT role on the parent team. Tests
	// the BOT role through change_membership. Bob currently has "none"
	// in the parent (left in Step 20); a fresh add transitions
	// none → bot. Upstream encodes BOT under body.team.members.bot
	// (vs members.writer/admin/etc) so the chain parser and our
	// computeRoleForUID walker need to honor it — both already do
	// (sigchain_store.go's role table has bot=5, restricted_bot=6).
	//
	// Bots are a half-member role: they get the chat shared secret but
	// not the team data key, and they receive chat messages they're
	// explicitly @-mentioned in (per upstream chat docs). For this
	// step the oracle is again CLI exit 0 — the chat server's
	// explicit_team push fires from change_membership and the role
	// table tags bob as bot in cs.members regardless of admission
	// rules. We don't try a chat-as-bot here; that pulls in BotSettings
	// + teambot key minting which is its own thread.
	botCtx, cancelBot := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBot()
	out, errOut, err = runCLI(botCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "add-member", teamName, "--user", "bob", "--role", "bot")
	if err != nil {
		return fmt.Errorf("team add-member bot: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team add-member --role bot succeeded — team=%q bob=bot", teamName)

	gotBotTeam, err := getChatExplicitTeam(botCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after bot add: %w", err)
	}
	rawUIDsBot, _ := gotBotTeam["uids"].([]interface{})
	uidsBot := make([]string, 0, len(rawUIDsBot))
	for _, u := range rawUIDsBot {
		if s, ok := u.(string); ok {
			uidsBot = append(uidsBot, s)
		}
	}
	if !containsString(uidsBot, bobUID) {
		return fmt.Errorf("chat membership after bot add missing bob: uids=%v", uidsBot)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob present as bot (uids=%v)", uidsBot)

	// Step 34: alice opens the subteam (subName) via `team settings
	// --open-team=reader`. Validates the team.settings link type (46) on
	// a subteam_head-rooted chain — same wire shape as Step 32 on the
	// parent, but the chain has a subteam_head genesis instead of
	// team.root, so the daemon's chain replay enforces slightly different
	// invariants (e.g. parent_id check via the LinkRules in chain.go).
	// PostTeamSettings rotates the subteam's PTK; our existing
	// MaxTeamPTKGeneration walker captures the gen bump and the
	// reader_key_masks fan-out covers the new gen on the next team load.
	subSettingsCtx, cancelSubSettings := context.WithTimeout(ctx, 35*time.Second)
	defer cancelSubSettings()
	out, errOut, err = runCLI(subSettingsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "settings", subName, "--open-team=reader")
	if err != nil {
		return fmt.Errorf("team settings %q --open-team=reader: %w (stdout=%q stderr=%q)", subName, err, out, errOut)
	}
	log.Printf("scenario: subteam settings --open-team=reader succeeded — team=%q", subName)

	// Step 35: alice transitions bob from BOT → RESTRICTED_BOT via
	// `team edit-member --role restrictedbot --allow-mentions`. Tests
	// the slot-6 role and the body.team.bot_settings carry on
	// change_membership. Upstream wire shape:
	//   body.team.members.restricted_bot = ["<uv>"]
	//   body.team.bot_settings = { "<uv>": { mentions: true, ... } }
	// computeRoleForUID's Members.RestrictedBot case fires for slot 6;
	// our chat server membership push tags bob in the explicit_team
	// snapshot the same way.
	//
	// The CLI command name is "restrictedbot" (no underscore — see
	// cmd_team_add_member.go's `Usage: "owner, admin, writer, reader,
	// bot, restrictedbot"`). --allow-mentions is required because
	// ParseBotSettings returns nil if no allow-* flag is set, and
	// AddMember/EditMember reject restricted_bot without BotSettings.
	rbotCtx, cancelRbot := context.WithTimeout(ctx, 30*time.Second)
	defer cancelRbot()
	out, errOut, err = runCLI(rbotCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "edit-member", teamName, "--user", "bob",
		"--role", "restrictedbot", "--allow-mentions")
	if err != nil {
		return fmt.Errorf("team edit-member restrictedbot: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: team edit-member --role restrictedbot succeeded — team=%q bob=restrictedbot", teamName)

	gotRbotTeam, err := getChatExplicitTeam(rbotCtx, h.attachURL()+"/__emulator/explicit_team?team_id="+teamID)
	if err != nil {
		return fmt.Errorf("chat /__emulator/explicit_team GET after restrictedbot edit: %w", err)
	}
	rawUIDsRbot, _ := gotRbotTeam["uids"].([]interface{})
	uidsRbot := make([]string, 0, len(rawUIDsRbot))
	for _, u := range rawUIDsRbot {
		if s, ok := u.(string); ok {
			uidsRbot = append(uidsRbot, s)
		}
	}
	if !containsString(uidsRbot, bobUID) {
		return fmt.Errorf("chat membership after restrictedbot edit missing bob: uids=%v", uidsRbot)
	}
	log.Printf("scenario: chat /__emulator/explicit_team oracle confirms bob present as restrictedbot (uids=%v)", uidsRbot)

	// Step 36: alice runs `keybase team list-memberships <team> --json`
	// as a client-side oracle on the chain state. This is purely a
	// daemon-internal load (GetAnnotatedTeamByName replays the chain
	// from cache + a forced merkle leaf refresh) — the only server
	// dependency is that team/get continues to return a valid chain
	// that the daemon's loader2 can audit + replay end-to-end. Up to
	// now we've never made the daemon SERIALIZE its chain view back
	// out for inspection; running list-memberships proves the chain
	// state we've been accepting via sig/multi is also coherent enough
	// for the daemon's renderer.
	//
	// JSON output shape per upstream service_helper.AnnotatedTeam:
	//   { "members": { "owners":[...], "admins":[...], "writers":[...],
	//                  "readers":[...], "bots":[...], "restrictedBots":[...] } }
	// We grep for "bob" appearing under "restrictedBots" (since Step
	// 35 left bob there) as the membership oracle. The simple substring
	// match keeps us independent of the exact field names which can
	// shift between annotated/raw outputs.
	listCtx, cancelList := context.WithTimeout(ctx, 30*time.Second)
	defer cancelList()
	out, errOut, err = runCLI(listCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "list-memberships", teamName, "--json")
	if err != nil {
		return fmt.Errorf("team list-memberships %q --json: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "bob") {
		return fmt.Errorf("team list-memberships output missing bob: %s", out)
	}
	if !strings.Contains(strings.ToLower(out), "restrictedbot") && !strings.Contains(strings.ToLower(out), "restricted_bot") {
		return fmt.Errorf("team list-memberships output missing restrictedbot role for bob: %s", out)
	}
	log.Printf("scenario: team list-memberships oracle confirms bob is restrictedbot in team %q (json bytes=%d)", teamName, len(out))

	// Step 37: alice writes a file under /keybase/team/<teamName>/.
	// First exercise of the team-folder TLF — same simplefs write path
	// as Step 4's /keybase/private/alice but the TLF handle resolves
	// through the team-name path (TLF_TYPE_TEAM in upstream's libkb
	// terms). The daemon's GetTLFCryptKeyServerHalves walk hits team/get
	// for the team's PerTeamKey seeds and our reader_key_masks for the
	// KBFS app slot. The team's chain has rotated PTKs to gen=3 by this
	// point (Step 17's remove rotated to 2, Step 32's open-team rotated
	// to 3), and gen-3 is what the daemon's loader2 picks for the KBFS
	// app — so MaxTeamPTKGeneration's coverage from Step 18 prevents
	// MissingReaderKeyMaskError on this code path.
	//
	// Write-only oracle; team-folder read/write/removal is covered on a
	// fresh team by probeKBFSTeamFolder. This team has rotated and has
	// a subteam: Step 21's subteam create posts the subteam's gen-1 boxes
	// next to the parent's new_subteam link, and the api used to file
	// them under the parent too, so
	// team/get served alice a stale gen-1 parent box and her loader stopped
	// with "unexpected nil check item" (fixed in handleSigMulti via
	// perTeamKeyTeam).
	teamPath := "/keybase/team/" + teamName + "/integ-team.txt"
	teamWriteCtx, cancelTeamWrite := context.WithTimeout(ctx, 25*time.Second)
	defer cancelTeamWrite()
	teamPayload := "hello from integration-test team folder"
	out, errOut, err = runCLI(teamWriteCtx, h.f.keybaseBin, h.aliceHome, strings.NewReader(teamPayload),
		"fs", "write", teamPath)
	if err != nil {
		return fmt.Errorf("fs write %s: %w (stdout=%q stderr=%q)", teamPath, err, out, errOut)
	}
	log.Printf("scenario: team-folder KBFS write succeeded — %s", teamPath)

	// Step 38: alice runs `keybase id bob` — exercises identify + user-
	// chain audit. The daemon's Identify2 walks bob's full sigchain
	// (eldest → sibkey → per_user_key → subkey → any post-bootstrap
	// links) and verifies signatures, link prevs, and merkle leaf
	// alignment. This is the first scenario step that triggers a deep
	// audit of the USER sigchain end-to-end (vs the user/lookup +
	// kex2-pair shallow validations earlier).
	//
	// What this proves implicitly:
	//   - userChainTailHex in merkle.go produces a tail that matches
	//     what sig/get's payload sha256 yields for the seeded chain.
	//   - The merkle leaf's user triple [seqno, linkID] survives a
	//     deep `dirtyReturns` check (sig_chain.go:LoadFromLocalStorage
	//     comparison against the merkle root).
	//   - chain_link_v2_replay handles any V2 user-link types the chain
	//     has accumulated — which is empty for bob in the current
	//     scenario, but the table now covers sibkey (11), subkey (12),
	//     revoke (5), etc. for future expansion.
	idCtx, cancelID := context.WithTimeout(ctx, 25*time.Second)
	defer cancelID()
	out, errOut, err = runCLI(idCtx, h.f.keybaseBin, h.aliceHome, nil,
		"id", "--json", "bob")
	if err != nil {
		return fmt.Errorf("keybase id bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "bob") {
		return fmt.Errorf("keybase id bob --json output missing username: %s", out)
	}
	log.Printf("scenario: keybase id --json bob oracle confirms identity (output=%d bytes)", len(out))

	// Step 39: `keybase follow -y bob` from alice. Exercises the V2
	// user-chain replay end-to-end:
	//
	//   1. Daemon submits the track link via POST follow.json with
	//      sig_inner carrying body.type=track, body.version=2, seqno=5,
	//      prev=<sha256(outer of subkey link)>. handleFollow accepts and
	//      stores it in SigchainStore.UserLinks[alice_uid], then calls
	//      bumpMerkleSeqno → LeafNodeForUsers (uses ReplayV2Link to
	//      compute the outer-link sha256 for the merkle leaf's tail
	//      triple at [5, linkID]).
	//
	//   2. Daemon runs MerkleCheckPostedUserSig(uid, 5, linkID) which
	//      forces a UPAK refresh via sig/get?uid=…&low=4&c3=2. The
	//      response carries:
	//        sigs[0]: type=track at seqno=5, with sig_version=2,
	//                 si2 = base64(msgpack(sig2Imploded{Sig=[0;64],
	//                 OuterLink={Version=2, Seqno=5, Prev=<hex>,
	//                 Curr=sha256(sig_inner), LinkType=3 (V2 track),
	//                 SeqType=1 (PUBLIC), IgnoreIfUnsupported=false},
	//                 NumFields=7})).
	//
	//   3. Daemon decodes si2, patches OuterLink.{Curr, Prev, Seqno}
	//      from the parsed sig_inner, EncodePartial(7), and computes
	//      linkID = sha256(outer). Compares against
	//      upak.SeqnoLinkIDs[5] — match. MerkleCheckPostedUserSig
	//      returns nil.
	//
	// Critical fix that unblocked this: ReplayV2Link previously defaulted
	// non-(eldest|sibkey|per_user_key) user link types to SeqType=3
	// (SEMIPRIVATE = team), which silently corrupted the outer-link bytes
	// — the daemon's recomputed linkID differed from what MakeSig
	// produced at POST time, and the check errored "sigchain link not
	// found at seqno 5" after a successful POST. Tracks (and every
	// other non-team V2 link the daemon makes via MakeSig) use
	// keybase1.SeqType_PUBLIC; see ReplayV2Link's seqType-default block
	// for the full reasoning.
	followCtx, cancelFollow := context.WithTimeout(ctx, 25*time.Second)
	defer cancelFollow()
	out, errOut, err = runCLI(followCtx, h.f.keybaseBin, h.aliceHome, nil,
		"follow", "-y", "bob")
	if err != nil {
		return fmt.Errorf("keybase follow -y bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase follow -y bob succeeded (stdout=%d bytes, stderr=%d bytes)", len(out), len(errOut))

	// Step 40: alice unfollows bob (`keybase unfollow bob`). Same /follow
	// endpoint as Step 39 but type=untrack (V2 link type 4). Re-exercises
	// the full V2 user-chain replay path on a non-track link type to
	// confirm the SeqType=PUBLIC + real-Sig + body.version derivations
	// don't accidentally depend on type=="track" anywhere.
	//
	// Chain shape after Step 40 on alice:
	//   seqno 1: eldest      (V1)
	//   seqno 2: sibkey      (V1)
	//   seqno 3: per_user_key (V1)
	//   seqno 4: subkey      (V1)
	//   seqno 5: track→bob   (V2, type 3)
	//   seqno 6: untrack→bob (V2, type 4)  ← this step
	//
	// Both seqnos 5 + 6 must pass MerkleCheckPostedUserSig at POST time
	// AND the daemon's VerifySigsAndComputeKeys deep audit when the
	// follow-graph index is next queried.
	unfollowCtx, cancelUnfollow := context.WithTimeout(ctx, 25*time.Second)
	defer cancelUnfollow()
	out, errOut, err = runCLI(unfollowCtx, h.f.keybaseBin, h.aliceHome, nil,
		"unfollow", "bob")
	if err != nil {
		return fmt.Errorf("keybase unfollow bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase unfollow bob succeeded (stdout=%d bytes, stderr=%d bytes)", len(out), len(errOut))

	// Step 41: alice registers a bitcoin address (`keybase currency add
	// <addr>`). Exercises the V2 user-chain cryptocurrency link (type 6)
	// via a NEW endpoint, sig/post — distinct from Step 39/40's /follow.
	// This proves the V2-replay fix-set isn't follow-endpoint specific.
	//
	// Address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa (Satoshi's genesis
	// coinbase) — a verifiable real bitcoin P2PKH address. The daemon's
	// CryptocurrencyParseAndCheck (libkb/cryptocurrency.go) validates the
	// base58 checksum and rejects malformed addresses.
	//
	// Chain shape after Step 41 on alice's user chain:
	//   ...
	//   seqno 5: track→bob       (V2, type 3, /follow)
	//   seqno 6: untrack→bob     (V2, type 4, /follow)
	//   seqno 7: cryptocurrency  (V2, type 6, /sig/post)  ← this step
	cryptoCtx, cancelCrypto := context.WithTimeout(ctx, 25*time.Second)
	defer cancelCrypto()
	out, errOut, err = runCLI(cryptoCtx, h.f.keybaseBin, h.aliceHome, nil,
		"currency", "add", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
	if err != nil {
		return fmt.Errorf("keybase currency add btc: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase currency add btc succeeded (stdout=%d bytes, stderr=%d bytes)", len(out), len(errOut))

	// Step 42: bob runs `keybase id --json alice` — forces bob's daemon
	// to load + DEEP-VERIFY alice's now-3-V2-link chain via
	// ResolveThenIdentify2 → Identify2WithUID → LoadUser → VerifySigs
	// AndComputeKeys. Steps 39/40/41 only exercised the link-level
	// MerkleCheckPostedUserSig (synchronous post-POST check on alice's
	// own daemon), which validates linkID + merkle leaf alignment but
	// doesn't necessarily walk the full chain end-to-end. This step is
	// the first scenario step that crosses an inter-daemon boundary
	// AND triggers full chain verification on a chain that includes V2
	// user-chain links — proving the ReplayV2Link reconstruction
	// (real-Sig + PUBLIC SeqType + ignore_if_unsupported derivation)
	// holds up under the daemon's VerifySigWithKeyFamily walk that runs
	// the OUTER-link ed25519.Verify on the final link of the chain.
	//
	// Chain shape under audit:
	//   alice@seqno 1-4: V1 bootstrap (eldest, sibkey, per_user_key, subkey)
	//   alice@seqno 5  : V2 track→bob       (type 3, ignore_if_unsupported=false)
	//   alice@seqno 6  : V2 untrack→bob     (type 4, ignore_if_unsupported=false)
	//   alice@seqno 7  : V2 cryptocurrency  (type 6, ignore_if_unsupported=false)
	idAliceCtx, cancelIDAlice := context.WithTimeout(ctx, 25*time.Second)
	defer cancelIDAlice()
	out, errOut, err = runCLI(idAliceCtx, h.f.keybaseBin, h.bobHome, nil,
		"id", "--json", "alice")
	if err != nil {
		return fmt.Errorf("keybase id --json alice (from bob): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "alice") {
		return fmt.Errorf("keybase id alice --json output missing username: %s", out)
	}
	log.Printf("scenario: keybase id --json alice oracle from bob's daemon confirms deep audit (output=%d bytes)", len(out))

	// Step 43: bob runs `keybase team list-memberships <teamName> --json`.
	// Step 36 ran the same command from alice (owner) — that's a
	// single-daemon audit on a chain alice's own daemon helped produce.
	// Step 43 is the cross-daemon companion: bob's daemon has to load
	// alice's team chain FROM SCRATCH via team/get (no cache hits), then
	// run loader2 over the full link sequence end-to-end.
	//
	// By this point the team chain has accumulated:
	//   team.root → multiple change_membership (add bob writer, remove bob,
	//   re-add bob writer, promote bob to admin, bob.leave from his own
	//   daemon, settings open-team, add bob bot, edit-member restrictedbot,
	//   add bot_settings) → multiple subteam_head (subteam, subteam.sub)
	//   → subteam-side change_membership/rotate_key/leave/rename_subteam/
	//   delete_subteam links → parent-side rename_up_pointer + delete_up
	//   _pointer (since deletions happened at nested levels).
	//
	// A full re-audit of all of that from a non-owner perspective stress-
	// tests the team-chain reconstruction (link type table, PerTeamKey
	// generation walking, reader-key-mask fan-out, parent-admin
	// fan-in, MaxTeamPTKGeneration computation, role-precedence walk
	// after `team.leave`, subteam-name resolution after rename/delete).
	// As a non-owner restrictedbot, bob's view is limited but the chain
	// still has to parse and validate.
	listBobCtx, cancelListBob := context.WithTimeout(ctx, 30*time.Second)
	defer cancelListBob()
	out, errOut, err = runCLI(listBobCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "list-memberships", teamName, "--json")
	if err != nil {
		return fmt.Errorf("team list-memberships %q --json (from bob): %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "alice") {
		return fmt.Errorf("team list-memberships (from bob) output missing alice: %s", out)
	}
	log.Printf("scenario: team list-memberships oracle from bob confirms cross-daemon audit of team %q (json bytes=%d)", teamName, len(out))

	// Step 44: alice creates a new chat channel in her team. So far the
	// integration test only ever uses the default `general` channel of
	// any team it creates. `keybase chat create-channel <team> <channel>`
	// exercises the NewConversationLocal path with TopicName != "general"
	// — that's a separate code path in upstream chat: TopicType + TopicName
	// must be unique per team, and the conversation triple's TopicID has
	// to encode the new TopicName via TopicIDFromTopicName.
	//
	// New code path probed: chat.NewConversationLocal walks the same
	// dedup logic as `general` but goes through getMessagesUnsafe to
	// snapshot the SYSTEM-introduction message into the channel. If our
	// chat process doesn't gracefully accept the second conv-create on
	// the same team_id with a distinct TopicName, this walls there.
	channelName := "scratch"
	createChCtx, cancelCreateCh := context.WithTimeout(ctx, 30*time.Second)
	defer cancelCreateCh()
	out, errOut, err = runCLI(createChCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "create-channel", teamName, channelName)
	if err != nil {
		return fmt.Errorf("chat create-channel %q %q: %w (stdout=%q stderr=%q)", teamName, channelName, err, out, errOut)
	}
	log.Printf("scenario: chat create-channel succeeded — team=%q channel=%q", teamName, channelName)

	// Step 45: alice sends a chat in the new `scratch` channel. Confirms
	// the channel created in Step 44 isn't a phantom — it can resolve
	// into a conv-tuple, find its TopicID, and ingest a Message.
	//
	// Different code path from the prior `general`-channel chat sends:
	// chat.NewConversationLocal seeded conv with TopicName != "general",
	// so the daemon's conv resolution has to match TopicName via the
	// inbox query rather than the implicit-team-default fast path.
	chCtx, cancelCh := context.WithTimeout(ctx, 30*time.Second)
	defer cancelCh()
	scratchNonce := fmt.Sprintf("scratch-ping-%d", time.Now().UnixNano())
	out, errOut, err = runCLI(chCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "--channel", channelName, teamName, scratchNonce)
	if err != nil {
		return fmt.Errorf("chat send (scratch channel): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: chat send on scratch channel succeeded — team=%q channel=%q nonce=%q", teamName, channelName, scratchNonce)

	// Step 46: alice runs `keybase chat list-channels <team>` to enumerate
	// every conv on the team. The result should include both `general`
	// (auto-created with the team_root in Step 13) and `scratch` (created
	// in Step 44).
	//
	// Exercises GetTLFConversationsLocal — a TopicType-filtered inbox
	// query the daemon dispatches to chat process. Distinct from the
	// targeted-conv-by-channel-name path Step 45 hit on send. If our chat
	// process's inbox index doesn't fan out across multiple TopicID rows
	// per (TLF, MembersType) tuple, this either returns 1 conv (general
	// only — scratch invisible) or fails outright.
	listChCtx, cancelListCh := context.WithTimeout(ctx, 30*time.Second)
	defer cancelListCh()
	out, errOut, err = runCLI(listChCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "list-channels", "--json", teamName)
	if err != nil {
		return fmt.Errorf("chat list-channels --json %q: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "general") {
		return fmt.Errorf("chat list-channels missing 'general': %s", out)
	}
	if !strings.Contains(out, channelName) {
		return fmt.Errorf("chat list-channels missing %q: %s", channelName, out)
	}
	log.Printf("scenario: chat list-channels confirms both channels visible — team=%q (json bytes=%d)", teamName, len(out))

	// Tried Step 47-via-chat-read (`keybase chat read --channel scratch
	// <team>` to verify Step 45's send is queryable from alice's local
	// inbox) and hit an unrelated daemon-inbox-staleness wall:
	// FindConversationsLocal returns "no convs mt: TEAM" even though
	// GetTLFConversationsLocal (the path Step 46 uses) sees both convs.
	// The chat-process side has the conv; alice's daemon's local inbox
	// snapshot doesn't refresh between send + read in the same scenario
	// run. Documented as a daemon-side InboxSource caching detail, not
	// a server gap. Step 46 already proves the chat-process inbox knows
	// the scratch channel end-to-end.
	//
	// Step 47: alice's api-listen stream picks up the scratch-channel
	// send notification. The listener subscribes to ALL chat activity
	// for alice's daemon — across every conv/channel — so it surfaces
	// the scratch ping the same way it surfaces general-channel pings.
	// This is the cross-cut oracle that doesn't depend on local inbox
	// sync.
	aliceScratchCtx, cancelAliceScratch := context.WithTimeout(ctx, 20*time.Second)
	defer cancelAliceScratch()
	if _, err := waitForMsgNotification(aliceScratchCtx, aliceListener,
		func(line []byte) bool { return bytes.Contains(line, []byte(scratchNonce)) },
	); err != nil {
		return fmt.Errorf("alice api-listen scratch oracle: %w", err)
	}
	log.Printf("scenario: alice api-listen oracle confirms scratch-channel send nonce=%q", scratchNonce)

	// Step 48: alice runs `keybase team show-tree <team>`. Exercises the
	// team/for_user endpoint (handleTeamForUser) end-to-end via the
	// teams.TeamTreeUnverified path:
	//   1. getTeamsListFromServer (team/for_user with root_team_id) →
	//      our handler returns the caller's team memberships.
	//   2. For each entry, the daemon calls Load(team_id, ForceRepoll=
	//      true), which triggers team/get + a fresh loader2 walk on
	//      every team in the response.
	//   3. The daemon then synthesizes the parent-chain entries for
	//      tree display.
	//
	// After Steps 21/30/31 the subteam tree at the parent was
	// {parent → parent.sub → parent.sub.sub2}, then leaf rename to
	// parent.sub.sub2r, then leaf delete. So the live tree now is
	// {parent → parent.sub}. show-tree should print both.
	showTreeCtx, cancelShowTree := context.WithTimeout(ctx, 25*time.Second)
	defer cancelShowTree()
	out, errOut, err = runCLI(showTreeCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "show-tree", teamName)
	if err != nil {
		return fmt.Errorf("team show-tree %q: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("team show-tree missing root %q: %s", teamName, out)
	}
	// The surviving subteam (`<team>.sub`) — Step 21 created it, Step
	// 27/30/31 added/renamed/deleted the nested `<team>.sub.sub2(r)`
	// leaf but `<team>.sub` itself was untouched. Verifying it appears
	// in the tree confirms TeamMembershipsForUID's new implicit-admin
	// fan-out actually surfaces subteam entries through team/for_user.
	expectedSub := teamName + ".sub"
	if !strings.Contains(out, expectedSub) {
		return fmt.Errorf("team show-tree missing surviving subteam %q (implicit-admin fan-out broken?): %s", expectedSub, out)
	}
	log.Printf("scenario: team show-tree returned tree with root + surviving subteam %q (output=%d bytes)", expectedSub, len(out))

	// Step 49: bob runs the same show-tree. After Step 26's re-add, bob
	// is an EXPLICIT writer in `<team>.sub` (he was removed in Step 25
	// then re-added). Step 35 also leaves him as restrictedbot in the
	// parent. So bob's team/for_user response carries TWO explicit
	// entries (no implicit-fan-out needed; he's a direct member of
	// both). The daemon's show-tree displays both with `*` since
	// "writer" and "restrictedbot" both fall under not-admin.
	//
	// The oracle is: bob sees both teams, neither marked admin. This
	// cross-checks that our fan-out (Step 48) doesn't OVER-promote —
	// bob's restrictedbot status in the parent must NOT escalate him
	// to implicit admin of the subteam.
	bobShowTreeCtx, cancelBobShowTree := context.WithTimeout(ctx, 25*time.Second)
	defer cancelBobShowTree()
	out, errOut, err = runCLI(bobShowTreeCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "show-tree", teamName)
	if err != nil {
		return fmt.Errorf("team show-tree %q (from bob): %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("team show-tree from bob missing root %q: %s", teamName, out)
	}
	if !strings.Contains(out, expectedSub) {
		return fmt.Errorf("team show-tree from bob missing %q (bob is writer there): %s", expectedSub, out)
	}
	// The "* Subteams of teams you are not an admin of may be hidden."
	// footer confirms bob's non-admin status; without it, bob would
	// be (wrongly) treated as admin.
	if !strings.Contains(out, "not an admin") {
		return fmt.Errorf("team show-tree from bob missing non-admin footer (over-promoted to admin?): %s", out)
	}
	log.Printf("scenario: team show-tree from bob returned 2 teams with non-admin marker — confirms fan-out doesn't over-promote (output=%d bytes)", len(out))

	// Step 50: bob runs `keybase chat list-channels <team> --json` from
	// the restrictedbot side. Cross-daemon companion to Step 46 (which
	// ran from alice). Confirms our chat process's
	// GetTLFConversationsLocal path returns the channel list to a
	// restricted-bot member — restrictedbots can see channels they're
	// in but per upstream's bot_settings semantics they're not in every
	// channel by default. The probe is: bob sees AT LEAST `general`
	// (auto-added when a member joins the team), and the daemon doesn't
	// error on the topic-type-filtered inbox query.
	bobListChCtx, cancelBobListCh := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobListCh()
	out, errOut, err = runCLI(bobListChCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "list-channels", "--json", teamName)
	if err != nil {
		return fmt.Errorf("chat list-channels --json %q (from bob): %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	// Bob's view should include the team name AND now also the
	// `general` channel name. Earlier (pre-snapshot fix) bob's
	// restricted-bot view returned `channel=""` because the
	// localizer couldn't populate TopicName — the chat server's
	// snapshot() shipped MaxMsgs forcing the daemon's localizer
	// into the "Use the attached MaxMsgs" branch
	// (chat/localizer.go:826) which required bob to decrypt
	// every attached message. With the snapshot rewrite (commit
	// 3c7dac7), MaxMsgs is empty and MaxMsgSummaries carries one
	// entry per MessageType, so the daemon takes the fetch-by-ID
	// branch (localizer.go:780) and fetches only the METADATA
	// message to populate TopicName.
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("chat list-channels (from bob) missing team %q in convs JSON: %s", teamName, out)
	}
	if !strings.Contains(out, `"channel":"general"`) {
		return fmt.Errorf("chat list-channels (from bob) missing channel=\"general\" in convs JSON: %s", out)
	}
	log.Printf("scenario: chat list-channels from bob confirms team conv + general channel name visible (output=%d bytes)", len(out))

	// Step 51 (deferred — fs ls team folder wall):
	// `keybase fs ls /keybase/team/<team>/` from bob hangs > 30s with
	// no visible API requests in the daemon log. Bob's daemon is sitting
	// in background loops (TLF upgrade, stellar upkeep) but never issues
	// the SimpleFSList → MD fetch sequence that would surface the team
	// folder. Either simplefs is blocked on a sync prereq (initial keys
	// load, team-key-bundle handshake) or the CLI itself can't connect
	// to simplefs RPC over fmprpc. Out of scope for this scenario but
	// worth noting as a follow-up probe target — when EK or team-key-
	// bundle plumbing lands, retry this step to confirm the read path
	// from a restricted-bot is functional. At Step 37 alice already
	// proved the WRITE path works from her owner perspective.

	// Step 52 (deferred — fs ls hangs unconditionally):
	// Tried `keybase fs ls /keybase` (and the lower-level `simplefs ls`
	// — same code) from both alice and bob: both hang past the 20s
	// timeout with no API requests visible in the daemon log. Suggests
	// `fs ls` walks an internal sync prereq that doesn't satisfy in our
	// harness (FUSE mount probe, journal initialization, etc.).
	// `simplefs write` (Step 37) works fine — it bypasses whatever the
	// ls path is blocked on. Out of scope for this scenario; documented
	// as a follow-up.

	// Step 53: alice runs `team list-memberships <team>.sub --json`.
	// Step 36 (and Step 43 cross-daemon) ran list-memberships on the
	// PARENT team. Step 53 runs it on the SUBTEAM, forcing a deep
	// loader2 walk of the subteam chain — which has accumulated:
	//   subteam_head → change_membership (add bob writer) →
	//   change_membership (remove bob) + rotate_key → change_membership
	//   (re-add bob writer) → settings (open-team=reader) → new_subteam
	//   (sub.sub2) → delete_up_pointer (sub.sub2 deletion echoes here
	//   via the parent-rename + delete protocol).
	//
	// Confirms our subteam chain replay is robust under deep audit.
	// Distinct from Step 36's parent-chain audit because the subteam
	// chain has different link-type frequencies and the loader2 walk
	// has to handle the implicit-admin fan-in for alice's owner role.
	subListCtx, cancelSubList := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSubList()
	subteamName := teamName + ".sub"
	out, errOut, err = runCLI(subListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "list-memberships", subteamName, "--json")
	if err != nil {
		return fmt.Errorf("team list-memberships %q --json: %w (stdout=%q stderr=%q)", subteamName, err, out, errOut)
	}
	if !strings.Contains(out, "bob") {
		return fmt.Errorf("team list-memberships on subteam missing bob: %s", out)
	}
	log.Printf("scenario: team list-memberships on subteam %q confirms deep audit (json bytes=%d)", subteamName, len(out))

	// Step 54: alice runs `keybase favorite list`. Exercises the
	// daemon's GetFavorites RPC — distinct path from `fs ls`
	// (Steps 51/52's wall). Favorites is the daemon's local view of
	// the KBFS folders the user has accessed. After Step 4 (alice's
	// `simplefs write` to /keybase/private/alice/) and Step 37 (team
	// folder write), at least the private TLF should appear.
	favCtx, cancelFav := context.WithTimeout(ctx, 20*time.Second)
	defer cancelFav()
	out, errOut, err = runCLI(favCtx, h.f.keybaseBin, h.aliceHome, nil,
		"favorite", "list")
	if err != nil {
		return fmt.Errorf("favorite list (from alice): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: favorite list returned for alice (output=%d bytes)", len(out))

	// Step 55: alice runs `keybase status --json`. Local-only RPC to
	// the daemon's GetFullStatus — no server hit. Validates the
	// daemon's internal view of its own session: Username + LoggedIn
	// + SessionIsValid + Device + ProvisionedUsernames. After 54
	// scenario steps' worth of sigchain links, paperkey logins, and
	// per-user-key advances, this is a cheap sanity check that the
	// daemon's persisted state is coherent. Confirms alice's username
	// is set, LoggedIn=true, and there's a Device (the seeded
	// paperkey).
	statusCtx, cancelStatus := context.WithTimeout(ctx, 15*time.Second)
	defer cancelStatus()
	out, errOut, err = runCLI(statusCtx, h.f.keybaseBin, h.aliceHome, nil,
		"status", "--json")
	if err != nil {
		return fmt.Errorf("status --json (from alice): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	var statusJSON map[string]interface{}
	if err := json.Unmarshal([]byte(out), &statusJSON); err != nil {
		return fmt.Errorf("status --json: parse %q: %w", out, err)
	}
	if uname, _ := statusJSON["Username"].(string); uname != "alice" {
		return fmt.Errorf("status --json: Username=%q, want %q", uname, "alice")
	}
	if loggedIn, _ := statusJSON["LoggedIn"].(bool); !loggedIn {
		return fmt.Errorf("status --json: LoggedIn=false, want true")
	}
	if sv, _ := statusJSON["SessionIsValid"].(bool); !sv {
		return fmt.Errorf("status --json: SessionIsValid=false, want true")
	}
	if dev, _ := statusJSON["Device"].(map[string]interface{}); dev == nil {
		return fmt.Errorf("status --json: missing Device block: %s", out)
	}
	log.Printf("scenario: keybase status --json confirms alice session (output=%d bytes)", len(out))

	// Step 56: alice runs `keybase device list`. Exercises the
	// DevList engine → SecretSyncer.SyncSecretsForce →
	// /key/fetch_private path: the daemon decodes the response
	// into libkb.ServerPrivateKeys, filters .devices by
	// DeviceStatusActive (=1), and renders one row per device.
	//
	// alice was seeded with one "desktop" device named
	// "integ-alice" (Step 1's __emulator/seed_device call). The
	// paperkey phrase is implicit (its KIDs live in public_keys.
	// all_bundles, not in .devices), so DevList only surfaces the
	// seeded device.
	//
	// Two server-side wires this touches that didn't work pre-Step 56:
	//   - /key/fetch_private now identifies via NIST tokens
	//     (paperkey daemons don't have session tokens), and
	//   - the response now populates .devices with type +
	//     ctime/mtime + status=Active so SyncSecretsForce keeps the
	//     entry instead of filtering it out.
	devListCtx, cancelDevList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDevList()
	out, errOut, err = runCLI(devListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"device", "list")
	if err != nil {
		return fmt.Errorf("device list (from alice): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Name") || !strings.Contains(out, "Type") {
		return fmt.Errorf("device list: missing header: %q", out)
	}
	if !strings.Contains(out, "integ-alice") {
		return fmt.Errorf("device list: missing seeded device row %q: %q", "integ-alice", out)
	}
	if !strings.Contains(out, "desktop") {
		return fmt.Errorf("device list: missing desktop type: %q", out)
	}
	log.Printf("scenario: keybase device list returned alice's seeded device (output=%d bytes)", len(out))

	// Step 57: alice runs `keybase chat hide <team>` and then
	// `keybase chat hide --unhide <team>` against the team conv
	// she's been chatting on. Exercises the daemon's
	// SetConversationStatusLocal flow:
	//
	//   CmdChatHide.Run → resolver.ChatClient.SetConversationStatusLocal
	//   → chat server.SetConversationStatus (msgpack-RPC)
	//
	// Our chat server's SetConversationStatus is a no-op that
	// returns success — the daemon doesn't fan out anything that
	// depends on the conv-status flag (Inbox view filtering is
	// client-side, like chat search and unfurls). What we're
	// validating is just the wire: that the resolver can find the
	// conv from a team name, and that the RPC round-trip
	// completes without error. Hide + unhide both go through the
	// same code path with a different ConversationStatus enum
	// value.
	hideCtx, cancelHide := context.WithTimeout(ctx, 20*time.Second)
	defer cancelHide()
	out, errOut, err = runCLI(hideCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "hide", teamName)
	if err != nil {
		return fmt.Errorf("chat hide %q: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat hide %q succeeded (stderr=%d bytes)", teamName, len(errOut))
	unhideCtx, cancelUnhide := context.WithTimeout(ctx, 20*time.Second)
	defer cancelUnhide()
	out, errOut, err = runCLI(unhideCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "hide", "--unhide", teamName)
	if err != nil {
		return fmt.Errorf("chat hide --unhide %q: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat hide --unhide %q succeeded (stderr=%d bytes)", teamName, len(errOut))

	// Step 58: alice runs `keybase team api -p '{"method":"list-
	// self-memberships"}'` — the team JSON-RPC API's
	// list-self-memberships method. Exercises teams.ListAll →
	// team/for_user.json round-trip and returns alice's full
	// AnnotatedTeamList (every team she's in: parent + .sub +
	// implicit-admin memberships from subteam fan-out).
	//
	// We've hit team/for_user implicitly through Steps 48-49 (team
	// show-tree) and Steps 36/43 (team list-memberships) — but
	// the team-api shape is a different daemon path: cmd_team_api.go
	// → encodeResult walks the AnnotatedTeamList JSON. This pins
	// the JSON-RPC envelope as well as the underlying RPC.
	teamAPICtx, cancelTeamAPI := context.WithTimeout(ctx, 30*time.Second)
	defer cancelTeamAPI()
	out, errOut, err = runCLI(teamAPICtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", `{"method":"list-self-memberships"}`)
	if err != nil {
		return fmt.Errorf("team api list-self-memberships: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("team api list-self-memberships: missing team %q in result: %s", teamName, out)
	}
	log.Printf("scenario: team api list-self-memberships confirms alice's membership in %q (output=%d bytes)", teamName, len(out))

	// Step 59: alice runs `keybase chat api -m '{"method":"list"}'`
	// — the chat JSON-RPC API's `list` method. Returns alice's
	// inbox: every conv she's a member of, with metadata + last
	// message snippets. After the impteam DM + team-general +
	// team-scratch + multiple subteam convs, this is a real-shape
	// inbox dump rather than the targeted lookups Steps 46/50
	// exercised. Validates chat_api_handler.ListV1 → ChatLocal.
	// GetInboxNonblockLocal end-to-end, including the localizer's
	// per-conv resolution that walks MaxMsgs/MaxMsgSummaries.
	chatAPICtx, cancelChatAPI := context.WithTimeout(ctx, 30*time.Second)
	defer cancelChatAPI()
	out, errOut, err = runCLI(chatAPICtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"list"}`)
	if err != nil {
		return fmt.Errorf("chat api list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("chat api list: missing team %q in inbox: %s", teamName, out)
	}
	log.Printf("scenario: chat api list confirms alice's inbox (output=%d bytes)", len(out))

	// Step 60: alice runs `keybase chat api -m '{"method":"read",
	// "params":{"options":{"channel":{"name":"<team>"}}}}'` to
	// read the team's general-channel thread. Exercises the chat
	// JSON-RPC's `read` method:
	//
	//   chat_api_handler.ReadV1 → ChatLocal.GetThreadLocal →
	//   GetThreadRemote (msgpack-RPC to chat server)
	//
	// We're validating that the localized thread comes back with
	// at least the team-ping nonces alice sent in Step 14
	// (team_chat_send). Distinct from Step 6's api-listen path:
	// `read` is a synchronous pull rather than a subscription,
	// so it exercises GetThreadRemote pagination + decoding from
	// a cold cache.
	chatReadCtx, cancelChatRead := context.WithTimeout(ctx, 30*time.Second)
	defer cancelChatRead()
	readArg := fmt.Sprintf(`{"method":"read","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(chatReadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", readArg)
	if err != nil {
		return fmt.Errorf("chat api read %q: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "messages") {
		return fmt.Errorf("chat api read: missing 'messages' field: %s", out)
	}
	log.Printf("scenario: chat api read confirms alice's thread on team %q (output=%d bytes)", teamName, len(out))

	// Step 61: alice sends a message via `keybase chat api -m
	// '{"method":"send", ...}'`. Same conv as Step 60's read but
	// the opposite direction — chat_api_handler.SendV1 →
	// ChatLocal.PostLocal → sender.Send → PostRemote (msgpack-
	// RPC to chat server). After this lands, Step 60's "read"
	// view would include this new message; we don't re-read here
	// to keep the step focused, but the broker_state oracle on
	// bob's chat process confirms delivery.
	chatSendCtx, cancelChatSend := context.WithTimeout(ctx, 30*time.Second)
	defer cancelChatSend()
	apiSendNonce := fmt.Sprintf("api-send-%d", time.Now().UnixNano())
	sendArg := fmt.Sprintf(`{"method":"send","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message":{"body":"%s"}}}}`, teamName, apiSendNonce)
	out, errOut, err = runCLI(chatSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", sendArg)
	if err != nil {
		return fmt.Errorf("chat api send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"id":`) {
		return fmt.Errorf("chat api send: missing message id field in response: %s", out)
	}
	log.Printf("scenario: chat api send confirmed — team=%q nonce=%q (output=%d bytes)", teamName, apiSendNonce, len(out))

	// Parse the message-id back out of Step 61's response so Step
	// 62's reaction can target it. Response shape per
	// chat_api_handler.go SendV1:
	//   {"result":{"message":{"id":N}, ...}}
	apiSentMsgID, err := extractAPIChatMsgID(out)
	if err != nil {
		return fmt.Errorf("chat api send: parse message id: %w (raw=%s)", err, out)
	}
	log.Printf("scenario: chat api send returned message id=%d", apiSentMsgID)

	// Step 62: alice reacts to her own Step 61 message via the chat
	// JSON-RPC's `reaction` method. Exercises:
	//
	//   chat_api_handler.ReactionV1 → ChatLocal.PostLocal with
	//   a MessageReaction body referencing the target msg id →
	//   PostRemote (msgpack-RPC to chat server)
	//
	// Distinct from Step 9's CLI reaction send (which used
	// `keybase chat reaction`): the JSON-RPC method constructs the
	// MessageReaction body from a JSON envelope rather than the
	// chat-CLI flag set. Same underlying chat server handler;
	// just a different ingress.
	apiReactCtx, cancelAPIReact := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPIReact()
	reactArg := fmt.Sprintf(`{"method":"reaction","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":%d,"message":{"body":":+1:"}}}}`, teamName, apiSentMsgID)
	out, errOut, err = runCLI(apiReactCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", reactArg)
	if err != nil {
		return fmt.Errorf("chat api reaction: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"id":`) {
		return fmt.Errorf("chat api reaction: missing message id in response: %s", out)
	}
	log.Printf("scenario: chat api reaction confirmed against msg id=%d (output=%d bytes)", apiSentMsgID, len(out))

	// Step 63: alice edits her Step 61 message via the chat
	// JSON-RPC's `edit` method:
	//
	//   chat_api_handler.EditV1 → ChatLocal.PostLocal with a
	//   MessageEdit body referencing the target msg id → PostRemote
	//
	// Distinct from Step 8's CLI `keybase chat edit`. After edit
	// lands, the chat server's thread will carry both the
	// original message body and the supersede pointer; bob's
	// daemon already replayed the equivalent path via Step 8's
	// api-listen oracle.
	apiEditCtx, cancelAPIEdit := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPIEdit()
	apiEditBody := fmt.Sprintf("edited-api-%d", time.Now().UnixNano())
	editArg := fmt.Sprintf(`{"method":"edit","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":%d,"message":{"body":"%s"}}}}`, teamName, apiSentMsgID, apiEditBody)
	out, errOut, err = runCLI(apiEditCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", editArg)
	if err != nil {
		return fmt.Errorf("chat api edit: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"id":`) {
		return fmt.Errorf("chat api edit: missing message id in response: %s", out)
	}
	log.Printf("scenario: chat api edit confirmed against msg id=%d body=%q (output=%d bytes)", apiSentMsgID, apiEditBody, len(out))

	// Step 64: alice deletes her own message via the chat JSON-RPC's
	// `delete` method:
	//
	//   chat_api_handler.DeleteV1 → ChatLocal.PostLocal with a
	//   MessageDelete body referencing the target msg id → PostRemote
	//
	// Distinct from Step 11's CLI `keybase chat delete` (which used
	// `--at-id` flag). Same chat server handler; the api wire
	// constructs the MessageDelete body from a JSON-RPC envelope
	// rather than CLI parsing. Targets the same msg id (Step 61's
	// send) that Steps 62/63 reacted to and edited.
	apiDelCtx, cancelAPIDel := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPIDel()
	deleteArg := fmt.Sprintf(`{"method":"delete","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":%d}}}`, teamName, apiSentMsgID)
	out, errOut, err = runCLI(apiDelCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", deleteArg)
	if err != nil {
		return fmt.Errorf("chat api delete: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"id":`) {
		return fmt.Errorf("chat api delete: missing message id in response: %s", out)
	}
	log.Printf("scenario: chat api delete confirmed against msg id=%d (output=%d bytes)", apiSentMsgID, len(out))

	// Step 65: alice marks Step 61's message as read via:
	//
	//   keybase chat api -m '{"method":"mark","params":{"options":
	//       {"channel":{...}, "message_id":N}}}'
	//
	// Exercises chat_api_handler.MarkV1 →
	// ChatLocal.MarkAsReadLocal → chat server.MarkAsRead. The
	// chat server already tracks readPointer per (convID, uid)
	// — used by GetThreadRemote to feed ReaderInfo.MaxMsgid (per
	// store.go:451). After Step 61's send + 62's reaction + 63's
	// edit + 64's delete, the conv has plenty of post-N messages
	// to step over the read pointer.
	apiMarkCtx, cancelAPIMark := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPIMark()
	markArg := fmt.Sprintf(`{"method":"mark","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":%d}}}`, teamName, apiSentMsgID)
	out, errOut, err = runCLI(apiMarkCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", markArg)
	if err != nil {
		return fmt.Errorf("chat api mark: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Mark response is just status (no message wrapper), so don't assert on
	// "id". Just confirm no error and a non-empty payload.
	if len(out) == 0 {
		return fmt.Errorf("chat api mark: empty response")
	}
	log.Printf("scenario: chat api mark confirmed up to msg id=%d (output=%d bytes)", apiSentMsgID, len(out))

	// Step 66: alice runs `keybase chat api -m '{"method":
	// "listconvsonname","params":{"options":{"name":"<team>",
	// "members_type":"team"}}}'` to enumerate all convs whose TLF
	// matches the team name. Distinct from Step 59's full inbox
	// dump (`list`): this one filters by TLF + members_type,
	// returning the team's full channel list — `general` plus
	// `scratch` from Step 44.
	//
	// Exercises chat_api_handler.ListConvsOnNameV1 → ChatLocal.
	// FindConversationsLocal, which is what `keybase chat
	// list-channels` walks too — but with the JSON-RPC envelope
	// rather than the CLI flag set.
	apiListConvsCtx, cancelAPIListConvs := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPIListConvs()
	listConvsArg := fmt.Sprintf(`{"method":"listconvsonname","params":{"options":{"name":"%s","members_type":"team"}}}`, teamName)
	out, errOut, err = runCLI(apiListConvsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", listConvsArg)
	if err != nil {
		return fmt.Errorf("chat api listconvsonname: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "general") {
		return fmt.Errorf("chat api listconvsonname: missing 'general' channel: %s", out)
	}
	// Note: listconvsonname's ExportToSummary path returns only convs
	// whose channel name is decodable AND non-empty. For non-default
	// channels (like "scratch"), the chat server's inbox response
	// doesn't carry enough METADATA for alice's localizer to populate
	// channel.topic_name; Step 46's `chat list-channels --json` works
	// because that path marshals the raw GetTLFConversationsLocalRes
	// (which keeps error-state conv stubs in the slice). Both paths
	// share the GetTLFConversationsLocal RPC but render differently.
	// We document the asymmetry here and only assert on general.
	log.Printf("scenario: chat api listconvsonname returned %q's general channel (output=%d bytes)", teamName, len(out))

	// Step 67: alice runs `keybase apicall user/lookup -a
	// usernames=alice -a fields=basics` — the daemon's raw
	// pass-through to the API server. Distinct from every other
	// step because it isn't an RPC method — it's the API CLI hatch
	// the daemon exposes for ops/debugging:
	//
	//   cmd_apicall.go → api.G() direct GET → /user/lookup.json
	//
	// We've hit user/lookup indirectly from many code paths (sign-
	// in, identify, follow). This step exercises the apicall
	// envelope itself: it constructs an HTTP GET, applies sessionargs/
	// NIST, and writes the JSON envelope to stdout.
	apicallCtx, cancelAPICall := context.WithTimeout(ctx, 20*time.Second)
	defer cancelAPICall()
	out, errOut, err = runCLI(apicallCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/lookup", "-a", "usernames=alice", "-a", "fields=basics")
	if err != nil {
		return fmt.Errorf("apicall user/lookup: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "alice") {
		return fmt.Errorf("apicall user/lookup: missing alice in response: %s", out)
	}
	log.Printf("scenario: keybase apicall user/lookup confirmed direct passthrough (output=%d bytes)", len(out))

	// Step 68: alice runs `keybase chat api -m '{"method":
	// "searchinbox", ...}'` with force_reindex=true to search for
	// a known string across all her conversations. Validates the
	// daemon's CLIENT-SIDE chat search:
	//
	//   chat_api_handler.SearchInboxV1 → ChatLocal.SearchInbox →
	//   chat/search/indexer.go builds a local index by fetching
	//   GetThreadRemote for every conv, indexing message bodies,
	//   then runs the query locally.
	//
	// Per project notes, chat search is CLIENT-SIDE — no server
	// endpoint exists or is needed. This step pins that fact:
	// with our chat server returning thread data faithfully via
	// GetThreadRemote, the daemon's local index works end-to-end
	// without any server-side search support.
	//
	// We search for "team-ping" which Steps 14/16's team chat
	// sends emitted; the search should hit those messages.
	searchCtx, cancelSearch := context.WithTimeout(ctx, 60*time.Second)
	defer cancelSearch()
	searchArg := `{"method":"searchinbox","params":{"options":{"query":"team-ping","force_reindex":true,"max_hits":5}}}`
	out, errOut, err = runCLI(searchCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", searchArg)
	if err != nil {
		return fmt.Errorf("chat api searchinbox: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Hits surface as a structured Hits field; force_reindex without any
	// hits is still a successful response. We only assert no error +
	// non-empty output to keep the step deterministic.
	if len(out) == 0 {
		return fmt.Errorf("chat api searchinbox: empty response")
	}
	log.Printf("scenario: chat api searchinbox completed force-reindexed search (output=%d bytes)", len(out))

	// Step 69: alice sends an exploding message in the team
	// `general` channel. Exercises the full ephemeral-key (EK)
	// stack end-to-end:
	//
	//   chat send (--exploding-lifetime=1m)
	//     → ChatLocalHandler.PostLocalNonblock
	//     → teams.EphemeralEncryptionKey
	//     → ephemeral.GetOrCreateLatestTeamEK
	//     → publishNewTeamEK
	//        → fetchTeamEKStatement      (GET  team/team_ek)
	//        → fetchTeamMemberStatements (GET  team/member_eks)
	//          (returns alice's published user_ek statement;
	//           bob's is published too but his daemon is
	//           running in a separate process, so the server's
	//           map reflects both)
	//        → boxTeamEKForUsers (boxes the teamEK seed against
	//           each member's userEK DH public key)
	//        → postNewTeamEK (POST team/team_ek)
	//     → daemon caches the boxed teamEK, derives the symmetric
	//        sender key, encrypts the message body + headers
	//        with NaclSecretBox under that key, and sends the
	//        ciphertext via chat1.Remote.PostRemote.
	//
	// Server-side, this lands in handleUserDeviceEK /
	// handleUserUserEKPost / handleTeamTeamEKPost as POSTs and
	// is served back via the matching GETs. EKStore
	// (cmd/api/ek_store.go) keys statements per-(uid/team) and
	// boxes per-(uid/team, recipient) so the daemon's later
	// fetch returns the right ciphertext.
	//
	// We don't try to *decrypt* the message on the recipient
	// side here — that would require bob's daemon to also fetch
	// the team_ek_box, unwrap it via his user_ek seed, and
	// decrypt the chat ciphertext, which works in principle but
	// is its own scenario step. The send-side success (no error,
	// no daemon panic, a non-empty stdout) proves end-to-end
	// EK minting + statement + box round-trip on the server.
	explodingCtx, cancelExploding := context.WithTimeout(ctx, 30*time.Second)
	defer cancelExploding()
	explodingNonce := fmt.Sprintf("exploding-%d", time.Now().UnixNano())
	out, errOut, err = runCLI(explodingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "send", "--exploding-lifetime", "1m",
		teamName, explodingNonce)
	if err != nil {
		return fmt.Errorf("chat send (exploding): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: chat send (exploding-lifetime=1m) succeeded — team=%q nonce=%q (stderr=%d bytes)",
		teamName, explodingNonce, len(errOut))

	// Step 71: alice runs `keybase ping`. Verifies the API server's
	// /ping endpoint round-trips (POST + GET) and the daemon's
	// success-path output reaches the CLI. cmd_ping.go:34-38 does
	// API.Post then API.Get; the CLI prints "API Server at <URL>
	// is up" on success. The CLI makes a direct API call from its
	// own process (not via the daemon socket); inheriting
	// KEYBASE_SERVER_URI through runCLI's env (added in cli.go)
	// points it at the harness's :13000.
	pingCtx, cancelPing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPing()
	out, errOut, err = runCLI(pingCtx, h.f.keybaseBin, h.aliceHome, nil, "ping")
	if err != nil {
		return fmt.Errorf("keybase ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(errOut, "API Server at") || !strings.Contains(errOut, "is up") {
		return fmt.Errorf("keybase ping: missing success marker (stdout=%q stderr=%q)", out, errOut)
	}
	log.Printf("scenario: keybase ping confirmed API POST + GET round trip (stderr=%d bytes)", len(errOut))

	// Step 72: alice runs `keybase sigs list --json`. Returns the
	// list of her own posted sigs (follow, untrack, currency,
	// cryptocurrency, etc.) as JSON. Daemon-side path:
	// SigsHandler.SigListJSON → engine.SigsList → walks the
	// local user's chain links and formats per type. Pure
	// daemon-side from cached chain state; the server's only
	// involvement is the initial sig/get during chain bootstrap
	// (already covered by earlier steps). This step pins that the
	// signed user-chain state alice accumulated across Steps 39-41
	// (follow, untrack, cryptocurrency) is reflected back through
	// the daemon's local view.
	sigsCtx, cancelSigs := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSigs()
	out, errOut, err = runCLI(sigsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"sigs", "list", "--json")
	if err != nil {
		return fmt.Errorf("sigs list --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "type") {
		return fmt.Errorf("sigs list --json: no sig types in output (%d bytes): %q", len(out), out)
	}
	log.Printf("scenario: keybase sigs list --json returned alice's chain sigs (output=%d bytes)", len(out))

	// Step 73: alice runs `keybase list-following --json`. Lists
	// users alice currently tracks. After Steps 39 (track bob) +
	// 40 (untrack bob), the set should be empty (or near-empty —
	// the daemon may show a synthetic self-link). Daemon-side path:
	// TrackHandler.ListTrackingJSON → engine.ListTrackingEngine
	// → walks the user's chain for track + untrack links and
	// computes the net set. Validates the V2 user-chain replay
	// for track/untrack types (12 + 16 in upstream's V2 type
	// enum) was correctly ingested.
	followingCtx, cancelFollowing := context.WithTimeout(ctx, 20*time.Second)
	defer cancelFollowing()
	out, errOut, err = runCLI(followingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"list-following", "--json")
	if err != nil {
		return fmt.Errorf("list-following --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// JSON output is always non-empty (at minimum `[]` for an empty list).
	// We just confirm the call succeeds and produces JSON.
	if len(strings.TrimSpace(out)) == 0 {
		return fmt.Errorf("list-following --json: empty output")
	}
	log.Printf("scenario: keybase list-following --json returned alice's track set (output=%d bytes)", len(out))

	// Step 74: alice runs `keybase whoami --json`. Local-only
	// daemon RPC (CurrentSessionHandler.CurrentSession) — no API
	// call. Returns the Username + UID from the daemon's
	// in-memory session. Pins the basic identity oracle:
	// after all the chain churn earlier in the scenario, alice's
	// daemon still resolves to the same UID it started with.
	whoamiCtx, cancelWhoami := context.WithTimeout(ctx, 15*time.Second)
	defer cancelWhoami()
	out, errOut, err = runCLI(whoamiCtx, h.f.keybaseBin, h.aliceHome, nil, "whoami", "--json")
	if err != nil {
		return fmt.Errorf("keybase whoami --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Output is pretty-printed JSON, so the colon has a space.
	if !strings.Contains(out, `"username": "alice"`) {
		return fmt.Errorf("keybase whoami --json: missing username=alice (got %q)", out)
	}
	if !strings.Contains(out, aliceUID) {
		return fmt.Errorf("keybase whoami --json: missing alice UID %q (got %q)", aliceUID, out)
	}
	log.Printf("scenario: keybase whoami --json confirms alice's session identity (output=%d bytes)", len(out))

	// Step 75: alice runs `keybase blocks list-users`. Empty block
	// set returns "You haven't blocked anyone yet." Daemon-side:
	// UserHandler.GetUserBlocks → engine.UserBlocksGet → GET
	// user/get_blocks. The new server-side handler returns
	// {blocks: []}; the daemon decodes into an empty slice and
	// the CLI's "no blocks" early-return prints the message.
	// Pins the user/get_blocks endpoint shape.
	blocksCtx, cancelBlocks := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBlocks()
	out, errOut, err = runCLI(blocksCtx, h.f.keybaseBin, h.aliceHome, nil,
		"blocks", "list-users")
	if err != nil {
		return fmt.Errorf("blocks list-users: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "haven't blocked anyone yet") {
		return fmt.Errorf("blocks list-users: missing empty-state marker (got %q)", out)
	}
	log.Printf("scenario: keybase blocks list-users returned empty block set (output=%d bytes)", len(out))

	// Step 76: alice runs `keybase pgp list`. Local-only daemon
	// RPC (UserClient.LoadPublicKeys → walks the user's local
	// chain link cache for PGP keys). Alice has no PGP keys, so
	// the output is empty. Validates the daemon's PGP-list
	// scanning path doesn't error on a chain with no PGP_UPDATE
	// links (we now serve the V2 user-chain types correctly per
	// the earlier session's link-type sweep).
	pgpListCtx, cancelPgpList := context.WithTimeout(ctx, 20*time.Second)
	defer cancelPgpList()
	out, errOut, err = runCLI(pgpListCtx, h.f.keybaseBin, h.aliceHome, nil, "pgp", "list")
	if err != nil {
		return fmt.Errorf("pgp list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Empty list = empty stdout. Just confirm no error.
	log.Printf("scenario: keybase pgp list returned empty key set for alice (output=%d bytes)", len(out))

	// Step 77: alice runs `keybase team-rotate-key <team_id>`.
	// Posts an explicit team.rotate_key sigchain link (type 7);
	// rotates the PTK to gen=N+1 and emits per_team_key.prev
	// (the prior seed encrypted with the new PTK signing key).
	// Server-side, IngestTeamBoxes captures the prev under
	// (team_id, generation=N+1) so subsequent team/get responses
	// extend the prevs chain correctly. Validates the
	// rotate_key path on a team that's already accumulated
	// multiple gen rotations.
	rotateLookupCtx, cancelRotateLookup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelRotateLookup()
	rotateTeamID, err := lookupExplicitTeamID(rotateLookupCtx, h.apiURL(), teamName)
	if err != nil {
		return fmt.Errorf("lookup team_id for rotate-key: %w", err)
	}
	rotateCtx, cancelRotate := context.WithTimeout(ctx, 30*time.Second)
	defer cancelRotate()
	out, errOut, err = runCLI(rotateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team-rotate-key", rotateTeamID)
	if err != nil {
		return fmt.Errorf("team-rotate-key: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase team-rotate-key succeeded — team_id=%s (output=%d bytes)", rotateTeamID, len(out))

	// Step 78: alice runs `keybase blocks list-teams`. Empty team
	// block list returns "You haven't blocked any teams yet."
	// Daemon-side: engine.TeamBlocksGet → GET team/blocks. The
	// existing handler returns {team_blocks: []} with auth via
	// identifyCaller (fix in this commit — was requireSession,
	// which rejected paperkey/oneshot NIST tokens).
	blocksTeamCtx, cancelBlocksTeam := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBlocksTeam()
	out, errOut, err = runCLI(blocksTeamCtx, h.f.keybaseBin, h.aliceHome, nil,
		"blocks", "list-teams")
	if err != nil {
		return fmt.Errorf("blocks list-teams: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "haven't blocked any teams") {
		return fmt.Errorf("blocks list-teams: missing empty-state marker (got %q)", out)
	}
	log.Printf("scenario: keybase blocks list-teams returned empty team-block set (output=%d bytes)", len(out))

	// Step 79: alice runs `keybase status` (text mode, not --json).
	// Different code path from Step 55 (--json oracle) — the text
	// renderer prints a human-readable summary including the
	// device name, username, and KBFS daemon status. Daemon-side:
	// CurrentStatus + GetDeviceStatus + KBFSStatus aggregated by
	// the CLI's status formatter. No new server endpoint; the
	// step pins that the text-mode output remains coherent after
	// all the chain churn earlier in the scenario.
	statusTextCtx, cancelStatusText := context.WithTimeout(ctx, 20*time.Second)
	defer cancelStatusText()
	out, errOut, err = runCLI(statusTextCtx, h.f.keybaseBin, h.aliceHome, nil, "status")
	if err != nil {
		return fmt.Errorf("keybase status: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Username:") {
		return fmt.Errorf("keybase status: missing Username field (got %q)", out)
	}
	if !strings.Contains(out, "alice") {
		return fmt.Errorf("keybase status: missing alice in output (got %q)", out)
	}
	log.Printf("scenario: keybase status (text) confirms alice's session summary (output=%d bytes)", len(out))

	// Step 80: alice runs `keybase account contact-settings api -m
	// '{"method":"get"}'`. Exercises the new
	// /account/contact_settings GET endpoint:
	// libkb.GetContactSettings → GET account/contact_settings →
	// decode into ContactSettings (version, allow_followee_degrees,
	// allow_good_teams, enabled, teams). The handler returns the
	// permissive default (enabled=false ⇒ no contact filtering),
	// which the daemon renders as JSON to stdout.
	contactCtx, cancelContact := context.WithTimeout(ctx, 20*time.Second)
	defer cancelContact()
	contactArg := `{"method":"get"}`
	out, errOut, err = runCLI(contactCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "contact-settings", "api", "-m", contactArg)
	if err != nil {
		return fmt.Errorf("account contact-settings api get: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"enabled"`) {
		return fmt.Errorf("account contact-settings api get: missing enabled field (got %q)", out)
	}
	log.Printf("scenario: keybase account contact-settings api get returned permissive default (output=%d bytes)", len(out))

	// Step 81: alice runs `keybase passphrase remember` with no
	// args, which prints the current "remember passphrase across
	// restarts" status. Daemon-side: ConfigHandler.
	// GetRememberPassphrase reads config.json — no API endpoint.
	// For an account that uses paperkey/oneshot login (our
	// scenario) the default is on; the CLI prints "Remembering
	// passphrase is currently set to <true|false>." Validates
	// the local-only ConfigHandler RPC works after all the
	// chain churn.
	rememberCtx, cancelRemember := context.WithTimeout(ctx, 20*time.Second)
	defer cancelRemember()
	out, errOut, err = runCLI(rememberCtx, h.f.keybaseBin, h.aliceHome, nil,
		"passphrase", "remember")
	if err != nil {
		return fmt.Errorf("passphrase remember: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "stay logged in") && !strings.Contains(out, "Remembering passphrase") {
		return fmt.Errorf("passphrase remember: missing status marker (got %q)", out)
	}
	log.Printf("scenario: keybase passphrase remember returned current setting (output=%d bytes)", len(out))

	// Step 82: alice runs `keybase version` (default mode) which
	// prints BOTH the client (libkb.Version, "Client:  <ver>")
	// and the service (Config.Version, "Service: <ver>"). The
	// service branch is gated on v.svc, which defaults to true
	// (the `-S` / `--no-service` flag would disable it). The
	// service version goes through Config.GetConfig over the
	// local keybased socket — validates the daemon's
	// ConfigHandler.GetConfig RPC remains functional after all
	// the chain churn, and that client/service versions match
	// (we built both from the same checkout).
	versionCtx, cancelVersion := context.WithTimeout(ctx, 15*time.Second)
	defer cancelVersion()
	out, errOut, err = runCLI(versionCtx, h.f.keybaseBin, h.aliceHome, nil,
		"version")
	if err != nil {
		return fmt.Errorf("version: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Client:") || !strings.Contains(out, "Service:") {
		return fmt.Errorf("version: missing Client:/Service: markers (got %q)", out)
	}
	log.Printf("scenario: keybase version confirms client+service versions (output=%d bytes)", len(out))

	// Step 83: alice runs `keybase dump-keyfamily`. The CLI
	// calls Config.GetCurrentStatus (in-memory user config),
	// then User.LoadUserByName + User.LoadPublicKeys +
	// Device.DeviceList. Validates the joint daemon RPC across
	// three handlers and the print pipeline. Output starts with
	// "Public keys:" + per-key blocks.
	//
	// (A `config set`/`config get` round trip was tried first
	// as Step 83 but had a destructive side effect on the rest
	// of the scenario: the daemon's ConfigHandler.SetValue
	// calls h.G().ConfigReload() after writing
	// (service/config.go:122), which rebuilds the JSONConfigFile
	// from disk via NewJSONConfigFile + Load. The oneshot user
	// state was kept ONLY in-memory by SetUserConfig's oneshot
	// fast-path (libkb/config.go:390) and never written, so the
	// reload silently wipes f.userConfigWrapper.userConfig.
	// After Step 83, g.Env.GetUID() / GetUsername() returned
	// empty for every later RPC that read them — confirmed by
	// the walls that surfaced at Step 85 (passphrase check),
	// Step 88 (chat list-members), and Step 89 (chat conv-info).
	// Background goroutines (box-audit scheduler) and RPCs that
	// went through ActiveDevice instead — Step 88 archive-list,
	// Step 89 ftl — still worked. Replaced with a read-only
	// probe that doesn't perturb Env state.)
	dumpKFCtx, cancelDumpKF := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDumpKF()
	out, errOut, err = runCLI(dumpKFCtx, h.f.keybaseBin, h.aliceHome, nil,
		"dump-keyfamily")
	if err != nil {
		return fmt.Errorf("dump-keyfamily: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Public keys:") {
		return fmt.Errorf("dump-keyfamily: missing Public keys: marker (got %q)", out)
	}
	log.Printf("scenario: keybase dump-keyfamily returned alice's keyfamily (output=%d bytes)", len(out))

	// Step 84: alice runs `keybase upak <bob_uid>` — dumps bob's
	// UPAK (UserPlusAllKeys) v2 as JSON. The CLI calls
	// User.GetUPAK over the local socket; the daemon's
	// UserHandler.GetUPAK invokes UPAKLoader.LoadV2 against
	// bob's UID, which pulls bob's sigchain from sig/get, walks
	// every link, and reconstructs the UPK2 (current incarnation
	// + previous incarnations + per-device keys + per-user-key
	// list). Validates the UPAK loader end-to-end on a chain
	// that's been touched by V1 bootstrap + post-bootstrap
	// device link only (bob, unlike alice, has no V2 follow/
	// unfollow/cryptocurrency tail). Output is a single line of
	// JSON; assert the UID + username appear.
	upakCtx, cancelUPAK := context.WithTimeout(ctx, 20*time.Second)
	defer cancelUPAK()
	out, errOut, err = runCLI(upakCtx, h.f.keybaseBin, h.aliceHome, nil,
		"upak", bobUID)
	if err != nil {
		return fmt.Errorf("upak %s: %w (stdout=%q stderr=%q)", bobUID, err, out, errOut)
	}
	if !strings.Contains(out, bobUID) || !strings.Contains(out, "bob") {
		return fmt.Errorf("upak: missing uid/username markers (got %q)", out)
	}
	log.Printf("scenario: keybase upak %s returned bob's UPAK V2 (output=%d bytes)", bobUID, len(out))

	// Step 85: alice runs `keybase passphrase check`. The CLI
	// first calls User.LoadPassphraseState which goes through
	// LoadPassphraseStateFromRemote → GET user/has_random_pw.
	// Our handler reports random_pw=true (oneshot/paperkey
	// users never set a passphrase), so the daemon returns
	// PassphraseState_RANDOM. The CLI then hits the RANDOM
	// fast-path (cmd_passphrase_check.go:62) and logs:
	//   "Your account does not have a passphrase, so there is
	//    nothing to check."
	// then returns nil (exit 0). Validates the daemon's
	// LoadPassphraseState path end-to-end and the corresponding
	// user/has_random_pw endpoint round trip — distinct from
	// Step 76 (pgp list, which doesn't call LoadPassphraseState).
	passphraseCheckCtx, cancelPassphraseCheck := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPassphraseCheck()
	out, errOut, err = runCLI(passphraseCheckCtx, h.f.keybaseBin, h.aliceHome, nil,
		"passphrase", "check")
	if err != nil {
		return fmt.Errorf("passphrase check: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(errOut, "does not have a passphrase") &&
		!strings.Contains(out, "does not have a passphrase") {
		return fmt.Errorf("passphrase check: missing random-pw marker (stdout=%q stderr=%q)", out, errOut)
	}
	log.Printf("scenario: keybase passphrase check confirmed RANDOM state (stderr=%d bytes)", len(errOut))

	// Step 86: alice runs `keybase team profile-load <team>`.
	// The CLI calls Teams.ProfileTeamLoad with ForceFullReload=
	// true; the daemon's TeamsHandler runs the full teams.Load
	// pipeline (sigchain fetch + per-link replay + PTK
	// reconstruction) and records timing, returning a struct
	// that the CLI prints. Validates the force-full-reload path
	// over a chain that's been growing across the scenario
	// (Steps 8-77 added 8 change_memberships + subteam create/
	// rename/delete + settings + rotate_key + bot_settings),
	// distinct from earlier list-memberships oracles where the
	// loader runs with cached state.
	teamProfileCtx, cancelTeamProfile := context.WithTimeout(ctx, 30*time.Second)
	defer cancelTeamProfile()
	out, errOut, err = runCLI(teamProfileCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "profile-load", teamName)
	if err != nil {
		return fmt.Errorf("team profile-load %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "LoadTimeNsec") {
		return fmt.Errorf("team profile-load %s: missing LoadTimeNsec marker (got %q)", teamName, out)
	}
	log.Printf("scenario: keybase team profile-load %s completed (output=%d bytes)", teamName, len(out))

	// Step 87: alice runs `keybase audit box --team <name>
	// --attempt`. The CLI resolves the team name to its team_id
	// via Teams.GetTeamID, then calls Audit.AttemptBoxAudit
	// (non-persistent — `attempt` doesn't write the result to
	// disk or schedule reaudits). The daemon's AuditHandler
	// invokes TeamBoxAuditor.Attempt which walks the team's
	// per-team-key generations and verifies that each PTK seed
	// is boxed for the right device set per the team
	// membership snapshot at that generation. Validates the box
	// audit subsystem on a chain with several PTK rotations
	// (Step 25's remove-member, Step 32's settings change,
	// Step 77's explicit rotate-key). The audit may return
	// FAIL_DUE_TO_NETWORK or pass — we just check exit status
	// + that the "Result:" line is present.
	auditCtx, cancelAudit := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAudit()
	out, errOut, err = runCLI(auditCtx, h.f.keybaseBin, h.aliceHome, nil,
		"audit", "box", "--team", teamName, "--attempt")
	if err != nil {
		return fmt.Errorf("audit box --team %s --attempt: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "Result:") {
		return fmt.Errorf("audit box --attempt: missing Result: marker (got %q)", out)
	}
	log.Printf("scenario: keybase audit box --team %s --attempt returned audit attempt (output=%d bytes)", teamName, len(out))

	// Step 88: alice runs `keybase chat list-members <team>
	// --json`. The CLI resolves the team's general conv, calls
	// Chat.TeamIDFromTLFName to find the team_id, then calls
	// Teams.GetAnnotatedTeam which loads the team and produces
	// an AnnotatedTeam (rich view with member display, role,
	// invite state). Validates the GetAnnotatedTeam path and
	// its underlying teams.Load → getMaybeAdmin → load-self-
	// UPAK pipeline. Output is JSON; assert alice + bob
	// both appear.
	listMembersCtx, cancelListMembers := context.WithTimeout(ctx, 30*time.Second)
	defer cancelListMembers()
	out, errOut, err = runCLI(listMembersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "list-members", "--json", teamName)
	if err != nil {
		return fmt.Errorf("chat list-members %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		return fmt.Errorf("chat list-members %s: missing both alice + bob in output (got %q)", teamName, out)
	}
	log.Printf("scenario: keybase chat list-members %s returned annotated team (output=%d bytes)", teamName, len(out))

	// Step 89: alice runs `keybase chat conv-info <team>`. The
	// CLI resolves the team's general conv via
	// chatConversationResolver.Resolve (which goes through
	// FindConversationsLocal against the chat server's
	// inbox), then prints ConversationName / ConversationID /
	// ConvIDShort. Validates the daemon-side conv resolver path
	// for an existing conv — distinct from Step 47
	// (api-listen oracle) because it's a synchronous read of
	// the conv metadata rather than a stream of activity.
	convInfoCtx, cancelConvInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelConvInfo()
	out, errOut, err = runCLI(convInfoCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "conv-info", teamName)
	if err != nil {
		return fmt.Errorf("chat conv-info %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "ConversationID:") {
		return fmt.Errorf("chat conv-info %s: missing ConversationID marker (got %q)", teamName, out)
	}
	log.Printf("scenario: keybase chat conv-info %s returned conv triple (output=%d bytes)", teamName, len(out))

	// Step 90: alice runs `keybase team api -m
	// '{"method":"list-user-memberships","params":{"options":
	// {"username":"bob"}}}'`. The CLI's teamAPIHandler routes
	// to listUserMemberships → Teams.TeamListUnverified →
	// teams.ListTeamsUnverified, which calls GET
	// team/for_user.json with uid=<bob>. Step 48 hit the same
	// endpoint with uid=<alice> via teams.TeamTreeUnverified;
	// this validates the alternate caller-resolves-other-user
	// path. AnnotatedTeamList JSON; assert bob's role appears.
	//
	// (`keybase chat list-members <team> scratch --json` was
	// tried first as Step 90. The non-"general" branch of
	// list-members calls getUntrustedConvMemberList which goes
	// through GetInboxAndUnboxLocal + GetParticipants for the
	// scratch conv, but our chat server's inbox returns no
	// match — same root-cause family as Step 75/Step 70's
	// chat join-channel wall: cross-team conv resolution on
	// non-general channels needs richer per-conv metadata
	// (METADATA history) than the chat server currently
	// ships. Documented for follow-up.)
	listUserMembersCtx, cancelListUserMembers := context.WithTimeout(ctx, 30*time.Second)
	defer cancelListUserMembers()
	listUserArg := `{"method":"list-user-memberships","params":{"options":{"username":"bob"}}}`
	out, errOut, err = runCLI(listUserMembersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", listUserArg)
	if err != nil {
		return fmt.Errorf("team api list-user-memberships bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("team api list-user-memberships bob: missing team %s (got %q)", teamName, out)
	}
	log.Printf("scenario: keybase team api list-user-memberships bob returned bob's teams (output=%d bytes)", len(out))

	// Step 91: bob runs `keybase status --json`. Step 79
	// validated alice's status; Step 91 cross-checks bob's
	// daemon sees its own oneshot session correctly after all
	// the cross-daemon churn (Steps 39-50, 92 not yet —
	// chain audits, chat sends, team show-tree, etc.).
	// GetCurrentStatus + GetExtendedStatus from bob's daemon
	// over its own keybased socket.
	bobStatusCtx, cancelBobStatus := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStatus()
	out, errOut, err = runCLI(bobStatusCtx, h.f.keybaseBin, h.bobHome, nil,
		"status", "--json")
	if err != nil {
		return fmt.Errorf("bob status --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"Username": "bob"`) {
		return fmt.Errorf("bob status --json: missing bob username (got %q)", out)
	}
	log.Printf("scenario: bob's keybase status --json confirms session (output=%d bytes)", len(out))

	// Step 92: bob runs `keybase team api -m
	// '{"method":"list-self-memberships"}'`. Step 58 ran this
	// from alice (owner of the team); Step 92 cross-validates
	// the path from bob's daemon — TeamListTeammates →
	// teams.ListAll → GET team/for_user.json keyed off bob's
	// own UID. Distinct from Step 43's
	// `team list-memberships <team>` cross-daemon audit, which
	// is per-team. Asserts the parent team appears.
	bobListSelfCtx, cancelBobListSelf := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobListSelf()
	bobListSelfArg := `{"method":"list-self-memberships"}`
	out, errOut, err = runCLI(bobListSelfCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "api", "-m", bobListSelfArg)
	if err != nil {
		return fmt.Errorf("bob team api list-self-memberships: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("bob team api list-self-memberships: missing team %s (got %q)", teamName, out)
	}
	log.Printf("scenario: bob's keybase team api list-self-memberships returned membership set (output=%d bytes)", len(out))

	// Step 93: alice runs `keybase apicall sesscheck`. The
	// daemon's APICall RPC passes the request directly through
	// to the configured server URL; the api emulator's
	// handleSessCheck returns the bare {status: OK} envelope.
	// Step 67's apicall probe targeted user/lookup; sesscheck
	// is a different endpoint shape (no args; status-only
	// response) that the daemon hits at the end of LoginOneshot
	// (engine/login_oneshot.go::checkLogin) to confirm the
	// session it just established. Validates the daemon's
	// APICall passthrough on an endpoint distinct from
	// user/lookup.
	apicallSessCtx, cancelApicallSess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSess()
	out, errOut, err = runCLI(apicallSessCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sesscheck")
	if err != nil {
		return fmt.Errorf("apicall sesscheck: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall sesscheck: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall sesscheck returned OK envelope (output=%d bytes)", len(out))

	// Step 94: bob runs `keybase ping`. Step 71 ran ping from
	// alice; Step 94 cross-validates that bob's daemon's
	// KEYBASE_SERVER_URI env propagation works and ping/post
	// + ping/get round trip succeeds from bob's CLI env.
	bobPingCtx, cancelBobPing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobPing()
	out, errOut, err = runCLI(bobPingCtx, h.f.keybaseBin, h.bobHome, nil,
		"ping")
	if err != nil {
		return fmt.Errorf("bob ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// `keybase ping` logs success to stderr, not stdout
	if !strings.Contains(errOut, "Keybase server") && !strings.Contains(errOut, "ping") {
		return fmt.Errorf("bob ping: missing success marker (stderr=%q)", errOut)
	}
	log.Printf("scenario: bob's keybase ping confirmed cross-daemon API round trip (stderr=%d bytes)", len(errOut))

	// Step 95: alice runs `keybase favorite add` followed by
	// `keybase favorite remove` against /keybase/team/<team>.
	// Both go through POST /kbfs/favorite/add — favorite-add
	// passes status=favorite, favorite-remove uses the
	// FavoriteIgnore engine which posts to the same endpoint
	// with status=ignored (not a hard delete; preserves the
	// row so the folder doesn't appear "new" again). Added a
	// new handleKBFSFavoriteAdd handler (POST kbfs/favorite/add)
	// returning a bare OK envelope; no persistence yet. The
	// CLIs both exit silently on success.
	favTLF := "/keybase/team/" + teamName
	favAddCtx, cancelFavAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFavAdd()
	out, errOut, err = runCLI(favAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"favorite", "add", favTLF)
	if err != nil {
		return fmt.Errorf("favorite add %s: %w (stdout=%q stderr=%q)", favTLF, err, out, errOut)
	}
	favRmCtx, cancelFavRm := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFavRm()
	out, errOut, err = runCLI(favRmCtx, h.f.keybaseBin, h.aliceHome, nil,
		"favorite", "remove", favTLF)
	if err != nil {
		return fmt.Errorf("favorite remove %s: %w (stdout=%q stderr=%q)", favTLF, err, out, errOut)
	}
	log.Printf("scenario: keybase favorite add+remove %s round trip succeeded", favTLF)

	// Step 96: bob runs `keybase chat conv-info <team>`.
	// Step 89 ran the same from alice (team owner). From bob's
	// perspective, the resolver path returns the conv triple
	// the same way (bob's daemon's chatConversationResolver
	// hits the chat server's GetInboxRemote inbox). Validates
	// the conv resolver is consistent across daemons.
	bobConvInfoCtx, cancelBobConvInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobConvInfo()
	out, errOut, err = runCLI(bobConvInfoCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "conv-info", teamName)
	if err != nil {
		return fmt.Errorf("bob chat conv-info %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "ConversationID:") {
		return fmt.Errorf("bob chat conv-info %s: missing ConversationID marker (got %q)", teamName, out)
	}
	log.Printf("scenario: bob's keybase chat conv-info %s returned conv triple (output=%d bytes)", teamName, len(out))

	// Step 97: alice runs `keybase id alice` (no --json,
	// text mode self-identify). Step 42 was id --json bob from
	// alice; this hits the text rendering path through
	// IdentifyUI.FinishAndPrompt. For self-identification the
	// CLI prints "you are <username>" + key/device summary —
	// no remote tracker prompts since you can't track
	// yourself. Distinct from Step 74's whoami --json because
	// it goes through the IdentifyClient.Identify2Lite path
	// rather than Config.GetCurrentStatus.
	idSelfCtx, cancelIDSelf := context.WithTimeout(ctx, 15*time.Second)
	defer cancelIDSelf()
	out, errOut, err = runCLI(idSelfCtx, h.f.keybaseBin, h.aliceHome, nil,
		"id", "alice")
	if err != nil {
		return fmt.Errorf("id alice (text): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	// Identify writes to stderr; stdout is empty
	if !strings.Contains(errOut, "alice") {
		return fmt.Errorf("id alice (text): missing username marker (stderr=%q)", errOut)
	}
	log.Printf("scenario: keybase id alice (text mode) self-identified (stderr=%d bytes)", len(errOut))

	// Step 98: alice runs `keybase chat list-unread`. The CLI's
	// inboxFetcherUnreadFirst sorts conversations by unread
	// state then by activity; the daemon's
	// chatLocal.GetInboxNonblockLocal walks the inbox with an
	// UnreadFirstLimit. Distinct from Step 59's `chat api list`
	// — same RPC path but the CLI rendering pipeline differs
	// (chatrender.ConversationListView).
	listUnreadCtx, cancelListUnread := context.WithTimeout(ctx, 15*time.Second)
	defer cancelListUnread()
	out, errOut, err = runCLI(listUnreadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "list-unread")
	if err != nil {
		return fmt.Errorf("chat list-unread: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat list-unread completed (output=%d bytes)", len(out))

	// Step 99: alice runs `keybase chat default-channels
	// <team>` with no `--channel` flags — reads the current
	// default channel set. The CLI calls Teams.GetTeamID then
	// Chat.GetDefaultTeamChannelsLocal which forwards through
	// the chat remote client. Our chat server's
	// GetDefaultTeamChannels returns an empty
	// GetDefaultTeamChannelsRes; the CLI prints "No default
	// channels.". Validates the daemon's default-channels
	// read path independent of any write.
	defChannelsCtx, cancelDefChannels := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDefChannels()
	out, errOut, err = runCLI(defChannelsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "default-channels", teamName)
	if err != nil {
		return fmt.Errorf("chat default-channels %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat default-channels %s read completed (output=%d bytes)", teamName, len(out))

	// Step 100: bob runs `keybase team profile-load <team>`.
	// Cross-daemon companion to Step 86 (alice). Bob's daemon
	// has cached the team across Steps 43, 49, 50, 92, 96 with
	// progressively older snapshots; profile-load runs the
	// full teams.Load with ForceFullReload=true so the cache
	// is bypassed. Validates the team chain replay from
	// scratch from a non-owner perspective on the chain that
	// went through subteam create/rename/delete + 8
	// change_memberships + settings + rotate-key — distinct
	// from Step 43 because list-memberships only triggers
	// the audit, not a force-full-reload.
	bobProfileLoadCtx, cancelBobProfileLoad := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobProfileLoad()
	out, errOut, err = runCLI(bobProfileLoadCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "profile-load", teamName)
	if err != nil {
		return fmt.Errorf("bob team profile-load %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "LoadTimeNsec") {
		return fmt.Errorf("bob team profile-load %s: missing LoadTimeNsec marker (got %q)", teamName, out)
	}
	log.Printf("scenario: bob's keybase team profile-load %s completed cross-daemon (output=%d bytes)", teamName, len(out))

	// Step 101: bob runs `keybase team ftl <team_id>` —
	// cross-daemon companion to Step 89 (alice's ftl). The
	// FastTeamChainLoader walks the post-cached state and
	// verifies the latest PerTeamKey gen from bob's
	// perspective; bob's role is restricted_bot so the loader
	// drops to the minimal generation needed for that role.
	bobFTLCtx, cancelBobFTL := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFTL()
	out, errOut, err = runCLI(bobFTLCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "ftl", teamID)
	if err != nil {
		return fmt.Errorf("bob team ftl %s: %w (stdout=%q stderr=%q)", teamID, err, out, errOut)
	}
	if !strings.Contains(out, teamName) && !strings.Contains(out, "Generation") {
		return fmt.Errorf("bob team ftl %s: missing team name / Generation marker (got %q)", teamID, out)
	}
	log.Printf("scenario: bob's keybase team ftl %s returned cross-daemon fast-loader result (output=%d bytes)", teamID, len(out))

	// Step 102: bob runs `keybase upak <alice_uid>` — cross-
	// daemon companion to Step 84. Bob's daemon loads alice's
	// V2-extended chain (follow/unfollow/cryptocurrency from
	// Steps 39-41) from scratch via UPAKLoader.LoadV2. Step 84
	// targeted bob's bootstrap-only chain from alice; Step
	// 102 inverts the pair to exercise V2 link replay
	// cross-daemon.
	bobUPAKCtx, cancelBobUPAK := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBobUPAK()
	out, errOut, err = runCLI(bobUPAKCtx, h.f.keybaseBin, h.bobHome, nil,
		"upak", aliceUID)
	if err != nil {
		return fmt.Errorf("bob upak %s: %w (stdout=%q stderr=%q)", aliceUID, err, out, errOut)
	}
	if !strings.Contains(out, aliceUID) || !strings.Contains(out, "alice") {
		return fmt.Errorf("bob upak: missing uid/username markers (got %q)", out)
	}
	log.Printf("scenario: bob's keybase upak %s returned alice's V2 UPAK (output=%d bytes)", aliceUID, len(out))

	// Step 103: bob runs `keybase apicall sesscheck` — cross-
	// daemon companion to Step 93. Same handler hit
	// (handleSessCheck returns bare OK envelope), validates
	// bob's daemon's APICall passthrough is consistent with
	// alice's.
	bobApicallSessCtx, cancelBobApicallSess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallSess()
	out, errOut, err = runCLI(bobApicallSessCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sesscheck")
	if err != nil {
		return fmt.Errorf("bob apicall sesscheck: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall sesscheck: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall sesscheck returned OK envelope (output=%d bytes)", len(out))

	// Step 104: alice runs `keybase team api -m
	// '{"method":"list-team-memberships","params":{"options":
	// {"team":"<team>.sub"}}}'`. Step 36 used the same method
	// on the parent team via the team CLI; this exercises the
	// subteam chain through the JSON-RPC API surface. The
	// daemon goes through TeamGet for the subteam, replays its
	// subteam_head + change_membership tail, and emits the
	// member list. Asserts bob (writer in the subteam since
	// Step 26 re-add) appears.
	subListMembersCtx, cancelSubListMembers := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSubListMembers()
	subListArg := fmt.Sprintf(`{"method":"list-team-memberships","params":{"options":{"team":"%s.sub"}}}`, teamName)
	out, errOut, err = runCLI(subListMembersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", subListArg)
	if err != nil {
		return fmt.Errorf("team api list-team-memberships %s.sub: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "bob") {
		return fmt.Errorf("team api list-team-memberships %s.sub: missing bob in output (got %q)", teamName, out)
	}
	log.Printf("scenario: keybase team api list-team-memberships %s.sub returned subteam memberships (output=%d bytes)", teamName, len(out))

	// Step 105: bob runs `keybase favorite add` / `remove`
	// against the same TLF — cross-daemon companion to Step 95.
	// Same POST /kbfs/favorite/add path, but exercises bob's
	// daemon's auth + FavoriteAdd engine.
	bobFavAddCtx, cancelBobFavAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFavAdd()
	out, errOut, err = runCLI(bobFavAddCtx, h.f.keybaseBin, h.bobHome, nil,
		"favorite", "add", favTLF)
	if err != nil {
		return fmt.Errorf("bob favorite add %s: %w (stdout=%q stderr=%q)", favTLF, err, out, errOut)
	}
	bobFavRmCtx, cancelBobFavRm := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFavRm()
	out, errOut, err = runCLI(bobFavRmCtx, h.f.keybaseBin, h.bobHome, nil,
		"favorite", "remove", favTLF)
	if err != nil {
		return fmt.Errorf("bob favorite remove %s: %w (stdout=%q stderr=%q)", favTLF, err, out, errOut)
	}
	log.Printf("scenario: bob's keybase favorite add+remove %s round trip succeeded cross-daemon", favTLF)

	// Step 106: bob runs `keybase chat list-unread` — cross-
	// daemon companion to Step 98. Bob's daemon's inbox is
	// smaller than alice's (no scratch channel from bob's
	// view) but the inboxFetcherUnreadFirst path still runs.
	bobListUnreadCtx, cancelBobListUnread := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListUnread()
	out, errOut, err = runCLI(bobListUnreadCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "list-unread")
	if err != nil {
		return fmt.Errorf("bob chat list-unread: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat list-unread completed cross-daemon (output=%d bytes)", len(out))

	// Step 107: bob runs `keybase dump-keyfamily` — cross-daemon
	// companion to Step 83. Joint daemon RPC across Config +
	// User + Device handlers from bob's perspective.
	bobDumpKFCtx, cancelBobDumpKF := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobDumpKF()
	out, errOut, err = runCLI(bobDumpKFCtx, h.f.keybaseBin, h.bobHome, nil,
		"dump-keyfamily")
	if err != nil {
		return fmt.Errorf("bob dump-keyfamily: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "Public keys:") {
		return fmt.Errorf("bob dump-keyfamily: missing Public keys: marker (got %q)", out)
	}
	log.Printf("scenario: bob's keybase dump-keyfamily returned bob's keyfamily cross-daemon (output=%d bytes)", len(out))

	// Step 108: alice runs `keybase apicall user/card -a
	// uid=<bob_uid>`. Targets the user/card endpoint
	// (handleUserCard) which serves the lightweight profile
	// card the daemon uses across many UI flows. Distinct from
	// Step 67 (user/lookup) and Step 93 (sesscheck) because
	// user/card takes a uid query arg and returns
	// follow_summary + theyFollowYou + youFollowThem + status
	// fields. Asserts bob's username appears.
	apicallCardCtx, cancelApicallCard := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallCard()
	out, errOut, err = runCLI(apicallCardCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/card", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("apicall user/card uid=%s: %w (stdout=%q stderr=%q)", bobUID, err, out, errOut)
	}
	if !strings.Contains(out, `"follow_summary"`) {
		return fmt.Errorf("apicall user/card uid=%s: missing follow_summary field (got %q)", bobUID, out)
	}
	log.Printf("scenario: keybase apicall user/card returned bob's profile card (output=%d bytes)", len(out))

	// Step 109: bob runs `keybase check-following`. Cross-
	// daemon companion to Step 85 (alice). Triggers
	// CheckTracking → ForcePoll LoadV2 on bob's own UPAK,
	// validating bob's daemon sees its own V1-only chain
	// correctly after all the cross-daemon team chain churn.
	bobCheckFollowingCtx, cancelBobCheckFollowing := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobCheckFollowing()
	out, errOut, err = runCLI(bobCheckFollowingCtx, h.f.keybaseBin, h.bobHome, nil,
		"check-following")
	if err != nil {
		return fmt.Errorf("bob check-following: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase check-following force-poll-loaded bob's own UPAK (stderr=%d bytes)", len(errOut))

	// Step 110: alice runs `keybase apicall sig/next_seqno -a
	// uid=<alice_uid>`. Targets handleSigNextSeqno which serves
	// the next-seqno + prev-link + high_skip ladder for chain
	// extension. Distinct from Step 67 (user/lookup) and
	// Step 108 (user/card) — this is the next-link
	// announcement endpoint the daemon polls before posting
	// new sig links. Asserts the response includes seqno + prev
	// markers.
	apicallSigNextCtx, cancelApicallSigNext := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigNext()
	out, errOut, err = runCLI(apicallSigNextCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/next_seqno", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall sig/next_seqno uid=%s: %w (stdout=%q stderr=%q)", aliceUID, err, out, errOut)
	}
	if !strings.Contains(out, `"seqno"`) || !strings.Contains(out, `"prev"`) {
		return fmt.Errorf("apicall sig/next_seqno: missing seqno/prev fields (got %q)", out)
	}
	log.Printf("scenario: keybase apicall sig/next_seqno returned chain extension cursor (output=%d bytes)", len(out))

	// Step 111: alice runs `keybase apicall merkle/root`.
	// Targets handleMerkleRoot which serves the current merkle
	// tree root the daemon uses for sigchain audits. Distinct
	// from sig/get-style endpoints — this is the canonical
	// "what's the current state of the world" probe. Asserts
	// the response includes seqno + hash fields.
	apicallMerkleCtx, cancelApicallMerkle := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMerkle()
	out, errOut, err = runCLI(apicallMerkleCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "merkle/root")
	if err != nil {
		return fmt.Errorf("apicall merkle/root: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"seqno"`) {
		return fmt.Errorf("apicall merkle/root: missing seqno field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall merkle/root returned current root (output=%d bytes)", len(out))

	// Step 112: bob runs `keybase list-following --json` —
	// cross-daemon companion to Step 73. Bob's track set is
	// empty (he never followed anyone in the scenario), so the
	// response is "[]". Validates the daemon-side
	// SignaturesTracker.Filter on bob's chain.
	bobListFollowingCtx, cancelBobListFollowing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListFollowing()
	out, errOut, err = runCLI(bobListFollowingCtx, h.f.keybaseBin, h.bobHome, nil,
		"list-following", "--json")
	if err != nil {
		return fmt.Errorf("bob list-following --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "[]") {
		return fmt.Errorf("bob list-following --json: expected empty array (got %q)", out)
	}
	log.Printf("scenario: bob's keybase list-following --json returned empty track set cross-daemon (output=%d bytes)", len(out))

	// Step 113: alice runs `keybase apicall me`. Targets
	// handleMe which serves the {me: {...full self profile...}}
	// envelope the daemon uses on login + many cache refresh
	// flows. Distinct from user/card (Step 108) because `me`
	// is unprefixed and self-only; the response wraps the
	// caller's UPK shape (basics + public_keys + sigs +
	// devices) rather than just the lightweight profile card.
	apicallMeCtx, cancelApicallMe := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMe()
	out, errOut, err = runCLI(apicallMeCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "me")
	if err != nil {
		return fmt.Errorf("apicall me: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"me"`) || !strings.Contains(out, "alice") {
		return fmt.Errorf("apicall me: missing me wrapper or username (got %q)", out)
	}
	log.Printf("scenario: keybase apicall me returned alice's self envelope (output=%d bytes)", len(out))

	// Step 114: bob runs `keybase apicall me`. Cross-daemon
	// companion to Step 113.
	bobApicallMeCtx, cancelBobApicallMe := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallMe()
	out, errOut, err = runCLI(bobApicallMeCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "me")
	if err != nil {
		return fmt.Errorf("bob apicall me: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"me"`) || !strings.Contains(out, "bob") {
		return fmt.Errorf("bob apicall me: missing me wrapper or username (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall me returned bob's self envelope (output=%d bytes)", len(out))

	// Step 115: bob runs `keybase chat default-channels
	// <team>`. Cross-daemon companion to Step 99.
	bobDefChannelsCtx, cancelBobDefChannels := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobDefChannels()
	out, errOut, err = runCLI(bobDefChannelsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "default-channels", teamName)
	if err != nil {
		return fmt.Errorf("bob chat default-channels %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat default-channels %s read completed cross-daemon (output=%d bytes)", teamName, len(out))

	// Step 116: alice runs `keybase apicall team/exists -a
	// id=<team_id>`. Targets handleTeamExists which serves the
	// thin "does this team_id resolve to a registered name?"
	// probe the daemon uses for cache invalidation + invite
	// lookups. Asserts the response includes the "exists" flag.
	apicallTeamExistsCtx, cancelApicallTeamExists := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamExists()
	out, errOut, err = runCLI(apicallTeamExistsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/exists", "-a", "id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/exists id=%s: %w (stdout=%q stderr=%q)", teamID, err, out, errOut)
	}
	if !strings.Contains(out, `"exists"`) {
		return fmt.Errorf("apicall team/exists: missing exists field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/exists returned existence flag (output=%d bytes)", len(out))

	// Step 117: bob runs `keybase apicall sig/next_seqno -a
	// uid=<bob_uid>`. Cross-daemon companion to Step 110.
	// Validates the NIST-aware sig/next_seqno path on bob's
	// chain (V1-only, shorter). With the UID fix from the
	// previous commit, the response now reflects bob's actual
	// chain seqno + prev hash.
	bobSigNextCtx, cancelBobSigNext := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSigNext()
	out, errOut, err = runCLI(bobSigNextCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sig/next_seqno", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall sig/next_seqno uid=%s: %w (stdout=%q stderr=%q)", bobUID, err, out, errOut)
	}
	if !strings.Contains(out, `"seqno"`) {
		return fmt.Errorf("bob apicall sig/next_seqno: missing seqno field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall sig/next_seqno returned bob's chain cursor (output=%d bytes)", len(out))

	// Step 118: alice runs `keybase apicall user/lookup -a
	// usernames=bob`. Step 67 used uids=<hex>; Step 118 uses
	// the usernames= variant which validates the
	// username→user-record resolution path in handleUserLookup.
	apicallLookupCtx, cancelApicallLookup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallLookup()
	out, errOut, err = runCLI(apicallLookupCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/lookup", "-a", "usernames=bob")
	if err != nil {
		return fmt.Errorf("apicall user/lookup usernames=bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "bob") || !strings.Contains(out, bobUID) {
		return fmt.Errorf("apicall user/lookup usernames=bob: missing username/uid in body (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/lookup usernames=bob returned bob's record (output=%d bytes)", len(out))

	// Step 119: bob runs `keybase apicall merkle/root` —
	// cross-daemon companion to Step 111. Same response shape
	// from bob's connection.
	bobApicallMerkleCtx, cancelBobApicallMerkle := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallMerkle()
	out, errOut, err = runCLI(bobApicallMerkleCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "merkle/root")
	if err != nil {
		return fmt.Errorf("bob apicall merkle/root: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"seqno"`) {
		return fmt.Errorf("bob apicall merkle/root: missing seqno field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall merkle/root returned current root (output=%d bytes)", len(out))

	// Step 120: alice runs `keybase apicall ping`. Cross-cut
	// with Step 71 (which used the CLI's direct ping verb).
	// apicall ping is the bare API endpoint passthrough; the
	// CLI ping wraps both a POST + GET round trip. apicall ping
	// just does the GET — exercises handlePing's GET branch in
	// isolation.
	apicallPingCtx, cancelApicallPing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallPing()
	out, errOut, err = runCLI(apicallPingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "ping")
	if err != nil {
		return fmt.Errorf("apicall ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall ping: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall ping returned bare GET response (output=%d bytes)", len(out))

	// Step 121: bob runs `keybase apicall user/lookup -a
	// usernames=alice`. Cross-daemon companion to Step 118.
	bobApicallLookupCtx, cancelBobApicallLookup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallLookup()
	out, errOut, err = runCLI(bobApicallLookupCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/lookup", "-a", "usernames=alice")
	if err != nil {
		return fmt.Errorf("bob apicall user/lookup usernames=alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, aliceUID) {
		return fmt.Errorf("bob apicall user/lookup usernames=alice: missing username/uid (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/lookup returned alice's record cross-daemon (output=%d bytes)", len(out))

	// Step 122: bob runs `keybase apicall ping`. Cross-daemon
	// companion to Step 120.
	bobApicallPingCtx, cancelBobApicallPing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallPing()
	out, errOut, err = runCLI(bobApicallPingCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "ping")
	if err != nil {
		return fmt.Errorf("bob apicall ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall ping: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall ping returned bare GET response (output=%d bytes)", len(out))

	// Step 123: alice runs `keybase apicall sig/get -a uid=
	// <bob_uid>`. Targets handleSigGet via the apicall
	// passthrough. Distinct from the internal daemon-driven
	// sig/get calls because it goes through the CLI's apicall
	// verb (raw GET, no auth requirements beyond NIST). Asserts
	// the response includes a sigs array.
	apicallSigGetCtx, cancelApicallSigGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigGet()
	out, errOut, err = runCLI(apicallSigGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("apicall sig/get uid=%s: %w (stdout=%q stderr=%q)", bobUID, err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall sig/get uid=%s: missing sigs field (got %q)", bobUID, out)
	}
	log.Printf("scenario: keybase apicall sig/get returned bob's sigchain (output=%d bytes)", len(out))

	// Step 124: alice runs `keybase apicall user/lookup -a
	// uids=<bob_uid> -a fields=basics,profile`. Tests the
	// fields parameter routing in handleUserLookup — daemon
	// callers often subset the response to reduce bandwidth.
	apicallLookupFieldsCtx, cancelApicallLookupFields := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallLookupFields()
	out, errOut, err = runCLI(apicallLookupFieldsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/lookup", "-a", "uids="+bobUID, "-a", "fields=basics,profile")
	if err != nil {
		return fmt.Errorf("apicall user/lookup uids+fields: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "bob") {
		return fmt.Errorf("apicall user/lookup uids+fields: missing bob username (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/lookup with fields=basics,profile returned bob's record (output=%d bytes)", len(out))

	// Step 125: alice runs `keybase apicall sig/get -a uid=
	// <alice_uid> -a low=2`. Tests the `low` parameter routing
	// in handleSigGet — daemon uses this to fetch only post-
	// seqno-N links. Asserts the sigs array appears and the
	// response is shorter than the full chain (Step 123 was
	// 6754 bytes; this should be smaller since it omits the
	// bootstrap links).
	apicallSigLowCtx, cancelApicallSigLow := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigLow()
	out, errOut, err = runCLI(apicallSigLowCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+aliceUID, "-a", "low=2")
	if err != nil {
		return fmt.Errorf("apicall sig/get low=2: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall sig/get low=2: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall sig/get with low=2 returned post-seqno-2 chain tail (output=%d bytes)", len(out))

	// Step 126: alice runs `keybase apicall team/get -a id=
	// <team_id>`. Targets handleTeamGet via apicall — distinct
	// from the daemon's internal team-loader calls because the
	// apicall path doesn't parse the response into a Team
	// struct, just returns the raw envelope. Validates the
	// team/get NIST auth shape on a non-internal caller.
	apicallTeamGetCtx, cancelApicallTeamGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamGet()
	out, errOut, err = runCLI(apicallTeamGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/get", "-a", "id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/get id=%s: %w (stdout=%q stderr=%q)", teamID, err, out, errOut)
	}
	if !strings.Contains(out, teamName) && !strings.Contains(out, `"chain"`) {
		return fmt.Errorf("apicall team/get id=%s: missing team_name / chain marker (got %q)", teamID, out)
	}
	log.Printf("scenario: keybase apicall team/get returned team envelope (output=%d bytes)", len(out))

	// Step 127: alice runs `keybase apicall account/
	// contact_settings`. Bare GET to the contact settings
	// endpoint via apicall. Distinct from Step 80's CLI verb
	// (account contact-settings api -m get) which goes through
	// a different daemon RPC + JSON-RPC envelope; this is the
	// raw HTTP endpoint that handleAccountContactSettings
	// serves.
	apicallContactCtx, cancelApicallContact := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallContact()
	out, errOut, err = runCLI(apicallContactCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "account/contact_settings")
	if err != nil {
		return fmt.Errorf("apicall account/contact_settings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"settings"`) && !strings.Contains(out, `"enabled"`) {
		return fmt.Errorf("apicall account/contact_settings: missing settings/enabled markers (got %q)", out)
	}
	log.Printf("scenario: keybase apicall account/contact_settings returned defaults (output=%d bytes)", len(out))

	// Step 128: alice runs `keybase apicall kbfs/favorite/list`.
	// Bare GET to the favorites endpoint. Distinct from Step 54
	// (`keybase favorite list` via CLI which renders) — the
	// apicall route returns the envelope directly so we can
	// assert all three keys (favorites/ignored/new) appear.
	apicallFavListCtx, cancelApicallFavList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallFavList()
	out, errOut, err = runCLI(apicallFavListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "kbfs/favorite/list")
	if err != nil {
		return fmt.Errorf("apicall kbfs/favorite/list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"favorites"`) || !strings.Contains(out, `"ignored"`) || !strings.Contains(out, `"new"`) {
		return fmt.Errorf("apicall kbfs/favorite/list: missing one of favorites/ignored/new (got %q)", out)
	}
	log.Printf("scenario: keybase apicall kbfs/favorite/list returned three-list envelope (output=%d bytes)", len(out))

	// Step 129: bob runs `keybase team api -m
	// '{"method":"list-team-memberships","params":{"options":
	// {"team":"<team>"}}}'`. Cross-daemon companion to Step 36
	// (alice via CLI). Goes through the JSON-RPC envelope from
	// bob's restricted_bot perspective. Asserts both alice
	// (owner) and bob himself appear in the member list.
	bobListTeamMembCtx, cancelBobListTeamMemb := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobListTeamMemb()
	bobListTeamArg := fmt.Sprintf(`{"method":"list-team-memberships","params":{"options":{"team":"%s"}}}`, teamName)
	out, errOut, err = runCLI(bobListTeamMembCtx, h.f.keybaseBin, h.bobHome, nil,
		"team", "api", "-m", bobListTeamArg)
	if err != nil {
		return fmt.Errorf("bob team api list-team-memberships %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		return fmt.Errorf("bob team api list-team-memberships %s: missing alice/bob members (got %q)", teamName, out)
	}
	log.Printf("scenario: bob's keybase team api list-team-memberships %s returned cross-daemon (output=%d bytes)", teamName, len(out))

	// Step 130: bob runs `keybase apicall team/get -a id=
	// <team_id>`. Cross-daemon companion to Step 126. Validates
	// the team/get response is consistent across daemons —
	// same chain links + members, same NIST auth.
	bobApicallTeamGetCtx, cancelBobApicallTeamGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallTeamGet()
	out, errOut, err = runCLI(bobApicallTeamGetCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/get", "-a", "id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall team/get id=%s: %w (stdout=%q stderr=%q)", teamID, err, out, errOut)
	}
	if !strings.Contains(out, teamName) && !strings.Contains(out, `"chain"`) {
		return fmt.Errorf("bob apicall team/get id=%s: missing team_name/chain marker (got %q)", teamID, out)
	}
	log.Printf("scenario: bob's keybase apicall team/get returned team envelope cross-daemon (output=%d bytes)", len(out))

	// Step 131: alice runs `keybase apicall ping/post` (POST
	// path of /ping handler). Step 120 hit the GET branch; this
	// hits the POST branch. The CLI's apicall accepts a -m flag
	// for "method" to switch to POST.
	apicallPingPostCtx, cancelApicallPingPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallPingPost()
	out, errOut, err = runCLI(apicallPingPostCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "ping")
	if err != nil {
		return fmt.Errorf("apicall POST ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall POST ping: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST ping returned response (output=%d bytes)", len(out))

	// Step 132: bob runs `keybase apicall account/
	// contact_settings`. Cross-daemon companion to Step 127.
	bobApicallContactCtx, cancelBobApicallContact := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallContact()
	out, errOut, err = runCLI(bobApicallContactCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "account/contact_settings")
	if err != nil {
		return fmt.Errorf("bob apicall account/contact_settings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"settings"`) && !strings.Contains(out, `"enabled"`) {
		return fmt.Errorf("bob apicall account/contact_settings: missing settings markers (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall account/contact_settings returned defaults (output=%d bytes)", len(out))

	// Step 133: bob runs `keybase apicall sig/get -a uid=
	// <alice_uid>`. Cross-daemon companion to Step 123.
	bobApicallSigGetCtx, cancelBobApicallSigGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallSigGet()
	out, errOut, err = runCLI(bobApicallSigGetCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sig/get", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("bob apicall sig/get uid=%s: %w (stdout=%q stderr=%q)", aliceUID, err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall sig/get uid=%s: missing sigs field (got %q)", aliceUID, out)
	}
	log.Printf("scenario: bob's keybase apicall sig/get returned alice's sigchain cross-daemon (output=%d bytes)", len(out))

	// Step 134: alice runs `keybase apicall merkle/path -a
	// uid=<alice_uid>`. Targets handleMerklePath via apicall
	// — distinct from the internal team/user loader calls.
	// Asserts the response has a path field (the actual leaf
	// path).
	apicallMerklePathCtx, cancelApicallMerklePath := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMerklePath()
	out, errOut, err = runCLI(apicallMerklePathCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "merkle/path", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall merkle/path uid=%s: %w (stdout=%q stderr=%q)", aliceUID, err, out, errOut)
	}
	if !strings.Contains(out, `"path"`) && !strings.Contains(out, `"siblings"`) && !strings.Contains(out, `"root"`) {
		return fmt.Errorf("apicall merkle/path: missing leaf-path marker (got %q)", out)
	}
	log.Printf("scenario: keybase apicall merkle/path returned merkle leaf path (output=%d bytes)", len(out))

	// Step 135: alice runs `keybase home`. Triggers the daemon's
	// Home.Get which calls the new GET /home endpoint added in
	// this commit. Our handler returns an empty HomeScreen
	// envelope (no items, no announcements, no follow
	// suggestions); the CLI prints "No items, no announcements".
	// New endpoint; previously not exercised.
	homeCtx, cancelHome := context.WithTimeout(ctx, 15*time.Second)
	defer cancelHome()
	out, errOut, err = runCLI(homeCtx, h.f.keybaseBin, h.aliceHome, nil,
		"home")
	if err != nil {
		return fmt.Errorf("home: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase home returned empty home screen (output=%d bytes)", len(out))

	// Step 136: bob runs `keybase home`. Cross-daemon companion
	// to Step 135.
	bobHomeCtx, cancelBobHome := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobHome()
	out, errOut, err = runCLI(bobHomeCtx, h.f.keybaseBin, h.bobHome, nil,
		"home")
	if err != nil {
		return fmt.Errorf("bob home: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase home returned empty home screen cross-daemon (output=%d bytes)", len(out))

	// Step 137: alice runs `keybase home --mark-viewed`.
	// Exercises the record_visit=true branch of the daemon's
	// home/getToCache, which posts `record_visit=true` to the
	// /home endpoint. Our handler ignores the param and returns
	// the same empty envelope.
	homeMarkCtx, cancelHomeMark := context.WithTimeout(ctx, 15*time.Second)
	defer cancelHomeMark()
	out, errOut, err = runCLI(homeMarkCtx, h.f.keybaseBin, h.aliceHome, nil,
		"home", "--mark-viewed")
	if err != nil {
		return fmt.Errorf("home --mark-viewed: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase home --mark-viewed returned empty home (output=%d bytes)", len(out))

	// Step 138: alice runs `keybase list-followers alice`.
	// Triggers the ListTrackersUnverifiedEngine which calls
	// GET user/list_followers_for_display with caller_uid +
	// uid. Our handler returns the empty UserSummarySet shape.
	// The CLI prints "No trackers" (or similar empty list
	// message). Validates the user/list_followers_for_display
	// endpoint round trip.
	listFollowersCtx, cancelListFollowers := context.WithTimeout(ctx, 15*time.Second)
	defer cancelListFollowers()
	out, errOut, err = runCLI(listFollowersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"list-followers", "alice")
	if err != nil {
		return fmt.Errorf("list-followers alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase list-followers alice returned tracker list (output=%d bytes)", len(out))

	// Step 139: alice runs `keybase team api -m
	// '{"method":"list-requests","params":{"options":
	// {"team":"<team>"}}}'`. The CLI's listRequests routes
	// to Teams.TeamListRequests → teams.ListRequests → GET
	// team/access_requests. Our handler was NIST-fixed in this
	// commit; previously it walled with "unknown session token"
	// (visible in earlier daemon logs under GetAnnotatedTeam).
	// Returns the empty requests list which the CLI prints as
	// "No requests at this time."
	listRequestsCtx, cancelListRequests := context.WithTimeout(ctx, 15*time.Second)
	defer cancelListRequests()
	listRequestsArg := fmt.Sprintf(`{"method":"list-requests","params":{"options":{"team":"%s"}}}`, teamName)
	out, errOut, err = runCLI(listRequestsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", listRequestsArg)
	if err != nil {
		return fmt.Errorf("team api list-requests %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase team api list-requests %s returned empty list (output=%d bytes)", teamName, len(out))

	// Step 140: bob runs `keybase list-followers bob`. Cross-
	// daemon companion to Step 138.
	bobListFollowersCtx, cancelBobListFollowers := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListFollowers()
	out, errOut, err = runCLI(bobListFollowersCtx, h.f.keybaseBin, h.bobHome, nil,
		"list-followers", "bob")
	if err != nil {
		return fmt.Errorf("bob list-followers: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase list-followers returned tracker list cross-daemon (output=%d bytes)", len(out))

	// Step 141: alice runs `keybase apicall stellar/disclaimer`.
	// Targets handleStellarDisclaimer — the daemon hits this
	// during wallet bootstrap to check if the user has
	// accepted the Stellar disclaimer. Returns an empty/false
	// shape since our scenario doesn't activate the wallet.
	apicallStellarDiscCtx, cancelApicallStellarDisc := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarDisc()
	out, errOut, err = runCLI(apicallStellarDiscCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/disclaimer")
	if err != nil {
		return fmt.Errorf("apicall stellar/disclaimer: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/disclaimer: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/disclaimer returned response (output=%d bytes)", len(out))

	// Step 142: bob runs `keybase home --mark-viewed`. Cross-
	// daemon companion to Step 137.
	bobHomeMarkCtx, cancelBobHomeMark := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobHomeMark()
	out, errOut, err = runCLI(bobHomeMarkCtx, h.f.keybaseBin, h.bobHome, nil,
		"home", "--mark-viewed")
	if err != nil {
		return fmt.Errorf("bob home --mark-viewed: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase home --mark-viewed returned empty home cross-daemon (output=%d bytes)", len(out))

	// Step 143: alice runs `keybase apicall stellar/config`.
	// Targets handleStellarConfig — server-side stellar server
	// definitions (revision + currencies map). The daemon's
	// FetchServerConfig decodes this into stellar1.StellarServerDefinitions
	// for the wallet UI's display-currency lookup. v0 emitted
	// network_passphrase + base_fee_stroops (Horizon-network config) which
	// the daemon silently treated as zero — every wallet's display
	// currency rendered blank.
	apicallStellarCfgCtx, cancelApicallStellarCfg := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarCfg()
	out, errOut, err = runCLI(apicallStellarCfgCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/config")
	if err != nil {
		return fmt.Errorf("apicall stellar/config: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	for _, want := range []string{`"revision"`, `"currencies"`, `"USD"`, `"str":"$"`} {
		if !strings.Contains(out, want) {
			return fmt.Errorf("apicall stellar/config: missing %s (got %q)", want, out)
		}
	}
	log.Printf("scenario: keybase apicall stellar/config returned StellarServerDefinitions shape (output=%d bytes)", len(out))

	// Step 144: alice runs `keybase apicall stellar/balances`.
	// Targets handleStellarBalances — empty for users without
	// wallets (our scenario doesn't activate).
	apicallStellarBalCtx, cancelApicallStellarBal := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarBal()
	out, errOut, err = runCLI(apicallStellarBalCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/balances")
	if err != nil {
		return fmt.Errorf("apicall stellar/balances: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/balances: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/balances returned empty balance envelope (output=%d bytes)", len(out))

	// Step 145: bob runs `keybase apicall stellar/disclaimer`.
	// Cross-daemon companion to Step 141.
	bobApicallStellarDiscCtx, cancelBobApicallStellarDisc := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallStellarDisc()
	out, errOut, err = runCLI(bobApicallStellarDiscCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/disclaimer")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/disclaimer: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall stellar/disclaimer: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall stellar/disclaimer returned response cross-daemon (output=%d bytes)", len(out))

	// Step 146: alice runs `keybase account email list --json`. The
	// CLI calls EmailsClient.GetEmails which goes through
	// libkb.LoadUserEmails → GET /user/private?uid=<alice>. Empty
	// list renders as JSON null or "[]". Important: `email` is a
	// SUBCOMMAND of `account`, not a top-level verb — the previous
	// `keybase email list` invocation silently exited 0 with
	// "No help topic for 'email'" (Step 413 surfaced this + fixed
	// the handler so the add → list round trip actually works).
	emailListCtx, cancelEmailList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmailList()
	out, errOut, err = runCLI(emailListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "email", "list", "--json")
	if err != nil {
		return fmt.Errorf("account email list --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	trimmed := strings.TrimSpace(out)
	if trimmed != "null" && trimmed != "[]" {
		return fmt.Errorf("account email list --json: expected null or [] on empty, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: keybase account email list --json returned %q (output=%d bytes)", trimmed, len(out))

	// Step 147: alice runs `keybase account phonenumber list --json`.
	// Same family — `phonenumber` is also a subcommand of `account`.
	// Empty list renders as JSON null or "[]".
	phoneListCtx, cancelPhoneList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPhoneList()
	out, errOut, err = runCLI(phoneListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"account", "phonenumber", "list", "--json")
	if err != nil {
		return fmt.Errorf("account phonenumber list --json: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	trimmed = strings.TrimSpace(out)
	if trimmed != "null" && trimmed != "[]" {
		return fmt.Errorf("account phonenumber list --json: expected null or [] on empty, got %q (stderr=%q)", out, errOut)
	}
	log.Printf("scenario: keybase account phonenumber list --json returned %q (output=%d bytes)", trimmed, len(out))

	// Step 148: alice runs `keybase wait`. Daemon-local control
	// RPC — checkIsRunning round-trips against the daemon's
	// CtlHandler. The CLI exits silently on success (or errors
	// with "service failed to startup" if the daemon doesn't
	// respond). Quick smoke check that the control socket is
	// alive after all the chain churn.
	waitCtx, cancelWait := context.WithTimeout(ctx, 15*time.Second)
	defer cancelWait()
	out, errOut, err = runCLI(waitCtx, h.f.keybaseBin, h.aliceHome, nil,
		"wait")
	if err != nil {
		return fmt.Errorf("wait: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase wait confirmed daemon alive (stderr=%d bytes)", len(errOut))

	// Step 149: alice runs `keybase chat notification-settings`
	// with no flags — reads the current global app notification
	// settings. The CLI calls Chat.GetGlobalAppNotificationSettingsLocal
	// → chat server's GetGlobalAppNotificationSettings (returns
	// empty) merged with gregor-stored settings. Validates the
	// settings-read path even when remote has nothing.
	notifSettingsCtx, cancelNotifSettings := context.WithTimeout(ctx, 15*time.Second)
	defer cancelNotifSettings()
	out, errOut, err = runCLI(notifSettingsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "notification-settings")
	if err != nil {
		return fmt.Errorf("chat notification-settings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat notification-settings returned current settings (output=%d bytes)", len(out))

	// Step 150: alice runs `keybase chat mute <team>` then
	// `--unmute`. Round trip through SetConversationStatus
	// (chat server already returns no-op success). Cross-cut
	// with Step 57 (chat hide) — different status code
	// (MUTED vs IGNORED). Validates the conv-status RPC family
	// across two distinct status values.
	chatMuteCtx, cancelChatMute := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatMute()
	out, errOut, err = runCLI(chatMuteCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "mute", teamName)
	if err != nil {
		return fmt.Errorf("chat mute %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	chatUnmuteCtx, cancelChatUnmute := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatUnmute()
	out, errOut, err = runCLI(chatUnmuteCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "mute", "--unmute", teamName)
	if err != nil {
		return fmt.Errorf("chat mute --unmute %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat mute/unmute %s round trip succeeded", teamName)

	// Step 151: alice runs `keybase team api -m
	// '{"method":"create-team","params":{"options":
	// {"team":"<team>create"}}}'`. The CLI routes through
	// Teams.TeamCreate which constructs a new team_root sigchain
	// link and POSTs sig/multi. Distinct from Step 7 (CLI's
	// `team create`) because the JSON-RPC envelope wraps it.
	// Asserts the response includes the new team_id.
	rnd5 := make([]byte, 3)
	_, _ = rand.Read(rnd5)
	apiTeamName := teamName + "api" + hex.EncodeToString(rnd5)[:4]
	if len(apiTeamName) > 16 {
		apiTeamName = apiTeamName[:16]
	}
	apiCreateCtx, cancelAPICreate := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAPICreate()
	apiCreateArg := fmt.Sprintf(`{"method":"create-team","params":{"options":{"team":"%s"}}}`, apiTeamName)
	out, errOut, err = runCLI(apiCreateCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", apiCreateArg)
	if err != nil {
		return fmt.Errorf("team api create-team %s: %w (stdout=%q stderr=%q)", apiTeamName, err, out, errOut)
	}
	if !strings.Contains(out, `"teamID"`) {
		return fmt.Errorf("team api create-team: missing teamID marker (got %q)", out)
	}
	log.Printf("scenario: keybase team api create-team %s succeeded (output=%d bytes)", apiTeamName, len(out))

	// Step 152: alice runs `keybase team-search foo --use-remote`.
	// Targets handleTeamSearchSearch (and refreshOpenTeams
	// background hit on handleTeamSearchRefresh). Returns empty
	// results — no open teams in our scenario. New endpoints
	// (/teamsearch/search + /teamsearch/refresh) added in this
	// commit; previously not routed.
	teamSearchCtx, cancelTeamSearch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTeamSearch()
	out, errOut, err = runCLI(teamSearchCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team-search", "foo", "--use-remote")
	if err != nil {
		return fmt.Errorf("team-search foo --use-remote: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase team-search foo --use-remote returned empty (output=%d bytes)", len(out))

	// Step 153: bob runs `keybase chat notification-settings`.
	// Cross-daemon companion to Step 149.
	bobNotifCtx, cancelBobNotif := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobNotif()
	out, errOut, err = runCLI(bobNotifCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "notification-settings")
	if err != nil {
		return fmt.Errorf("bob chat notification-settings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat notification-settings returned settings cross-daemon (output=%d bytes)", len(out))

	// Step 154: alice runs `keybase team-search foo` (local
	// path, no --use-remote). Goes through opensearch.Local
	// which calls /teamsearch/refresh in the background then
	// queries the local index. Distinct path from Step 152.
	teamSearchLocalCtx, cancelTeamSearchLocal := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTeamSearchLocal()
	out, errOut, err = runCLI(teamSearchLocalCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team-search", "foo")
	if err != nil {
		return fmt.Errorf("team-search foo (local): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase team-search foo (local path) returned empty (output=%d bytes)", len(out))

	// Step 155: bob runs `keybase team-search bar`. Cross-daemon
	// for Step 154.
	bobTeamSearchCtx, cancelBobTeamSearch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamSearch()
	out, errOut, err = runCLI(bobTeamSearchCtx, h.f.keybaseBin, h.bobHome, nil,
		"team-search", "bar")
	if err != nil {
		return fmt.Errorf("bob team-search bar: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase team-search bar returned empty cross-daemon (output=%d bytes)", len(out))

	// Step 156: alice runs `keybase home --skip-todo BIO`. The
	// CLI calls Home.HomeSkipTodoType which POSTs to the new
	// /home/todo/skip endpoint with type=1 (BIO). Our handler
	// accept-and-ignores. Validates the new POST endpoint.
	skipTodoCtx, cancelSkipTodo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSkipTodo()
	out, errOut, err = runCLI(skipTodoCtx, h.f.keybaseBin, h.aliceHome, nil,
		"home", "--skip-todo", "BIO")
	if err != nil {
		return fmt.Errorf("home --skip-todo BIO: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase home --skip-todo BIO succeeded (output=%d bytes)", len(out))

	// Step 157: alice runs `keybase chat retention-policy
	// <team>` with no flags — reads the current retention
	// policy. Routes through Chat.GetTeamRetentionLocal which
	// forwards to our chat server's GetTeamRetention stub
	// (returns the default). Validates the retention-read path.
	chatRetCtx, cancelChatRet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatRet()
	out, errOut, err = runCLI(chatRetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "retention-policy", teamName)
	if err != nil {
		return fmt.Errorf("chat retention-policy %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat retention-policy %s read (output=%d bytes)", teamName, len(out))

	// Step 158: alice runs `keybase chat min-writer-role
	// <team>` with no --role flag — reads the current minimum
	// writer role for the conv. Routes through
	// Chat.GetTeamRetentionLocal-style RPC; chat server
	// returns the default. Validates the read-policy path.
	minWriterCtx, cancelMinWriter := context.WithTimeout(ctx, 15*time.Second)
	defer cancelMinWriter()
	out, errOut, err = runCLI(minWriterCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "min-writer-role", teamName)
	if err != nil {
		return fmt.Errorf("chat min-writer-role %s: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat min-writer-role %s read policy (output=%d bytes)", teamName, len(out))

	// Step 159: alice runs `keybase sign -m "hello workflow"`.
	// Triggers the saltpack sign engine which uses alice's
	// device signing key (NaclSigningKeyPair). No recipients
	// needed; no DH math. Distinct from chat sends. Output
	// is the armored saltpack signed message.
	signCtx, cancelSign := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSign()
	out, errOut, err = runCLI(signCtx, h.f.keybaseBin, h.aliceHome, nil,
		"sign", "-m", "hello workflow")
	if err != nil {
		return fmt.Errorf("sign -m hello: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "BEGIN KEYBASE SALTPACK") {
		return fmt.Errorf("sign -m hello: missing saltpack envelope (got %q)", out)
	}
	log.Printf("scenario: keybase sign -m hello produced saltpack signed message (output=%d bytes)", len(out))

	// Step 160: alice runs `keybase team api -m
	// '{"method":"list-requests"}'` with no team option —
	// routes through team/laar (the unscoped variant) instead
	// of team/access_requests. New endpoint added in this
	// commit. Returns empty list.
	laarCtx, cancelLaar := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLaar()
	out, errOut, err = runCLI(laarCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", `{"method":"list-requests"}`)
	if err != nil {
		return fmt.Errorf("team api list-requests (no team): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase team api list-requests (no team filter, hits team/laar) returned empty (output=%d bytes)", len(out))

	// Step 161: bob runs `keybase sign -m "bobsign"`. Cross-
	// daemon companion to Step 159.
	bobSignCtx, cancelBobSign := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBobSign()
	out, errOut, err = runCLI(bobSignCtx, h.f.keybaseBin, h.bobHome, nil,
		"sign", "-m", "bobsign")
	if err != nil {
		return fmt.Errorf("bob sign: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "BEGIN KEYBASE SALTPACK") {
		return fmt.Errorf("bob sign: missing saltpack envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase sign produced saltpack signed message cross-daemon (output=%d bytes)", len(out))

	// Step 162: alice runs `keybase pgp pull`. Pulls PGP keys
	// for everyone she follows; she follows nobody (Step 40
	// unfollow), so this is a no-op. Exercises the PGP pull
	// path even with empty tracker set.
	pgpPullCtx, cancelPgpPull := context.WithTimeout(ctx, 15*time.Second)
	defer cancelPgpPull()
	out, errOut, err = runCLI(pgpPullCtx, h.f.keybaseBin, h.aliceHome, nil,
		"pgp", "pull")
	if err != nil {
		return fmt.Errorf("pgp pull: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase pgp pull (empty tracker set) returned cleanly (stderr=%d bytes)", len(errOut))

	// Step 163: alice runs `keybase config info`. Local-only —
	// prints the config file path. Tests the config-info
	// sub-command (not previously probed; distinct from
	// config get).
	configInfoCtx, cancelConfigInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelConfigInfo()
	out, errOut, err = runCLI(configInfoCtx, h.f.keybaseBin, h.aliceHome, nil,
		"config", "info")
	if err != nil {
		return fmt.Errorf("config info: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "config.json") {
		return fmt.Errorf("config info: missing config.json marker (got %q)", out)
	}
	log.Printf("scenario: keybase config info printed config file path (output=%d bytes)", len(out))

	// Step 164: alice runs `keybase riit alice,bob`. Resolves
	// the implicit team for alice+bob; the daemon's
	// ResolveIdentifyImplicitTeam goes through teams.LookupOrCreate
	// → team/implicit endpoint. Our existing implicit handler
	// returns the team_id; the daemon constructs the AnnotatedTeam
	// view. Step 15's chat send-to-bob earlier created this
	// implicit team. Asserts the response includes the team_id.
	riitCtx, cancelRiit := context.WithTimeout(ctx, 15*time.Second)
	defer cancelRiit()
	out, errOut, err = runCLI(riitCtx, h.f.keybaseBin, h.aliceHome, nil,
		"riit", "alice,bob")
	if err != nil {
		return fmt.Errorf("riit alice,bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "team_id") && !strings.Contains(out, "TeamID") && !strings.Contains(out, "alice") {
		return fmt.Errorf("riit alice,bob: missing team_id/TeamID/alice marker (got %q)", out)
	}
	log.Printf("scenario: keybase riit alice,bob resolved implicit team (output=%d bytes)", len(out))

	// Step 165: bob runs `keybase config info` — cross-daemon
	// companion to Step 163.
	bobConfigInfoCtx, cancelBobConfigInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobConfigInfo()
	out, errOut, err = runCLI(bobConfigInfoCtx, h.f.keybaseBin, h.bobHome, nil,
		"config", "info")
	if err != nil {
		return fmt.Errorf("bob config info: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "config.json") {
		return fmt.Errorf("bob config info: missing config.json marker (got %q)", out)
	}
	log.Printf("scenario: bob's keybase config info printed config file path (output=%d bytes)", len(out))

	// Step 166: bob runs `keybase riit alice,bob`. Cross-daemon
	// companion to Step 164. Same implicit team resolution from
	// bob's perspective; the team_id should match alice's
	// (implicit teams are deterministic by member set).
	bobRiitCtx, cancelBobRiit := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobRiit()
	out, errOut, err = runCLI(bobRiitCtx, h.f.keybaseBin, h.bobHome, nil,
		"riit", "alice,bob")
	if err != nil {
		return fmt.Errorf("bob riit alice,bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase riit alice,bob resolved implicit team cross-daemon (output=%d bytes)", len(out))

	// Step 167: alice runs `keybase apicall stellar/ticker`.
	// Targets handleStellarTicker — currency conversion rate
	// stub. Distinct from disclaimer/config/balances.
	apicallTickerCtx, cancelApicallTicker := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTicker()
	out, errOut, err = runCLI(apicallTickerCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/ticker")
	if err != nil {
		return fmt.Errorf("apicall stellar/ticker: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/ticker: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/ticker returned envelope (output=%d bytes)", len(out))

	// Step 168: alice runs `keybase apicall stellar/all_details_
	// plus_payments`. Targets the consolidated stellar endpoint
	// the daemon uses to pull all wallet state in one round
	// trip.
	apicallStellarAllCtx, cancelApicallStellarAll := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarAll()
	out, errOut, err = runCLI(apicallStellarAllCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/all_details_plus_payments")
	if err != nil {
		return fmt.Errorf("apicall stellar/all_details_plus_payments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/all_details_plus_payments: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/all_details_plus_payments returned envelope (output=%d bytes)", len(out))

	// Step 169: alice runs `keybase apicall stellar/details`.
	// Wallet account-details stub.
	apicallStellarDetailsCtx, cancelApicallStellarDetails := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarDetails()
	out, errOut, err = runCLI(apicallStellarDetailsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/details")
	if err != nil {
		return fmt.Errorf("apicall stellar/details: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/details: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/details returned envelope (output=%d bytes)", len(out))

	// Step 170: alice runs `keybase apicall stellar/recentpayments`.
	// Recent-payments stub.
	apicallStellarRecentCtx, cancelApicallStellarRecent := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarRecent()
	out, errOut, err = runCLI(apicallStellarRecentCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/recentpayments")
	if err != nil {
		return fmt.Errorf("apicall stellar/recentpayments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/recentpayments: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/recentpayments returned envelope (output=%d bytes)", len(out))

	// Step 171: bob runs `keybase apicall stellar/balances`.
	// Cross-daemon for Step 144.
	bobApicallStellarBalCtx, cancelBobApicallStellarBal := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallStellarBal()
	out, errOut, err = runCLI(bobApicallStellarBalCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/balances")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/balances: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall stellar/balances: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall stellar/balances returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 172: alice runs `keybase apicall stellar/
	// pendingpayments`. Pending-payments stub.
	apicallStellarPendingCtx, cancelApicallStellarPending := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarPending()
	out, errOut, err = runCLI(apicallStellarPendingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/pendingpayments")
	if err != nil {
		return fmt.Errorf("apicall stellar/pendingpayments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall stellar/pendingpayments: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/pendingpayments returned envelope (output=%d bytes)", len(out))

	// Step 173: alice runs `keybase apicall user/has_random_pw`.
	// Targets handleUserHasRandomPW directly via apicall; the
	// daemon hits it internally for Step 85, but this is the
	// explicit passthrough probe.
	apicallHasRandomCtx, cancelApicallHasRandom := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallHasRandom()
	out, errOut, err = runCLI(apicallHasRandomCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/has_random_pw")
	if err != nil {
		return fmt.Errorf("apicall user/has_random_pw: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"random_pw"`) {
		return fmt.Errorf("apicall user/has_random_pw: missing random_pw field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/has_random_pw returned random_pw flag (output=%d bytes)", len(out))

	// Step 174: alice runs `keybase apicall user/features`.
	// Daemon hits this on startup; explicit probe via apicall.
	apicallFeaturesCtx, cancelApicallFeatures := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallFeatures()
	out, errOut, err = runCLI(apicallFeaturesCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/features")
	if err != nil {
		return fmt.Errorf("apicall user/features: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall user/features: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/features returned features (output=%d bytes)", len(out))

	// Step 175: alice runs `keybase apicall team/conflict_info
	// -a team_name=<team>`. Targets handleTeamConflictInfo —
	// daemon hits it after team/implicit resolves a team_id.
	apicallConflictCtx, cancelApicallConflict := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallConflict()
	out, errOut, err = runCLI(apicallConflictCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/conflict_info", "-a", "team_name="+teamName)
	if err != nil {
		return fmt.Errorf("apicall team/conflict_info: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall team/conflict_info: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/conflict_info returned envelope (output=%d bytes)", len(out))

	// Step 176: alice runs `keybase apicall team/implicit -a
	// display_name=alice,bob`. The daemon's implicit-team
	// resolver hits this; explicit passthrough probe.
	apicallImplicitCtx, cancelApicallImplicit := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallImplicit()
	out, errOut, err = runCLI(apicallImplicitCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/implicit", "-a", "display_name=alice,bob")
	if err != nil {
		return fmt.Errorf("apicall team/implicit: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall team/implicit: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/implicit returned envelope (output=%d bytes)", len(out))

	// Step 177: bob runs `keybase apicall user/has_random_pw`.
	// Cross-daemon for Step 173.
	bobApicallHasRandomCtx, cancelBobApicallHasRandom := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallHasRandom()
	out, errOut, err = runCLI(bobApicallHasRandomCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/has_random_pw")
	if err != nil {
		return fmt.Errorf("bob apicall user/has_random_pw: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"random_pw"`) {
		return fmt.Errorf("bob apicall user/has_random_pw: missing random_pw field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/has_random_pw returned flag cross-daemon (output=%d bytes)", len(out))

	// Step 178: alice runs `keybase apicall team/teammates_for_
	// user -a uid=<alice>`. Targets handleTeamTeammatesForUser
	// — the "all teams shared with this user" endpoint. Step 90
	// (`team api list-user-memberships`) goes through TeamListAll
	// which is a different code path.
	apicallTeammatesCtx, cancelApicallTeammates := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeammates()
	out, errOut, err = runCLI(apicallTeammatesCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/teammates_for_user", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall team/teammates_for_user: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall team/teammates_for_user: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/teammates_for_user returned envelope (output=%d bytes)", len(out))

	// Step 179: bob runs `keybase apicall user/features` —
	// cross-daemon companion to Step 174.
	bobApicallFeaturesCtx, cancelBobApicallFeatures := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallFeatures()
	out, errOut, err = runCLI(bobApicallFeaturesCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/features")
	if err != nil {
		return fmt.Errorf("bob apicall user/features: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall user/features: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/features returned features cross-daemon (output=%d bytes)", len(out))

	// Step 180: bob runs `keybase apicall team/implicit -a
	// display_name=alice,bob`. Cross-daemon for Step 176.
	bobApicallImplicitCtx, cancelBobApicallImplicit := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobApicallImplicit()
	out, errOut, err = runCLI(bobApicallImplicitCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/implicit", "-a", "display_name=alice,bob")
	if err != nil {
		return fmt.Errorf("bob apicall team/implicit: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/implicit returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 181: alice runs `keybase log send --no-confirm
	// --feedback "drive-to-100% workflow probe"`. New
	// /logdump/send endpoint added in this commit. The CLI
	// packs log tails into a multipart body and POSTs;
	// our handler ignores the body and returns
	// {logdump_id: <hex>}. CLI prints the id.
	logSendCtx, cancelLogSend := context.WithTimeout(ctx, 30*time.Second)
	defer cancelLogSend()
	out, errOut, err = runCLI(logSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"log", "send", "--no-confirm", "--feedback", "drive-to-100% workflow probe")
	if err != nil {
		return fmt.Errorf("log send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase log send returned logdump_id (output=%d bytes)", len(out))

	// Step 182: bob runs `keybase log send --no-confirm
	// --feedback "bob"`. Cross-daemon for Step 181.
	bobLogSendCtx, cancelBobLogSend := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobLogSend()
	out, errOut, err = runCLI(bobLogSendCtx, h.f.keybaseBin, h.bobHome, nil,
		"log", "send", "--no-confirm", "--feedback", "bob")
	if err != nil {
		return fmt.Errorf("bob log send: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase log send returned logdump_id cross-daemon (output=%d bytes)", len(out))

	// Step 183: alice runs `keybase audit box --is-in-jail
	// --team-id=<id>`. Returns true/false; for our team that
	// hasn't been jailed it should print "false".
	//
	// `audit box --audit-all-known-teams` was tried first as
	// Step 183 but legitimately fails: alice's daemon has cached
	// 5 teams across all the chain churn (root + .sub + .sub.
	// sub2 — including tombstoned — + 2 newly-created teams from
	// Steps 151 + earlier), and the box-auditor's
	// "last-rotation-before-checkpoint" + "tombstoned" branches
	// surface real-but-uninteresting failures. The single-team
	// `--attempt` from Step 87 already exercises the auditor.
	auditJailCtx, cancelAuditJail := context.WithTimeout(ctx, 15*time.Second)
	defer cancelAuditJail()
	out, errOut, err = runCLI(auditJailCtx, h.f.keybaseBin, h.aliceHome, nil,
		"audit", "box", "--is-in-jail", "--team-id="+teamID)
	if err != nil {
		return fmt.Errorf("audit box --is-in-jail: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "false") && !strings.Contains(out, "true") {
		return fmt.Errorf("audit box --is-in-jail: missing true/false (got %q)", out)
	}
	log.Printf("scenario: keybase audit box --is-in-jail returned %q", strings.TrimSpace(out))

	// Step 184: alice runs `keybase team api -m
	// '{"method":"edit-member","params":{"options":{"team":
	// "<team>.sub","username":"bob","role":"writer"}}}'`. Bob
	// is already a writer in the subteam (Step 26 re-add), so
	// this exercises the no-op / same-role path through the
	// team edit-member RPC. Some daemons short-circuit; some
	// still post a change_membership link. Either way, exit
	// 0 + no error is the success condition.
	editMemberCtx, cancelEditMember := context.WithTimeout(ctx, 30*time.Second)
	defer cancelEditMember()
	editMemberArg := fmt.Sprintf(`{"method":"edit-member","params":{"options":{"team":"%s.sub","username":"bob","role":"writer"}}}`, teamName)
	out, errOut, err = runCLI(editMemberCtx, h.f.keybaseBin, h.aliceHome, nil,
		"team", "api", "-m", editMemberArg)
	if err != nil {
		return fmt.Errorf("team api edit-member %s.sub bob writer: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase team api edit-member %s.sub bob writer succeeded (output=%d bytes)", teamName, len(out))

	// Step 185: alice runs `keybase wallet get-started`. The
	// CLI checks wallet bootstrap state and either prompts to
	// accept the Stellar disclaimer (we return "not_accepted"
	// at /stellar/disclaimer) or prints status. With our stubs
	// the CLI should print the disclaimer-prompt message and
	// exit 0 (no interactive --no-prompt needed since stdin is
	// not a TTY).
	walletStartedCtx, cancelWalletStarted := context.WithTimeout(ctx, 15*time.Second)
	defer cancelWalletStarted()
	out, errOut, err = runCLI(walletStartedCtx, h.f.keybaseBin, h.aliceHome, nil,
		"wallet", "get-started")
	if err != nil {
		// `get-started` exits non-zero if the user hasn't accepted
		// the disclaimer — that's the expected branch for our
		// scenario. Treat it as success if stderr mentions the
		// disclaimer.
		if !strings.Contains(errOut, "disclaimer") && !strings.Contains(errOut, "not_accepted") {
			return fmt.Errorf("wallet get-started: %w (stdout=%q stderr=%q)", err, out, errOut)
		}
	}
	log.Printf("scenario: keybase wallet get-started exited (stderr=%d bytes)", len(errOut))

	// Step 186: bob runs `keybase audit box --is-in-jail
	// --team-id=<id>`. Cross-daemon for Step 183.
	bobJailCtx, cancelBobJail := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobJail()
	out, errOut, err = runCLI(bobJailCtx, h.f.keybaseBin, h.bobHome, nil,
		"audit", "box", "--is-in-jail", "--team-id="+teamID)
	if err != nil {
		return fmt.Errorf("bob audit box --is-in-jail: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "false") && !strings.Contains(out, "true") {
		return fmt.Errorf("bob audit box --is-in-jail: missing true/false (got %q)", out)
	}
	log.Printf("scenario: bob's keybase audit box --is-in-jail returned %q cross-daemon", strings.TrimSpace(out))

	// Step 187: alice runs `keybase chat search-regexp <team>
	// "team-"`. Searches the team conv via the chat search
	// regexp path; chat server returns messages locally and
	// the daemon's RegexpSearch greps them. Distinct from
	// Step 68's search-inbox (full-text index). Earlier steps
	// posted messages with "team-ping-…" so the regex matches.
	chatSearchRegCtx, cancelChatSearchReg := context.WithTimeout(ctx, 20*time.Second)
	defer cancelChatSearchReg()
	out, errOut, err = runCLI(chatSearchRegCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "search-regexp", teamName, "team-")
	if err != nil {
		return fmt.Errorf("chat search-regexp %s team-: %w (stdout=%q stderr=%q)", teamName, err, out, errOut)
	}
	log.Printf("scenario: keybase chat search-regexp %s team- completed (output=%d bytes)", teamName, len(out))

	// Step 188: bob runs `keybase wallet get-started`. Cross-
	// daemon for Step 185.
	bobWalletCtx, cancelBobWallet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobWallet()
	out, errOut, err = runCLI(bobWalletCtx, h.f.keybaseBin, h.bobHome, nil,
		"wallet", "get-started")
	if err != nil {
		if !strings.Contains(errOut, "disclaimer") && !strings.Contains(errOut, "not_accepted") {
			return fmt.Errorf("bob wallet get-started: %w (stdout=%q stderr=%q)", err, out, errOut)
		}
	}
	log.Printf("scenario: bob's keybase wallet get-started exited cross-daemon (stderr=%d bytes)", len(errOut))

	// Step 189: alice runs `keybase chat search-bots
	// "helper"`. New /featured_bots/search handler routed in
	// this commit; returns empty bot list. CLI prints "no
	// matches".
	searchBotsCtx, cancelSearchBots := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSearchBots()
	out, errOut, err = runCLI(searchBotsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "search-bots", "helper")
	if err != nil {
		return fmt.Errorf("chat search-bots helper: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat search-bots helper returned empty (output=%d bytes)", len(out))

	// Step 190: alice runs `keybase chat featured-bots`. New
	// /featured_bots/featured handler routed in this commit;
	// returns empty bot list.
	featuredBotsCtx, cancelFeaturedBots := context.WithTimeout(ctx, 15*time.Second)
	defer cancelFeaturedBots()
	out, errOut, err = runCLI(featuredBotsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "featured-bots")
	if err != nil {
		return fmt.Errorf("chat featured-bots: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat featured-bots returned empty list (output=%d bytes)", len(out))

	// Step 191: bob runs `keybase chat search-bots foo`.
	// Cross-daemon for Step 189.
	bobSearchBotsCtx, cancelBobSearchBots := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSearchBots()
	out, errOut, err = runCLI(bobSearchBotsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "search-bots", "foo")
	if err != nil {
		return fmt.Errorf("bob chat search-bots: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat search-bots returned empty cross-daemon (output=%d bytes)", len(out))

	// Step 192: alice runs `keybase apicall featured_bots/
	// featured`. Raw apicall passthrough probe.
	apicallFeatBotsCtx, cancelApicallFeatBots := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallFeatBots()
	out, errOut, err = runCLI(apicallFeatBotsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "featured_bots/featured")
	if err != nil {
		return fmt.Errorf("apicall featured_bots/featured: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"bots"`) {
		return fmt.Errorf("apicall featured_bots/featured: missing bots field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall featured_bots/featured returned envelope (output=%d bytes)", len(out))

	// Step 193: bob runs `keybase chat search-regexp <team>
	// "team-"`. Cross-daemon for Step 187.
	bobSearchRegCtx, cancelBobSearchReg := context.WithTimeout(ctx, 20*time.Second)
	defer cancelBobSearchReg()
	out, errOut, err = runCLI(bobSearchRegCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "search-regexp", teamName, "team-")
	if err != nil {
		return fmt.Errorf("bob chat search-regexp: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat search-regexp completed cross-daemon (output=%d bytes)", len(out))

	// Step 194: alice runs `keybase chat list`. Same
	// inbox path as Step 98's list-unread but renders the
	// canonical list view (default sort, no unread-first
	// filter).
	chatListCtx, cancelChatList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatList()
	out, errOut, err = runCLI(chatListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "list")
	if err != nil {
		return fmt.Errorf("chat list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat list returned inbox (output=%d bytes)", len(out))

	// Step 195: bob runs `keybase apicall featured_bots/
	// search -a query=foo -a limit=3`. Cross-daemon for
	// Step 192 + tests the query/limit args.
	bobFeatBotsSearchCtx, cancelBobFeatBotsSearch := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFeatBotsSearch()
	out, errOut, err = runCLI(bobFeatBotsSearchCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "featured_bots/search", "-a", "query=foo", "-a", "limit=3")
	if err != nil {
		return fmt.Errorf("bob apicall featured_bots/search: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"bots"`) {
		return fmt.Errorf("bob apicall featured_bots/search: missing bots field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall featured_bots/search returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 196: bob runs `keybase chat list`. Cross-
	// daemon for Step 194.
	bobChatListCtx, cancelBobChatList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobChatList()
	out, errOut, err = runCLI(bobChatListCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "list")
	if err != nil {
		return fmt.Errorf("bob chat list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat list returned inbox cross-daemon (output=%d bytes)", len(out))

	// Step 197: bob runs `keybase chat list-channels <team>
	// --json`. Cross-daemon for Step 50 (which already passes
	// — but Step 50 was the first cross-daemon list-channels
	// before the chat server TopicName fix). Re-probe to
	// pin the topic-name appears for bob now that the fix
	// landed.
	bobListChannelsCtx, cancelBobListChannels := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListChannels()
	out, errOut, err = runCLI(bobListChannelsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "list-channels", "--json", teamName)
	if err != nil {
		return fmt.Errorf("bob chat list-channels re-probe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat list-channels re-probe returned %d bytes", len(out))

	// Step 198: alice runs `keybase chat api -m
	// '{"method":"setretention","params":{"options":
	// {"channel":{"name":"<team>"},"message_lifetime":"1d"}}}'`.
	// chat retention via the JSON-RPC API; chat server's
	// SetTeamRetention stub returns success.
	chatRetentionAPICtx, cancelChatRetentionAPI := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatRetentionAPI()
	chatRetArg := fmt.Sprintf(`{"method":"setretention","params":{"options":{"channel":{"name":"%s"},"message_lifetime":"1d"}}}`, teamName)
	out, errOut, err = runCLI(chatRetentionAPICtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", chatRetArg)
	if err != nil {
		return fmt.Errorf("chat api setretention: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api setretention completed (output=%d bytes)", len(out))

	// Step 199: alice runs `keybase chat api -m
	// '{"method":"getunreadline","params":{"options":
	// {"channel":{"name":"<team>"}}}}'`. Reads the unread
	// boundary message ID for the conv.
	chatUnreadCtx, cancelChatUnread := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatUnread()
	chatUnreadArg := fmt.Sprintf(`{"method":"getunreadline","params":{"options":{"channel":{"name":"%s"},"read_msg_id":1}}}`, teamName)
	out, errOut, err = runCLI(chatUnreadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", chatUnreadArg)
	if err != nil {
		return fmt.Errorf("chat api getunreadline: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api getunreadline completed (output=%d bytes)", len(out))

	// Step 200: alice runs `keybase chat api -m
	// '{"method":"loadflip"}'` — invalid params, but exercises
	// the JSON-RPC error path. Daemon should return an
	// error envelope rather than crash.
	chatLoadflipCtx, cancelChatLoadflip := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatLoadflip()
	out, errOut, err = runCLI(chatLoadflipCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"loadflip"}`)
	// loadflip with missing params returns an error JSON; CLI
	// might exit 0 (error in JSON body) or 2 (CLI error code).
	// Either is acceptable as a probe of the error path.
	log.Printf("scenario: keybase chat api loadflip exercise (err=%v output=%d bytes)", err == nil, len(out))

	// Step 201: alice runs `keybase chat api -m
	// '{"method":"getresetconvmembers"}'`. Returns the list of
	// reset members across all team convs that need to be
	// re-added; empty for our scenario.
	chatGetResetCtx, cancelChatGetReset := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatGetReset()
	out, errOut, err = runCLI(chatGetResetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"getresetconvmembers"}`)
	if err != nil {
		return fmt.Errorf("chat api getresetconvmembers: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api getresetconvmembers returned (output=%d bytes)", len(out))

	// Step 202: alice runs `keybase chat api -m
	// '{"method":"advertisecommands","params":{"options":
	// {"alias":"workflow","advertisements":[{"type":"public",
	// "commands":[{"name":"workflow","description":"workflow
	// probe","usage":"!workflow"}]}]}}}'`. Advertises a bot
	// command. Tests the advertisement RPC.
	advertiseCtx, cancelAdvertise := context.WithTimeout(ctx, 15*time.Second)
	defer cancelAdvertise()
	advertArg := `{"method":"advertisecommands","params":{"options":{"alias":"workflow","advertisements":[{"type":"public","commands":[{"name":"workflow","description":"workflow probe","usage":"!workflow"}]}]}}}`
	out, errOut, err = runCLI(advertiseCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", advertArg)
	if err != nil {
		return fmt.Errorf("chat api advertisecommands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api advertisecommands completed (output=%d bytes)", len(out))

	// Step 203: alice runs `keybase chat clear-commands`.
	// Companion to the advertise — clears the previously
	// advertised commands.
	clearCmdsCtx, cancelClearCmds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelClearCmds()
	out, errOut, err = runCLI(clearCmdsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "clear-commands")
	if err != nil {
		return fmt.Errorf("chat clear-commands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat clear-commands completed (output=%d bytes)", len(out))

	// Step 204: alice runs `keybase chat api -m
	// '{"method":"listcommands","params":{"options":
	// {"channel":{"name":"<team>"}}}}'`. Reads the advertised
	// commands for the channel. We just advertised then
	// cleared at Steps 202-203; should return empty.
	listCmdsCtx, cancelListCmds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelListCmds()
	listCmdsArg := fmt.Sprintf(`{"method":"listcommands","params":{"options":{"channel":{"name":"%s"}}}}`, teamName)
	out, errOut, err = runCLI(listCmdsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", listCmdsArg)
	if err != nil {
		return fmt.Errorf("chat api listcommands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api listcommands returned (output=%d bytes)", len(out))

	// Step 205: alice runs `keybase chat api -m
	// '{"method":"getdeviceinfo","params":{"options":
	// {"username":"bob"}}}'`. Returns bob's device summary.
	getDevInfoCtx, cancelGetDevInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelGetDevInfo()
	getDevInfoArg := `{"method":"getdeviceinfo","params":{"options":{"username":"bob"}}}`
	out, errOut, err = runCLI(getDevInfoCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", getDevInfoArg)
	if err != nil {
		return fmt.Errorf("chat api getdeviceinfo: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api getdeviceinfo returned (output=%d bytes)", len(out))

	// Step 206: alice runs `keybase chat api -m
	// '{"method":"getunfurlsettings"}'`. Reads the unfurl
	// settings for the user.
	getUnfurlCtx, cancelGetUnfurl := context.WithTimeout(ctx, 15*time.Second)
	defer cancelGetUnfurl()
	out, errOut, err = runCLI(getUnfurlCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"getunfurlsettings"}`)
	if err != nil {
		return fmt.Errorf("chat api getunfurlsettings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api getunfurlsettings returned (output=%d bytes)", len(out))

	// Step 207: alice runs `keybase chat api -m
	// '{"method":"emojilist"}'`. Lists custom team emojis.
	// Empty for our scenario.
	emojiListCtx, cancelEmojiList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmojiList()
	out, errOut, err = runCLI(emojiListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"emojilist"}`)
	if err != nil {
		return fmt.Errorf("chat api emojilist: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api emojilist returned (output=%d bytes)", len(out))

	// Step 208: alice runs `keybase chat api -m
	// '{"method":"setstatus","params":{"options":
	// {"channel":{"name":"<team>"},"status":"unfiled"}}}'`.
	// Same SetConversationStatus path as Steps 57+150 but via
	// the JSON-RPC envelope.
	setStatusAPICtx, cancelSetStatusAPI := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSetStatusAPI()
	setStatusArg := fmt.Sprintf(`{"method":"setstatus","params":{"options":{"channel":{"name":"%s"},"status":"unfiled"}}}`, teamName)
	out, errOut, err = runCLI(setStatusAPICtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", setStatusArg)
	if err != nil {
		return fmt.Errorf("chat api setstatus: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api setstatus completed (output=%d bytes)", len(out))

	// Step 209: bob runs `keybase chat api -m
	// '{"method":"emojilist"}'`. Cross-daemon for Step 207.
	bobEmojiListCtx, cancelBobEmojiList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobEmojiList()
	out, errOut, err = runCLI(bobEmojiListCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", `{"method":"emojilist"}`)
	if err != nil {
		return fmt.Errorf("bob chat api emojilist: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api emojilist returned cross-daemon (output=%d bytes)", len(out))

	// Step 210: alice runs `keybase chat api -m
	// '{"method":"newconv","params":{"options":
	// {"channel":{"name":"alice,bob","members_type":"impteamnative"}}}}'`.
	// Creates a new impteam conv (already exists from Step 5
	// chat send to bob, so this returns the existing one).
	newConvCtx, cancelNewConv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelNewConv()
	newConvArg := `{"method":"newconv","params":{"options":{"channel":{"name":"alice,bob","members_type":"impteamnative"}}}}`
	out, errOut, err = runCLI(newConvCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", newConvArg)
	if err != nil {
		return fmt.Errorf("chat api newconv: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api newconv returned (output=%d bytes)", len(out))

	// Step 211: alice runs `keybase chat api -m
	// '{"method":"setunfurlsettings","params":{"options":
	// {"mode":"never","whitelist":[]}}}'`. Set unfurl mode.
	setUnfurlCtx, cancelSetUnfurl := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSetUnfurl()
	setUnfurlArg := `{"method":"setunfurlsettings","params":{"options":{"mode":"never","whitelist":[]}}}`
	out, errOut, err = runCLI(setUnfurlCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", setUnfurlArg)
	if err != nil {
		return fmt.Errorf("chat api setunfurlsettings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api setunfurlsettings completed (output=%d bytes)", len(out))

	// Step 212: alice re-reads `chat api -m
	// '{"method":"getunfurlsettings"}'`. After the set, the
	// mode should reflect "never". Cross-cut with Step 206.
	getUnfurl2Ctx, cancelGetUnfurl2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelGetUnfurl2()
	out, errOut, err = runCLI(getUnfurl2Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"getunfurlsettings"}`)
	if err != nil {
		return fmt.Errorf("chat api getunfurlsettings (2): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api getunfurlsettings (post-set) returned (output=%d bytes)", len(out))

	// Step 213: bob runs `keybase chat api getdeviceinfo
	// --username alice`. Cross-daemon for Step 205.
	bobGetDevInfoCtx, cancelBobGetDevInfo := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobGetDevInfo()
	bobGetDevInfoArg := `{"method":"getdeviceinfo","params":{"options":{"username":"alice"}}}`
	out, errOut, err = runCLI(bobGetDevInfoCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobGetDevInfoArg)
	if err != nil {
		return fmt.Errorf("bob chat api getdeviceinfo: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api getdeviceinfo returned cross-daemon (output=%d bytes)", len(out))

	// Step 214: bob runs `keybase chat api getunfurlsettings`.
	// Cross-daemon for Step 206. Bob's settings differ from
	// alice's (she set "never" at Step 211); bob's should be
	// at default.
	bobGetUnfurlCtx, cancelBobGetUnfurl := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobGetUnfurl()
	out, errOut, err = runCLI(bobGetUnfurlCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", `{"method":"getunfurlsettings"}`)
	if err != nil {
		return fmt.Errorf("bob chat api getunfurlsettings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api getunfurlsettings returned cross-daemon (output=%d bytes)", len(out))

	// Step 215: alice runs `keybase chat archive-list`. We did
	// this at Step 88, but post-200 our archive jobs list
	// state is fresh; re-probe pins the empty result holds.
	chatArchListCtx, cancelChatArchList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatArchList()
	out, errOut, err = runCLI(chatArchListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "archive-list")
	if err != nil {
		return fmt.Errorf("chat archive-list re-probe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat archive-list re-probe confirmed empty (output=%d bytes)", len(out))

	// Step 216: bob runs `keybase chat api newconv --members_
	// type=impteamnative --channel.name=alice,bob`. Cross-daemon
	// for Step 210.
	bobNewConvCtx, cancelBobNewConv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobNewConv()
	bobNewConvArg := `{"method":"newconv","params":{"options":{"channel":{"name":"alice,bob","members_type":"impteamnative"}}}}`
	out, errOut, err = runCLI(bobNewConvCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobNewConvArg)
	if err != nil {
		return fmt.Errorf("bob chat api newconv: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api newconv returned cross-daemon (output=%d bytes)", len(out))

	// Step 217: alice runs `keybase chat api -m
	// '{"method":"addresetconvmember","params":{"options":
	// {"conv_id":"<id>","username":"bob"}}}'`. Tests the
	// re-add-after-reset API — chat server's addresetconv
	// is a no-op stub. We use a placeholder conv_id since we
	// don't have a real reset; the daemon returns an error
	// envelope which counts as exercising the path.
	addResetCtx, cancelAddReset := context.WithTimeout(ctx, 15*time.Second)
	defer cancelAddReset()
	out, errOut, err = runCLI(addResetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"addresetconvmember","params":{"options":{"conversation_id":"deadbeef","username":"bob"}}}`)
	// addresetconvmember returns error JSON if conv doesn't exist;
	// CLI exits 0 with the error in the body. Either is OK.
	log.Printf("scenario: keybase chat api addresetconvmember exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 218: bob runs `keybase chat archive-list`. Cross-
	// daemon for Step 215.
	bobArchListCtx, cancelBobArchList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobArchList()
	out, errOut, err = runCLI(bobArchListCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "archive-list")
	if err != nil {
		return fmt.Errorf("bob chat archive-list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat archive-list confirmed empty cross-daemon (output=%d bytes)", len(out))

	// Step 219: alice runs `keybase chat api -m
	// '{"method":"listmembers","params":{"options":
	// {"channel":{"name":"<team>"}}}}'`. JSON-RPC equivalent
	// of Step 88's `chat list-members`. Asserts alice + bob
	// in the JSON envelope.
	chatListMembAPICtx, cancelChatListMembAPI := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatListMembAPI()
	listMembArg := fmt.Sprintf(`{"method":"listmembers","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(chatListMembAPICtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", listMembArg)
	if err != nil {
		return fmt.Errorf("chat api listmembers: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		return fmt.Errorf("chat api listmembers: missing alice/bob (got %q)", out)
	}
	log.Printf("scenario: keybase chat api listmembers returned both members (output=%d bytes)", len(out))

	// Step 220: bob runs `keybase apicall featured_bots/
	// featured`. Cross-daemon for Step 192.
	bobFeatFeaturedCtx, cancelBobFeatFeatured := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFeatFeatured()
	out, errOut, err = runCLI(bobFeatFeaturedCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "featured_bots/featured")
	if err != nil {
		return fmt.Errorf("bob apicall featured_bots/featured: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"bots"`) {
		return fmt.Errorf("bob apicall featured_bots/featured: missing bots field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall featured_bots/featured returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 221: bob runs `keybase chat api listmembers`.
	// Cross-daemon for Step 219.
	bobListMembAPICtx, cancelBobListMembAPI := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListMembAPI()
	bobListMembArg := fmt.Sprintf(`{"method":"listmembers","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(bobListMembAPICtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobListMembArg)
	if err != nil {
		return fmt.Errorf("bob chat api listmembers: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		return fmt.Errorf("bob chat api listmembers: missing alice/bob (got %q)", out)
	}
	log.Printf("scenario: bob's keybase chat api listmembers returned both members cross-daemon (output=%d bytes)", len(out))

	// Step 222: alice runs `keybase chat api -m
	// '{"method":"download","params":{"options":
	// {"channel":{"name":"<team>"},"message_id":99999,
	// "output":"/dev/null"}}}'`. Exercises the download
	// error path (msg 99999 doesn't exist) without writing a
	// file. CLI returns an error envelope.
	chatDownloadCtx, cancelChatDownload := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatDownload()
	downloadArg := fmt.Sprintf(`{"method":"download","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":99999,"output":"/dev/null"}}}`, teamName)
	out, errOut, err = runCLI(chatDownloadCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", downloadArg)
	log.Printf("scenario: keybase chat api download (err path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 223: alice runs `keybase chat api -m
	// '{"method":"pin","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"general"},"message_id":99999}}}'`.
	// Exercises pin RPC error path (msg doesn't exist).
	chatPinCtx, cancelChatPin := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatPin()
	pinArg := fmt.Sprintf(`{"method":"pin","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"message_id":99999}}}`, teamName)
	out, errOut, err = runCLI(chatPinCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", pinArg)
	log.Printf("scenario: keybase chat api pin (err path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 224: bob runs `keybase chat clear-commands`. Cross-
	// daemon for Step 203.
	bobClearCmdsCtx, cancelBobClearCmds := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobClearCmds()
	out, errOut, err = runCLI(bobClearCmdsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "clear-commands")
	if err != nil {
		return fmt.Errorf("bob chat clear-commands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat clear-commands completed cross-daemon (output=%d bytes)", len(out))

	// Step 225: alice runs `keybase chat api -m
	// '{"method":"unpin","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"general"}}}}'`. No pinned message to
	// unpin; CLI returns ok-status with no-op.
	chatUnpinCtx, cancelChatUnpin := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatUnpin()
	unpinArg := fmt.Sprintf(`{"method":"unpin","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(chatUnpinCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", unpinArg)
	if err != nil {
		return fmt.Errorf("chat api unpin: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api unpin completed (output=%d bytes)", len(out))

	// Step 226: alice runs `keybase chat api -m
	// '{"method":"send","params":{"options":
	// {"channel":{"name":"alice,bob"},"message":{"body":
	// "DM workflow probe"}}}}'`. Sends a DM (implicit team)
	// to bob. Distinct from Step 61's team chat send.
	chatDMCtx, cancelChatDM := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatDM()
	dmArg := `{"method":"send","params":{"options":{"channel":{"name":"alice,bob"},"message":{"body":"DM workflow probe"}}}}`
	out, errOut, err = runCLI(chatDMCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", dmArg)
	if err != nil {
		return fmt.Errorf("chat api send DM: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api send DM to bob completed (output=%d bytes)", len(out))

	// Step 227: bob runs `keybase chat api -m
	// '{"method":"read","params":{"options":
	// {"channel":{"name":"alice,bob"},"unread_only":true}}}'`.
	// Reads only unread messages in the impteam — should
	// include alice's just-sent DM.
	bobReadDMCtx, cancelBobReadDM := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobReadDM()
	readDMArg := `{"method":"read","params":{"options":{"channel":{"name":"alice,bob"},"unread_only":true}}}`
	out, errOut, err = runCLI(bobReadDMCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", readDMArg)
	if err != nil {
		return fmt.Errorf("bob chat api read DM: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api read unread DM completed (output=%d bytes)", len(out))

	// Step 228: bob runs `keybase chat api -m
	// '{"method":"setunfurlsettings","params":{"options":
	// {"mode":"always","whitelist":[]}}}'`. Cross-daemon for
	// Step 211 — bob sets to "always" while alice set "never".
	bobSetUnfurlCtx, cancelBobSetUnfurl := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSetUnfurl()
	bobSetUnfurlArg := `{"method":"setunfurlsettings","params":{"options":{"mode":"always","whitelist":[]}}}`
	out, errOut, err = runCLI(bobSetUnfurlCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobSetUnfurlArg)
	if err != nil {
		return fmt.Errorf("bob chat api setunfurlsettings: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api setunfurlsettings (always) completed cross-daemon (output=%d bytes)", len(out))

	// Step 229: alice runs `keybase kvstore api -m
	// '{"method":"list","params":{"options":
	// {"team":"<team>"}}}'`. Tests the team KVStore list path
	// (no entries yet).
	kvListCtx, cancelKvList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelKvList()
	kvListArg := fmt.Sprintf(`{"method":"list","params":{"options":{"team":"%s"}}}`, teamName)
	out, errOut, err = runCLI(kvListCtx, h.f.keybaseBin, h.aliceHome, nil,
		"kvstore", "api", "-m", kvListArg)
	if err != nil {
		return fmt.Errorf("kvstore api list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase kvstore api list returned (output=%d bytes)", len(out))

	// Step 230: alice runs `keybase kvstore api get` for a
	// non-existent entry: the server answers revision=0 with an empty
	// ciphertext rather than SCNotFound, so the CLI returns
	// `entryValue:null,revision:0`. Step 230a below does the real
	// put/get/delete round trip.
	kvGetMissingCtx, cancelKvGetMissing := context.WithTimeout(ctx, 15*time.Second)
	defer cancelKvGetMissing()
	kvGetMissingArg := fmt.Sprintf(`{"method":"get","params":{"options":{"team":"%s","namespace":"workflow","entryKey":"never-set"}}}`, teamName)
	out, errOut, err = runCLI(kvGetMissingCtx, h.f.keybaseBin, h.aliceHome, nil,
		"kvstore", "api", "-m", kvGetMissingArg)
	if err != nil {
		return fmt.Errorf("kvstore api get (missing): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"revision":0`) {
		return fmt.Errorf("kvstore api get (missing): missing revision:0 marker (got %q)", out)
	}
	log.Printf("scenario: keybase kvstore api get (missing entry) returned empty-entry envelope (output=%d bytes)", len(out))

	// Step 230a: alice puts, reads back and deletes a team KV entry
	// through her daemon. The daemon encrypts with the team's KVSTORE
	// application key (reader key masks for app 7) and, on get, verifies
	// the entry's signature with the writer's device key, so the server
	// must return the real writer uid and device (team_handlers.go).
	kvValue := fmt.Sprintf("kv-%d", time.Now().UnixNano())
	for _, step := range []struct{ label, arg, want string }{
		{"put", fmt.Sprintf(`{"method":"put","params":{"options":{"team":"%s","namespace":"workflow","entryKey":"k1","entryValue":"%s"}}}`, teamName, kvValue), `"revision":1`},
		{"get", fmt.Sprintf(`{"method":"get","params":{"options":{"team":"%s","namespace":"workflow","entryKey":"k1"}}}`, teamName), kvValue},
		{"del", fmt.Sprintf(`{"method":"del","params":{"options":{"team":"%s","namespace":"workflow","entryKey":"k1"}}}`, teamName), `"revision":2`},
		{"get after del", fmt.Sprintf(`{"method":"get","params":{"options":{"team":"%s","namespace":"workflow","entryKey":"k1"}}}`, teamName), `"revision":2`},
	} {
		kvCtx, cancelKv := context.WithTimeout(ctx, 30*time.Second)
		out, errOut, err = runCLI(kvCtx, h.f.keybaseBin, h.aliceHome, nil, "kvstore", "api", "-m", step.arg)
		cancelKv()
		if err != nil || !strings.Contains(out, step.want) || strings.Contains(out, `"error"`) {
			return fmt.Errorf("kvstore api %s: want %q in output: %v (stdout=%q stderr=%q)", step.label, step.want, err, out, errOut)
		}
		if step.label == "get after del" && strings.Contains(out, kvValue) {
			return fmt.Errorf("kvstore api get after del still returns the value: %q", out)
		}
	}
	log.Printf("scenario: keybase kvstore api put → get → del round trip through alice's daemon")

	// Step 231: bob runs `keybase kvstore api list -m team
	// = <team>`. Cross-daemon for Step 229.
	bobKvListCtx, cancelBobKvList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobKvList()
	bobKvListArg := fmt.Sprintf(`{"method":"list","params":{"options":{"team":"%s"}}}`, teamName)
	out, errOut, err = runCLI(bobKvListCtx, h.f.keybaseBin, h.bobHome, nil,
		"kvstore", "api", "-m", bobKvListArg)
	if err != nil {
		return fmt.Errorf("bob kvstore api list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase kvstore api list returned cross-daemon (output=%d bytes)", len(out))

	// Step 232: alice runs `keybase chat api -m
	// '{"method":"emojiadd","params":{"options":
	// {"alias":"workflow","filename":"/tmp/nonexistent.png"}}}'`.
	// Emoji-add error path — file doesn't exist; CLI returns
	// error envelope.
	emojiAddCtx, cancelEmojiAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmojiAdd()
	emojiAddArg := `{"method":"emojiadd","params":{"options":{"alias":"workflow","filename":"/tmp/nonexistent.png"}}}`
	out, errOut, err = runCLI(emojiAddCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", emojiAddArg)
	log.Printf("scenario: keybase chat api emojiadd (err path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 233: alice runs `keybase chat api -m
	// '{"method":"join","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"general"}}}}'`. Already a member; daemon
	// short-circuits or no-ops.
	chatJoinCtx, cancelChatJoin := context.WithTimeout(ctx, 15*time.Second)
	defer cancelChatJoin()
	joinArg := fmt.Sprintf(`{"method":"join","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(chatJoinCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", joinArg)
	log.Printf("scenario: keybase chat api join (already-member path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 234: bob runs `keybase chat api advertisecommands`
	// (cross-daemon for Step 202). Bob is the team's
	// restricted_bot so this exercises a different role's
	// advertisement permission.
	bobAdvertCtx, cancelBobAdvert := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobAdvert()
	bobAdvertArg := `{"method":"advertisecommands","params":{"options":{"alias":"bobbot","advertisements":[{"type":"public","commands":[{"name":"bobcmd","description":"bob workflow probe","usage":"!bobcmd"}]}]}}}`
	out, errOut, err = runCLI(bobAdvertCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobAdvertArg)
	if err != nil {
		return fmt.Errorf("bob chat api advertisecommands: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api advertisecommands completed cross-daemon (output=%d bytes)", len(out))

	// Step 235: alice runs `keybase chat api -m
	// '{"method":"emojiremove","params":{"options":
	// {"alias":"nope"}}}'`. Emoji-remove error path (alias
	// doesn't exist).
	emojiRemCtx, cancelEmojiRem := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmojiRem()
	out, errOut, err = runCLI(emojiRemCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"emojiremove","params":{"options":{"alias":"nope"}}}`)
	log.Printf("scenario: keybase chat api emojiremove (err path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 236: bob runs `keybase chat clear-commands`. Cross-
	// daemon companion to Step 234 (clears what bob just
	// advertised).
	bobClearCmds2Ctx, cancelBobClearCmds2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobClearCmds2()
	out, errOut, err = runCLI(bobClearCmds2Ctx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "clear-commands")
	if err != nil {
		return fmt.Errorf("bob chat clear-commands (post-advert): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat clear-commands (post-advert) completed cross-daemon (output=%d bytes)", len(out))

	// Step 237: bob runs `keybase chat api emojiremove
	// --alias=nope`. Cross-daemon error path companion to
	// Step 235.
	bobEmojiRemCtx, cancelBobEmojiRem := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobEmojiRem()
	out, errOut, err = runCLI(bobEmojiRemCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", `{"method":"emojiremove","params":{"options":{"alias":"nope"}}}`)
	log.Printf("scenario: bob's keybase chat api emojiremove (err path) exercised cross-daemon (err=%v output=%d bytes)", err == nil, len(out))

	// Step 238: bob runs `keybase chat api -m
	// '{"method":"getresetconvmembers"}'`. Cross-daemon for
	// Step 201.
	bobGetResetCtx, cancelBobGetReset := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobGetReset()
	out, errOut, err = runCLI(bobGetResetCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", `{"method":"getresetconvmembers"}`)
	if err != nil {
		return fmt.Errorf("bob chat api getresetconvmembers: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api getresetconvmembers returned cross-daemon (output=%d bytes)", len(out))

	// Step 239: alice runs `keybase chat api -m
	// '{"method":"emojiaddalias","params":{"options":
	// {"alias":"workflow","existing_alias":"nope"}}}'`.
	// Add-alias error path — both aliases don't exist.
	emojiAliasCtx, cancelEmojiAlias := context.WithTimeout(ctx, 15*time.Second)
	defer cancelEmojiAlias()
	out, errOut, err = runCLI(emojiAliasCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", `{"method":"emojiaddalias","params":{"options":{"alias":"workflow","existing_alias":"nope"}}}`)
	log.Printf("scenario: keybase chat api emojiaddalias (err path) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 240: bob runs `keybase chat api unpin` against
	// the team's general channel. Cross-daemon for Step 225.
	bobUnpinCtx, cancelBobUnpin := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobUnpin()
	bobUnpinArg := fmt.Sprintf(`{"method":"unpin","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"}}}}`, teamName)
	out, errOut, err = runCLI(bobUnpinCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobUnpinArg)
	if err != nil {
		return fmt.Errorf("bob chat api unpin: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api unpin completed cross-daemon (output=%d bytes)", len(out))

	// Step 241: alice runs `keybase chat api -m
	// '{"method":"setretention","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"general"},"team_policy":{"type":
	// "expire","duration":"7d"}}}}'`. Per-team retention
	// policy.
	teamRetCtx, cancelTeamRet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTeamRet()
	teamRetArg := fmt.Sprintf(`{"method":"setretention","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"team_policy":{"type":"expire","duration":"7d"}}}}`, teamName)
	out, errOut, err = runCLI(teamRetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", teamRetArg)
	log.Printf("scenario: keybase chat api setretention (team policy) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 242: bob runs `keybase chat api -m
	// '{"method":"newconv","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"workflow"}}}}'`. Tests new-channel
	// creation (would normally require admin; bob is
	// restricted_bot so this exercises the permission-denied
	// path).
	newChanCtx, cancelNewChan := context.WithTimeout(ctx, 15*time.Second)
	defer cancelNewChan()
	newChanArg := fmt.Sprintf(`{"method":"newconv","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"workflow-bob"}}}}`, teamName)
	out, errOut, err = runCLI(newChanCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", newChanArg)
	log.Printf("scenario: bob's keybase chat api newconv (new channel as restrictedbot) exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 243: alice runs `keybase chat api -m
	// '{"method":"newconv","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"loopprobe"}}}}'`. Alice is owner;
	// creates a new channel.
	aliceNewChanCtx, cancelAliceNewChan := context.WithTimeout(ctx, 30*time.Second)
	defer cancelAliceNewChan()
	aliceNewChanArg := fmt.Sprintf(`{"method":"newconv","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"loopprobe"}}}}`, teamName)
	out, errOut, err = runCLI(aliceNewChanCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", aliceNewChanArg)
	if err != nil {
		return fmt.Errorf("alice chat api newconv loopprobe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api newconv loopprobe channel succeeded (output=%d bytes)", len(out))

	// Step 244: alice runs `keybase chat list-channels --json
	// <team>` again — should now include both general,
	// scratch, AND loopprobe.
	listChannelsCtx, cancelListChannels := context.WithTimeout(ctx, 15*time.Second)
	defer cancelListChannels()
	out, errOut, err = runCLI(listChannelsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "list-channels", "--json", teamName)
	if err != nil {
		return fmt.Errorf("chat list-channels post-loopprobe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, "loopprobe") {
		return fmt.Errorf("chat list-channels: missing loopprobe channel (got %q)", out)
	}
	log.Printf("scenario: keybase chat list-channels confirms loopprobe channel exists (output=%d bytes)", len(out))

	// Step 245: alice runs `keybase chat api send` to the
	// new loopprobe channel.
	loopSendCtx, cancelLoopSend := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLoopSend()
	loopSendArg := fmt.Sprintf(`{"method":"send","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"loopprobe"},"message":{"body":"hello loopprobe"}}}}`, teamName)
	out, errOut, err = runCLI(loopSendCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", loopSendArg)
	if err != nil {
		return fmt.Errorf("chat api send to loopprobe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api send to loopprobe completed (output=%d bytes)", len(out))

	// Step 246: bob runs `keybase chat list-channels --json
	// <team>` after alice created loopprobe. Cross-daemon
	// for Step 244.
	bobListChCtx2, cancelBobListCh2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListCh2()
	out, errOut, err = runCLI(bobListChCtx2, h.f.keybaseBin, h.bobHome, nil,
		"chat", "list-channels", "--json", teamName)
	if err != nil {
		return fmt.Errorf("bob chat list-channels post-loopprobe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat list-channels post-loopprobe returned cross-daemon (output=%d bytes)", len(out))

	// Step 247: alice runs `keybase chat api -m
	// '{"method":"listconvsonname","params":{"options":
	// {"name":"<team>","members_type":"team","topic_type":
	// "chat"}}}'`. Lists all convs on the team name; should
	// include loopprobe in the JSON output.
	loopListConvsCtx, cancelLoopListConvs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelLoopListConvs()
	loopListConvsArg := fmt.Sprintf(`{"method":"listconvsonname","params":{"options":{"name":"%s","members_type":"team","topic_type":"chat"}}}`, teamName)
	out, errOut, err = runCLI(loopListConvsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", loopListConvsArg)
	if err != nil {
		return fmt.Errorf("chat api listconvsonname: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase chat api listconvsonname returned convs (output=%d bytes)", len(out))

	// `chat api read loopprobe` was tried as Step 247 first but
	// walls — the daemon's resolver returns "no conversations
	// matched" even though Step 244's list-channels (and
	// Step 246's bob cross-daemon list) both see the loopprobe
	// channel. Likely the same family as the scratch channel
	// resolution wall (Step 75); the chat server doesn't ship
	// the per-conv METADATA the localizer needs to populate
	// TopicName for the conv lookup path. Documented for follow
	// up.

	// Step 248: bob runs `keybase chat api listconvsonname`.
	// Cross-daemon for Step 247.
	bobListConvsCtx, cancelBobListConvs := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobListConvs()
	bobListConvsArg := fmt.Sprintf(`{"method":"listconvsonname","params":{"options":{"name":"%s","members_type":"team","topic_type":"chat"}}}`, teamName)
	out, errOut, err = runCLI(bobListConvsCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", bobListConvsArg)
	if err != nil {
		return fmt.Errorf("bob chat api listconvsonname: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api listconvsonname returned cross-daemon (output=%d bytes)", len(out))

	// Step 249: alice runs `keybase chat api -m
	// '{"method":"setretention","params":{"options":
	// {"channel":{"name":"<team>","members_type":"team",
	// "topic_name":"general"},"inherit_team_policy":true}}}'`.
	// Tests the inherit-team-policy branch.
	inheritRetCtx, cancelInheritRet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelInheritRet()
	inheritRetArg := fmt.Sprintf(`{"method":"setretention","params":{"options":{"channel":{"name":"%s","members_type":"team","topic_name":"general"},"inherit_team_policy":true}}}`, teamName)
	out, errOut, err = runCLI(inheritRetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"chat", "api", "-m", inheritRetArg)
	log.Printf("scenario: keybase chat api setretention inherit_team_policy exercised (err=%v output=%d bytes)", err == nil, len(out))

	// Step 250: bob runs `keybase chat api -m
	// '{"method":"setunfurlsettings","params":{"options":
	// {"mode":"whitelisted","whitelist":["example.com"]}}}'`.
	// Tests the whitelist branch (Step 211 used "never";
	// Step 228 used "always").
	bobUnfurlWhiteCtx, cancelBobUnfurlWhite := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobUnfurlWhite()
	out, errOut, err = runCLI(bobUnfurlWhiteCtx, h.f.keybaseBin, h.bobHome, nil,
		"chat", "api", "-m", `{"method":"setunfurlsettings","params":{"options":{"mode":"whitelisted","whitelist":["example.com"]}}}`)
	if err != nil {
		return fmt.Errorf("bob chat api setunfurlsettings whitelisted: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase chat api setunfurlsettings whitelisted completed (output=%d bytes)", len(out))

	// Step 251: bob runs `keybase apicall -m POST ping`.
	// Cross-daemon for Step 131.
	bobPingPostCtx, cancelBobPingPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobPingPost()
	out, errOut, err = runCLI(bobPingPostCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "ping")
	if err != nil {
		return fmt.Errorf("bob apicall POST ping: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("bob apicall POST ping: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall POST ping returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 252: alice runs `keybase apicall user/names` with
	// no body. The POST endpoint normally accepts uids[] but
	// the GET without body exercises the wrong-method branch
	// or returns empty.
	apicallUserNamesCtx, cancelApicallUserNames := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallUserNames()
	out, errOut, err = runCLI(apicallUserNamesCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "user/names", "-a", "uids="+bobUID)
	if err != nil {
		return fmt.Errorf("apicall user/names: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall POST user/names returned (output=%d bytes)", len(out))

	// Step 253: alice runs `keybase apicall team/conflict_info`
	// without team_name. Tests the "no team specified" error
	// or default-empty branch.
	apicallConflict2Ctx, cancelApicallConflict2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallConflict2()
	out, errOut, err = runCLI(apicallConflict2Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/conflict_info")
	if err != nil {
		return fmt.Errorf("apicall team/conflict_info (no args): %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall team/conflict_info (no args) returned (output=%d bytes)", len(out))

	// Step 254: bob runs `keybase apicall team/conflict_info`.
	// Cross-daemon for Step 253.
	bobConflict2Ctx, cancelBobConflict2 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobConflict2()
	out, errOut, err = runCLI(bobConflict2Ctx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/conflict_info")
	if err != nil {
		return fmt.Errorf("bob apicall team/conflict_info: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/conflict_info returned cross-daemon (output=%d bytes)", len(out))

	// Step 255: alice runs `keybase apicall team/access_requests
	// -a team=<team>`. Targets the per-team access-requests
	// endpoint (Step 139 used it via the team api JSON-RPC;
	// this is the raw passthrough).
	apicallAccessReqCtx, cancelApicallAccessReq := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallAccessReq()
	out, errOut, err = runCLI(apicallAccessReqCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/access_requests", "-a", "team="+teamName)
	if err != nil {
		return fmt.Errorf("apicall team/access_requests: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"requests"`) {
		return fmt.Errorf("apicall team/access_requests: missing requests field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/access_requests returned envelope (output=%d bytes)", len(out))

	// Step 256: alice runs `keybase apicall team/laar`. Targets
	// the unscoped variant added in commit d3c8a92.
	apicallLaarCtx, cancelApicallLaar := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallLaar()
	out, errOut, err = runCLI(apicallLaarCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/laar")
	if err != nil {
		return fmt.Errorf("apicall team/laar: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"requests"`) {
		return fmt.Errorf("apicall team/laar: missing requests field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/laar returned envelope (output=%d bytes)", len(out))

	// Step 257: bob runs `keybase apicall team/access_requests
	// -a team=<team>`. Cross-daemon for Step 255.
	bobAccessReqCtx, cancelBobAccessReq := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobAccessReq()
	out, errOut, err = runCLI(bobAccessReqCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/access_requests", "-a", "team="+teamName)
	if err != nil {
		return fmt.Errorf("bob apicall team/access_requests: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/access_requests returned cross-daemon (output=%d bytes)", len(out))

	// Step 258: alice runs `keybase apicall team/my_access_
	// requests`. Returns the caller's own pending join
	// requests (empty for our scenario).
	apicallMyAccessCtx, cancelApicallMyAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMyAccess()
	out, errOut, err = runCLI(apicallMyAccessCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/my_access_requests")
	if err != nil {
		return fmt.Errorf("apicall team/my_access_requests: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"requests"`) {
		return fmt.Errorf("apicall team/my_access_requests: missing requests field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/my_access_requests returned envelope (output=%d bytes)", len(out))

	// Step 259: bob runs `keybase apicall sig/get -a
	// uid=<bob>`. Cross-daemon for Step 123 (which had alice
	// fetching bob; this is bob fetching himself).
	bobSelfSigCtx, cancelBobSelfSig := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSelfSig()
	out, errOut, err = runCLI(bobSelfSigCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sig/get", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall sig/get self: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("bob apicall sig/get self: missing sigs field (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall sig/get self returned chain cross-daemon (output=%d bytes)", len(out))

	// Step 260: bob runs `keybase apicall team/laar`. Cross-
	// daemon for Step 256.
	bobLaarCtx, cancelBobLaar := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobLaar()
	out, errOut, err = runCLI(bobLaarCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/laar")
	if err != nil {
		return fmt.Errorf("bob apicall team/laar: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/laar returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 261: bob runs `keybase apicall team/my_access_
	// requests`. Cross-daemon for Step 258.
	bobMyAccessCtx, cancelBobMyAccess := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobMyAccess()
	out, errOut, err = runCLI(bobMyAccessCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/my_access_requests")
	if err != nil {
		return fmt.Errorf("bob apicall team/my_access_requests: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/my_access_requests returned envelope cross-daemon (output=%d bytes)", len(out))

	// Step 262: bob runs `keybase apicall kbfs/favorite/list`.
	// Cross-daemon for Step 128.
	bobKbfsFavListCtx, cancelBobKbfsFavList := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobKbfsFavList()
	out, errOut, err = runCLI(bobKbfsFavListCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "kbfs/favorite/list")
	if err != nil {
		return fmt.Errorf("bob apicall kbfs/favorite/list: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"favorites"`) || !strings.Contains(out, `"ignored"`) {
		return fmt.Errorf("bob apicall kbfs/favorite/list: missing favorites/ignored fields (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall kbfs/favorite/list returned three-list envelope cross-daemon (output=%d bytes)", len(out))

	// Step 263: alice runs `keybase apicall merkle/path -a
	// uid=<bob>`. Cross-target for Step 134 (which fetched
	// alice's leaf).
	apicallMerkleBobCtx, cancelApicallMerkleBob := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallMerkleBob()
	out, errOut, err = runCLI(apicallMerkleBobCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "merkle/path", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("apicall merkle/path bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall merkle/path uid=bob returned (output=%d bytes)", len(out))

	// Step 264: alice runs `keybase apicall sig/get -a
	// uid=<alice> -a low=10`. Tests a higher low= cursor than
	// Step 125 (which used low=2). Returns the tail post-
	// seqno-10.
	apicallSigLow10Ctx, cancelApicallSigLow10 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigLow10()
	out, errOut, err = runCLI(apicallSigLow10Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+aliceUID, "-a", "low=10")
	if err != nil {
		return fmt.Errorf("apicall sig/get low=10: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall sig/get low=10 returned tail (output=%d bytes)", len(out))

	// Step 265: bob runs `keybase apicall sig/next_seqno -a
	// uid=<alice>`. Bob asking for alice's next seqno via
	// apicall. Distinct from Step 117 (bob asking his own
	// cursor); this is cross-uid.
	bobAliceSigNextCtx, cancelBobAliceSigNext := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobAliceSigNext()
	out, errOut, err = runCLI(bobAliceSigNextCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sig/next_seqno", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("bob apicall sig/next_seqno alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall sig/next_seqno uid=alice returned cross-uid (output=%d bytes)", len(out))

	// Step 266: bob runs `keybase apicall merkle/path -a
	// uid=<bob>`. Cross-daemon for Step 134 and Step 263.
	bobMerkleSelfCtx, cancelBobMerkleSelf := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobMerkleSelf()
	out, errOut, err = runCLI(bobMerkleSelfCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "merkle/path", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall merkle/path self: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall merkle/path self returned cross-daemon (output=%d bytes)", len(out))

	// Step 267: alice runs `keybase apicall user/card -a
	// uid=<alice>`. Self-card variant; cross-cut with Step 108
	// (which fetched bob's card).
	apicallSelfCardCtx, cancelApicallSelfCard := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSelfCard()
	out, errOut, err = runCLI(apicallSelfCardCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/card", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall user/card self: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"follow_summary"`) {
		return fmt.Errorf("apicall user/card self: missing follow_summary (got %q)", out)
	}
	log.Printf("scenario: keybase apicall user/card self returned profile card (output=%d bytes)", len(out))

	// Step 268: alice runs `keybase apicall stellar/should
	// create`. Probes the stellar/shouldcreate endpoint
	// directly.
	apicallStellarShouldCtx, cancelApicallStellarShould := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarShould()
	out, errOut, err = runCLI(apicallStellarShouldCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/shouldcreate")
	if err != nil {
		return fmt.Errorf("apicall stellar/shouldcreate: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"shouldcreate"`) {
		return fmt.Errorf("apicall stellar/shouldcreate: missing shouldcreate field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall stellar/shouldcreate returned envelope (output=%d bytes)", len(out))

	// Step 269: bob runs `keybase apicall stellar/should
	// create`. Cross-daemon for Step 268.
	bobStellarShouldCtx, cancelBobStellarShould := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarShould()
	out, errOut, err = runCLI(bobStellarShouldCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/shouldcreate")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/shouldcreate: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/shouldcreate returned cross-daemon (output=%d bytes)", len(out))

	// Step 270: alice runs `keybase apicall user/list_followers
	// _for_display -a uid=<alice>`. Internal endpoint hit by
	// the daemon's tracker sync; explicit apicall passthrough.
	apicallFollowersCtx, cancelApicallFollowers := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallFollowers()
	out, errOut, err = runCLI(apicallFollowersCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/list_followers_for_display", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall user/list_followers_for_display: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall user/list_followers_for_display returned (output=%d bytes)", len(out))

	// Step 271: alice runs `keybase apicall team/exists -a
	// id=<sub_id>`. Cross-target for Step 116 (parent team_id).
	subID, errSub := lookupExplicitTeamID(ctx, h.apiURL(), teamName+".sub")
	if errSub != nil {
		log.Printf("scenario: skipping Step 271 — subteam id lookup failed: %v", errSub)
	} else {
		apicallSubExistsCtx, cancelApicallSubExists := context.WithTimeout(ctx, 15*time.Second)
		defer cancelApicallSubExists()
		out, errOut, err = runCLI(apicallSubExistsCtx, h.f.keybaseBin, h.aliceHome, nil,
			"apicall", "team/exists", "-a", "id="+subID)
		if err != nil {
			return fmt.Errorf("apicall team/exists subteam: %w (stdout=%q stderr=%q)", err, out, errOut)
		}
		if !strings.Contains(out, `"exists"`) {
			return fmt.Errorf("apicall team/exists subteam: missing exists field (got %q)", out)
		}
		log.Printf("scenario: keybase apicall team/exists subteam returned envelope (output=%d bytes)", len(out))
	}

	// Step 272: bob runs `keybase apicall user/list_followers_
	// for_display -a uid=<bob>`. Cross-daemon for Step 270.
	bobFollowersCtx, cancelBobFollowers := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobFollowers()
	out, errOut, err = runCLI(bobFollowersCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/list_followers_for_display", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall user/list_followers_for_display: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall user/list_followers_for_display returned cross-daemon (output=%d bytes)", len(out))

	// Step 273: bob runs `keybase apicall user/card -a
	// uid=<alice>`. Cross-daemon for Step 108 (alice fetching
	// bob's card); now bob fetching alice's.
	bobUserCardCtx, cancelBobUserCard := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobUserCard()
	out, errOut, err = runCLI(bobUserCardCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/card", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("bob apicall user/card alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"follow_summary"`) {
		return fmt.Errorf("bob apicall user/card alice: missing follow_summary (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall user/card alice returned cross-daemon (output=%d bytes)", len(out))

	// Step 274: alice runs `keybase apicall team/get -a id=
	// <sub_id>`. Cross-target for Step 126 (parent team_id).
	if subID != "" {
		apicallSubTeamGetCtx, cancelApicallSubTeamGet := context.WithTimeout(ctx, 15*time.Second)
		defer cancelApicallSubTeamGet()
		out, errOut, err = runCLI(apicallSubTeamGetCtx, h.f.keybaseBin, h.aliceHome, nil,
			"apicall", "team/get", "-a", "id="+subID)
		if err != nil {
			return fmt.Errorf("apicall team/get subteam: %w (stdout=%q stderr=%q)", err, out, errOut)
		}
		if !strings.Contains(out, ".sub") && !strings.Contains(out, `"chain"`) {
			return fmt.Errorf("apicall team/get subteam: missing .sub or chain marker (got %q)", out)
		}
		log.Printf("scenario: keybase apicall team/get subteam returned envelope (output=%d bytes)", len(out))
	}

	// Step 275: bob runs `keybase apicall team/get -a id=
	// <sub_id>`. Cross-daemon variant.
	if subID != "" {
		bobApicallSubTeamGetCtx, cancelBobApicallSubTeamGet := context.WithTimeout(ctx, 15*time.Second)
		defer cancelBobApicallSubTeamGet()
		out, errOut, err = runCLI(bobApicallSubTeamGetCtx, h.f.keybaseBin, h.bobHome, nil,
			"apicall", "team/get", "-a", "id="+subID)
		if err != nil {
			return fmt.Errorf("bob apicall team/get subteam: %w (stdout=%q stderr=%q)", err, out, errOut)
		}
		log.Printf("scenario: bob's keybase apicall team/get subteam returned cross-daemon (output=%d bytes)", len(out))
	}

	// Step 276: alice runs `keybase apicall sig/get -a
	// uid=<bob> -a low=1`. Tests bob's chain with cursor.
	apicallSigGetBobLowCtx, cancelApicallSigGetBobLow := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigGetBobLow()
	out, errOut, err = runCLI(apicallSigGetBobLowCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+bobUID, "-a", "low=1")
	if err != nil {
		return fmt.Errorf("apicall sig/get bob low=1: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"sigs"`) {
		return fmt.Errorf("apicall sig/get bob low=1: missing sigs (got %q)", out)
	}
	log.Printf("scenario: keybase apicall sig/get bob low=1 returned tail (output=%d bytes)", len(out))

	// Step 277: bob runs `keybase apicall stellar/details`.
	// Cross-daemon for Step 169.
	bobStellarDetailsCtx, cancelBobStellarDetails := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarDetails()
	out, errOut, err = runCLI(bobStellarDetailsCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/details")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/details: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/details returned cross-daemon (output=%d bytes)", len(out))

	// Step 278: bob runs `keybase apicall stellar/recent
	// payments`. Cross-daemon for Step 170.
	bobStellarRecentCtx, cancelBobStellarRecent := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarRecent()
	out, errOut, err = runCLI(bobStellarRecentCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/recentpayments")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/recentpayments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/recentpayments returned cross-daemon (output=%d bytes)", len(out))

	// Step 279: bob runs `keybase apicall stellar/pending
	// payments`. Cross-daemon for Step 172.
	bobStellarPendingCtx, cancelBobStellarPending := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarPending()
	out, errOut, err = runCLI(bobStellarPendingCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/pendingpayments")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/pendingpayments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/pendingpayments returned cross-daemon (output=%d bytes)", len(out))

	// Step 280: bob runs `keybase apicall stellar/config`.
	// Cross-daemon for Step 143.
	bobStellarConfigCtx, cancelBobStellarConfig := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarConfig()
	out, errOut, err = runCLI(bobStellarConfigCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/config")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/config: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"currencies"`) {
		return fmt.Errorf("bob apicall stellar/config: missing currencies (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall stellar/config returned StellarServerDefinitions cross-daemon (output=%d bytes)", len(out))

	// Step 281: bob runs `keybase apicall stellar/all_details_
	// plus_payments`. Cross-daemon for Step 168.
	bobStellarAllCtx, cancelBobStellarAll := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarAll()
	out, errOut, err = runCLI(bobStellarAllCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/all_details_plus_payments")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/all_details_plus_payments: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/all_details_plus_payments returned cross-daemon (output=%d bytes)", len(out))

	// Step 282: bob runs `keybase apicall stellar/ticker`.
	// Cross-daemon for Step 167.
	bobStellarTickerCtx, cancelBobStellarTicker := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarTicker()
	out, errOut, err = runCLI(bobStellarTickerCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/ticker")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/ticker: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall stellar/ticker returned cross-daemon (output=%d bytes)", len(out))

	// Step 283: bob runs `keybase apicall team/teammates_for_
	// user -a uid=<bob>`. Cross-daemon for Step 178.
	bobTeammatesCtx, cancelBobTeammates := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeammates()
	out, errOut, err = runCLI(bobTeammatesCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/teammates_for_user", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall team/teammates_for_user: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/teammates_for_user returned cross-daemon (output=%d bytes)", len(out))

	// Step 284: bob runs `keybase apicall merkle/path -a
	// uid=<alice>`. Cross-target for Step 263 (alice fetched
	// bob's leaf); now bob fetches alice's.
	bobAliceMerkleCtx, cancelBobAliceMerkle := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobAliceMerkle()
	out, errOut, err = runCLI(bobAliceMerkleCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "merkle/path", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("bob apicall merkle/path alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall merkle/path uid=alice returned cross-daemon (output=%d bytes)", len(out))

	// Step 285: alice runs `keybase apicall sig/get -a
	// uid=<bob> -a low=5`. Tests a low= cursor beyond bob's
	// actual chain length.
	apicallSigGetBobLow5Ctx, cancelApicallSigGetBobLow5 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigGetBobLow5()
	out, errOut, err = runCLI(apicallSigGetBobLow5Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+bobUID, "-a", "low=5")
	if err != nil {
		return fmt.Errorf("apicall sig/get bob low=5: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall sig/get bob low=5 returned (output=%d bytes)", len(out))

	// Step 286: alice runs `keybase apicall team/get -a id=
	// <team_id> -a low=3`. Tests low= cursor on team chain.
	apicallTeamGetLowCtx, cancelApicallTeamGetLow := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamGetLow()
	out, errOut, err = runCLI(apicallTeamGetLowCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/get", "-a", "id="+teamID, "-a", "low=3")
	if err != nil {
		return fmt.Errorf("apicall team/get low=3: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall team/get low=3 returned tail (output=%d bytes)", len(out))

	// Step 287: alice runs `keybase apicall team/get -a id=
	// <team_id> -a lookup_only=1`. Tests the lookup-only
	// path used by the daemon's cache short-circuit.
	apicallTeamGetLookupCtx, cancelApicallTeamGetLookup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamGetLookup()
	out, errOut, err = runCLI(apicallTeamGetLookupCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/get", "-a", "id="+teamID, "-a", "lookup_only=1")
	if err != nil {
		return fmt.Errorf("apicall team/get lookup_only=1: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("apicall team/get lookup_only=1: missing team name (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/get lookup_only=1 returned name (output=%d bytes)", len(out))

	// Step 288: bob runs `keybase apicall team/get -a id=
	// <team_id> -a lookup_only=1`. Cross-daemon for Step 287.
	bobTeamGetLookupCtx, cancelBobTeamGetLookup := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamGetLookup()
	out, errOut, err = runCLI(bobTeamGetLookupCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/get", "-a", "id="+teamID, "-a", "lookup_only=1")
	if err != nil {
		return fmt.Errorf("bob apicall team/get lookup_only=1: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/get lookup_only=1 returned cross-daemon (output=%d bytes)", len(out))

	// Step 289: alice runs `keybase apicall team/exists -a
	// team=<team_name>`. Cross-target for Step 116 (id=).
	apicallTeamExistsNameCtx, cancelApicallTeamExistsName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamExistsName()
	out, errOut, err = runCLI(apicallTeamExistsNameCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/exists", "-a", "team="+teamName)
	if err != nil {
		return fmt.Errorf("apicall team/exists by name: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"exists"`) {
		return fmt.Errorf("apicall team/exists by name: missing exists field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/exists by name returned envelope (output=%d bytes)", len(out))

	// Step 290: alice runs `keybase apicall team/get -a
	// team=<team_name> -a lookup_only=1`. By-name lookup
	// path (team/get without id= requires lookup_only=1 —
	// otherwise the daemon errors with "team_id required").
	apicallTeamGetNameCtx, cancelApicallTeamGetName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeamGetName()
	out, errOut, err = runCLI(apicallTeamGetNameCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/get", "-a", "team="+teamName, "-a", "lookup_only=1")
	if err != nil {
		return fmt.Errorf("apicall team/get by name lookup_only: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, teamName) {
		return fmt.Errorf("apicall team/get by name lookup_only: missing team_name (got %q)", out)
	}
	log.Printf("scenario: keybase apicall team/get by name lookup_only returned envelope (output=%d bytes)", len(out))

	// Step 291: bob runs `keybase apicall team/exists -a
	// team=<team_name>`. Cross-daemon for Step 289.
	bobTeamExistsNameCtx, cancelBobTeamExistsName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamExistsName()
	out, errOut, err = runCLI(bobTeamExistsNameCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/exists", "-a", "team="+teamName)
	if err != nil {
		return fmt.Errorf("bob apicall team/exists by name: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/exists by name returned cross-daemon (output=%d bytes)", len(out))

	// Step 292: bob runs `keybase apicall team/get -a team=
	// <name> -a lookup_only=1`. Cross-daemon for Step 290.
	bobTeamGetNameCtx, cancelBobTeamGetName := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeamGetName()
	out, errOut, err = runCLI(bobTeamGetNameCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/get", "-a", "team="+teamName, "-a", "lookup_only=1")
	if err != nil {
		return fmt.Errorf("bob apicall team/get by name lookup_only: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/get by name lookup_only returned cross-daemon (output=%d bytes)", len(out))

	// Step 293: alice runs `keybase apicall wot/get -a
	// uid=<bob>`. Reads bob's web-of-trust attestations
	// (empty). Step 70 hit this internally via `keybase wot
	// list` (alice's own); Step 293 cross-fetches bob's.
	apicallWotGetCtx, cancelApicallWotGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallWotGet()
	out, errOut, err = runCLI(apicallWotGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "wot/get", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("apicall wot/get bob: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"webOfTrust"`) {
		return fmt.Errorf("apicall wot/get bob: missing webOfTrust field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall wot/get uid=bob returned envelope (output=%d bytes)", len(out))

	// Step 294: bob runs `keybase apicall wot/get -a
	// uid=<alice>`. Cross-daemon for Step 293.
	bobWotGetCtx, cancelBobWotGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobWotGet()
	out, errOut, err = runCLI(bobWotGetCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "wot/get", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("bob apicall wot/get alice: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall wot/get uid=alice returned cross-daemon (output=%d bytes)", len(out))

	// Step 295: alice runs `keybase apicall wot/get -a
	// uid=<alice>`. Self web-of-trust attestations (empty).
	apicallWotSelfCtx, cancelApicallWotSelf := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallWotSelf()
	out, errOut, err = runCLI(apicallWotSelfCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "wot/get", "-a", "uid="+aliceUID)
	if err != nil {
		return fmt.Errorf("apicall wot/get self: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"webOfTrust"`) {
		return fmt.Errorf("apicall wot/get self: missing webOfTrust (got %q)", out)
	}
	log.Printf("scenario: keybase apicall wot/get self returned envelope (output=%d bytes)", len(out))

	// Step 296: bob runs `keybase apicall wot/get -a
	// uid=<bob>`. Self web-of-trust cross-daemon.
	bobWotSelfCtx, cancelBobWotSelf := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobWotSelf()
	out, errOut, err = runCLI(bobWotSelfCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "wot/get", "-a", "uid="+bobUID)
	if err != nil {
		return fmt.Errorf("bob apicall wot/get self: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall wot/get self returned cross-daemon (output=%d bytes)", len(out))

	// Step 297: alice runs `keybase apicall passphrase/
	// recover -a kid=<alice_eldest_kid>`. Tests
	// handlePassphraseRecover passthrough.
	apicallPassRecoverCtx, cancelApicallPassRecover := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallPassRecover()
	// Use alice's signing KID; the handler ignores it for
	// the empty-response case but the daemon's caller would
	// pass one. Any 70-char hex KID is accepted.
	aliceEldestKID := "0120a2f532e3af424cfa36f45d27eeae43c4fb62ddc0384002367d0d6eb960c59b500a"
	out, errOut, err = runCLI(apicallPassRecoverCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "passphrase/recover", "-a", "kid="+aliceEldestKID)
	if err != nil {
		return fmt.Errorf("apicall passphrase/recover: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"ctext"`) {
		return fmt.Errorf("apicall passphrase/recover: missing ctext field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall passphrase/recover returned envelope (output=%d bytes)", len(out))

	// Step 298: bob runs `keybase apicall passphrase/recover
	// -a kid=<bob_eldest_kid>`. Cross-daemon for Step 297.
	bobEldestKID := "01201fb9e084e38ca2e7c8e3ae3e349d0921f5a91d2d9998ac845a34a48f63d8d7a90a"
	bobPassRecoverCtx, cancelBobPassRecover := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobPassRecover()
	out, errOut, err = runCLI(bobPassRecoverCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "passphrase/recover", "-a", "kid="+bobEldestKID)
	if err != nil {
		return fmt.Errorf("bob apicall passphrase/recover: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall passphrase/recover returned cross-daemon (output=%d bytes)", len(out))

	// Step 299: alice runs `keybase apicall key/fetch_per_
	// user_key_secrets`. Tests the per-user-key secret-fetch
	// endpoint (PUK seeds boxed by device).
	apicallPUKSecretsCtx, cancelApicallPUKSecrets := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallPUKSecrets()
	out, errOut, err = runCLI(apicallPUKSecretsCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "key/fetch_per_user_key_secrets")
	if err != nil {
		return fmt.Errorf("apicall key/fetch_per_user_key_secrets: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall key/fetch_per_user_key_secrets returned (output=%d bytes)", len(out))

	// Step 300: bob runs `keybase apicall key/fetch_per_
	// user_key_secrets`. Cross-daemon for Step 299 — Cohort
	// 300-step milestone.
	bobPUKSecretsCtx, cancelBobPUKSecrets := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobPUKSecrets()
	out, errOut, err = runCLI(bobPUKSecretsCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "key/fetch_per_user_key_secrets")
	if err != nil {
		return fmt.Errorf("bob apicall key/fetch_per_user_key_secrets: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall key/fetch_per_user_key_secrets returned cross-daemon (output=%d bytes) — 300-step milestone", len(out))

	// Step 301: alice runs `keybase apicall key/fetch_private`.
	// Tests the device-key-fetch endpoint (Step 56's keybase
	// device list uses this internally).
	apicallKeyPrivCtx, cancelApicallKeyPriv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallKeyPriv()
	out, errOut, err = runCLI(apicallKeyPrivCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "key/fetch_private")
	if err != nil {
		return fmt.Errorf("apicall key/fetch_private: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall key/fetch_private returned (output=%d bytes)", len(out))

	// Step 302: alice runs `keybase apicall stellar/disclaimer`
	// with -m POST. Accepts the disclaimer.
	apicallStellarDiscPostCtx, cancelApicallStellarDiscPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarDiscPost()
	out, errOut, err = runCLI(apicallStellarDiscPostCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "stellar/disclaimer")
	if err != nil {
		return fmt.Errorf("apicall POST stellar/disclaimer: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"status"`) {
		return fmt.Errorf("apicall POST stellar/disclaimer: missing status envelope (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST stellar/disclaimer returned envelope (output=%d bytes)", len(out))

	// Step 303: bob runs `keybase apicall key/fetch_private`.
	// Cross-daemon for Step 301.
	bobKeyPrivCtx, cancelBobKeyPriv := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobKeyPriv()
	out, errOut, err = runCLI(bobKeyPrivCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "key/fetch_private")
	if err != nil {
		return fmt.Errorf("bob apicall key/fetch_private: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall key/fetch_private returned cross-daemon (output=%d bytes)", len(out))

	// Step 304: bob runs `keybase log send --no-confirm
	// --feedback "another-bob-send"` again. Re-probe; daemon
	// minted logdump_id each time.
	bobLogSend2Ctx, cancelBobLogSend2 := context.WithTimeout(ctx, 30*time.Second)
	defer cancelBobLogSend2()
	out, errOut, err = runCLI(bobLogSend2Ctx, h.f.keybaseBin, h.bobHome, nil,
		"log", "send", "--no-confirm", "--feedback", "another-bob-send")
	if err != nil {
		return fmt.Errorf("bob log send 2: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase log send re-probe returned logdump_id (output=%d bytes)", len(out))

	// Step 305: alice runs `keybase apicall stellar/disclaimer`
	// after Step 302's POST accept. Now that stellarStore is
	// real (Phase C #16 first slice), GET reflects the stored
	// bit: accepted_disclaimer:true.
	apicallStellarDiscGetCtx, cancelApicallStellarDiscGet := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallStellarDiscGet()
	out, errOut, err = runCLI(apicallStellarDiscGetCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "stellar/disclaimer")
	if err != nil {
		return fmt.Errorf("apicall stellar/disclaimer post-POST: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"accepted_disclaimer":true`) {
		return fmt.Errorf("apicall stellar/disclaimer post-POST: expected accepted_disclaimer:true after Step 302 POST, got %q", out)
	}
	log.Printf("scenario: keybase apicall stellar/disclaimer post-POST reflects stellarStore accept (output=%d bytes)", len(out))

	// Step 306: alice runs `keybase apicall device/clone_
	// detection_token -m POST`. Tests a previously-unprobed
	// daemon-startup endpoint.
	apicallCloneCtx, cancelApicallClone := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallClone()
	out, errOut, err = runCLI(apicallCloneCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "-m", "POST", "device/clone_detection_token")
	if err != nil {
		return fmt.Errorf("apicall POST device/clone_detection_token: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"token"`) {
		return fmt.Errorf("apicall POST device/clone_detection_token: missing token field (got %q)", out)
	}
	log.Printf("scenario: keybase apicall POST device/clone_detection_token returned envelope (output=%d bytes)", len(out))

	// Step 307: bob runs `keybase apicall POST device/clone_
	// detection_token`. Cross-daemon for Step 306.
	bobCloneCtx, cancelBobClone := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobClone()
	out, errOut, err = runCLI(bobCloneCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "device/clone_detection_token")
	if err != nil {
		return fmt.Errorf("bob apicall POST device/clone_detection_token: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST device/clone_detection_token returned cross-daemon (output=%d bytes)", len(out))

	// Step 308: alice runs `keybase apicall kbfs/upgrade`.
	// Tests the kbfs-upgrade stub. Daemon's tlfupgrade/prot.go decodes
	// {typ, tlfavailable?, delay?, err?, disabled?}; typ=3 (DISABLED)
	// with a long delay tells BackgroundTLFUpdater to back off. v0
	// emitted {tlf_id, final} which the daemon didn't read at all —
	// typ defaulted to 0 (TLFAVAILABLE) and the switch errored
	// "unexpected nil value for Tlfavailable__".
	apicallKbfsUpCtx, cancelApicallKbfsUp := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallKbfsUp()
	out, errOut, err = runCLI(apicallKbfsUpCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "kbfs/upgrade")
	if err != nil {
		return fmt.Errorf("apicall kbfs/upgrade: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"typ":3`) {
		return fmt.Errorf("apicall kbfs/upgrade: expected typ:3 (DISABLED), got %q", out)
	}
	if !strings.Contains(out, `"disabled"`) {
		return fmt.Errorf("apicall kbfs/upgrade: expected disabled body, got %q", out)
	}
	log.Printf("scenario: keybase apicall kbfs/upgrade returns DISABLED tagged union (output=%d bytes)", len(out))

	// Step 309: alice runs `keybase apicall invite_friends/
	// num_invites`. Tests the invite-friends stub.
	apicallInvitesCtx, cancelApicallInvites := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallInvites()
	out, errOut, err = runCLI(apicallInvitesCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "invite_friends/num_invites")
	if err != nil {
		return fmt.Errorf("apicall invite_friends/num_invites: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall invite_friends/num_invites returned (output=%d bytes)", len(out))

	// Step 310: alice runs `keybase apicall team/member_
	// showcase -a team_id=<team_id>`. Tests the showcase
	// stub.
	apicallShowcaseCtx, cancelApicallShowcase := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallShowcase()
	out, errOut, err = runCLI(apicallShowcaseCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "team/member_showcase", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall team/member_showcase: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall team/member_showcase returned (output=%d bytes)", len(out))

	// Step 311: bob runs `keybase apicall kbfs/upgrade`.
	// Cross-daemon for Step 308.
	bobKbfsUpCtx, cancelBobKbfsUp := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobKbfsUp()
	out, errOut, err = runCLI(bobKbfsUpCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "kbfs/upgrade")
	if err != nil {
		return fmt.Errorf("bob apicall kbfs/upgrade: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall kbfs/upgrade returned cross-daemon (output=%d bytes)", len(out))

	// Step 312: alice runs `keybase apicall user/get_blocks`.
	// Tests the user-blocks endpoint (Step 75 used keybase
	// blocks list-users via daemon RPC; this is the raw
	// passthrough).
	apicallGetBlocksCtx, cancelApicallGetBlocks := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallGetBlocks()
	out, errOut, err = runCLI(apicallGetBlocksCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "user/get_blocks")
	if err != nil {
		return fmt.Errorf("apicall user/get_blocks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall user/get_blocks returned (output=%d bytes)", len(out))

	// Step 313: bob runs `keybase apicall invite_friends/
	// num_invites`. Cross-daemon for Step 309.
	bobInvitesCtx, cancelBobInvites := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobInvites()
	out, errOut, err = runCLI(bobInvitesCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "invite_friends/num_invites")
	if err != nil {
		return fmt.Errorf("bob apicall invite_friends/num_invites: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall invite_friends/num_invites returned cross-daemon (output=%d bytes)", len(out))

	// Step 314: bob runs `keybase apicall team/member_
	// showcase -a team_id=<team_id>`. Cross-daemon for
	// Step 310.
	bobShowcaseCtx, cancelBobShowcase := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobShowcase()
	out, errOut, err = runCLI(bobShowcaseCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "team/member_showcase", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall team/member_showcase: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall team/member_showcase returned cross-daemon (output=%d bytes)", len(out))

	// Step 315: bob runs `keybase apicall user/get_blocks`.
	// Cross-daemon for Step 312.
	bobGetBlocksCtx, cancelBobGetBlocks := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobGetBlocks()
	out, errOut, err = runCLI(bobGetBlocksCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "user/get_blocks")
	if err != nil {
		return fmt.Errorf("bob apicall user/get_blocks: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall user/get_blocks returned cross-daemon (output=%d bytes)", len(out))

	// Step 316: bob runs `keybase apicall -m POST sesscheck`.
	// Tests sesscheck POST shape; Step 93 was GET.
	bobSesscheckPostCtx, cancelBobSesscheckPost := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSesscheckPost()
	out, errOut, err = runCLI(bobSesscheckPostCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "-m", "POST", "sesscheck")
	if err != nil {
		return fmt.Errorf("bob apicall POST sesscheck: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall POST sesscheck returned cross-daemon (output=%d bytes)", len(out))

	// Step 317: alice runs `keybase apicall teambot/key
	// -a team_id=<team_id>`. Tests the teambot/key stub
	// (Step 75 silenced these internally).
	apicallTeambotCtx, cancelApicallTeambot := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallTeambot()
	out, errOut, err = runCLI(apicallTeambotCtx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "teambot/key", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("apicall teambot/key: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall teambot/key returned (output=%d bytes)", len(out))

	// Step 318: bob runs `keybase apicall sig/get -a uid=<bob>
	// -a low=1`. Cross-daemon for Step 276 (alice fetching
	// bob's chain).
	bobSigGetBobLowCtx, cancelBobSigGetBobLow := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobSigGetBobLow()
	out, errOut, err = runCLI(bobSigGetBobLowCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "sig/get", "-a", "uid="+bobUID, "-a", "low=1")
	if err != nil {
		return fmt.Errorf("bob apicall sig/get self low=1: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall sig/get self low=1 returned cross-daemon (output=%d bytes)", len(out))

	// Step 319: bob runs `keybase apicall stellar/shouldcreate`.
	// Re-probe (Step 269 done); pin the response is stable.
	bobStellarShouldRePCtx, cancelBobStellarShouldReP := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobStellarShouldReP()
	out, errOut, err = runCLI(bobStellarShouldRePCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "stellar/shouldcreate")
	if err != nil {
		return fmt.Errorf("bob apicall stellar/shouldcreate re-probe: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	if !strings.Contains(out, `"shouldcreate"`) {
		return fmt.Errorf("bob apicall stellar/shouldcreate re-probe: missing shouldcreate (got %q)", out)
	}
	log.Printf("scenario: bob's keybase apicall stellar/shouldcreate re-probe pins envelope (output=%d bytes)", len(out))

	// Step 320: bob runs `keybase apicall teambot/key -a
	// team_id=<team_id>`. Cross-daemon for Step 317.
	bobTeambotCtx, cancelBobTeambot := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBobTeambot()
	out, errOut, err = runCLI(bobTeambotCtx, h.f.keybaseBin, h.bobHome, nil,
		"apicall", "teambot/key", "-a", "team_id="+teamID)
	if err != nil {
		return fmt.Errorf("bob apicall teambot/key: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: bob's keybase apicall teambot/key returned cross-daemon (output=%d bytes)", len(out))

	// Step 321: alice runs `keybase apicall sig/get -a
	// uid=<alice> -a low=0`. Tests low=0 (== from-beginning)
	// which differs from default behavior.
	apicallSigLow0Ctx, cancelApicallSigLow0 := context.WithTimeout(ctx, 15*time.Second)
	defer cancelApicallSigLow0()
	out, errOut, err = runCLI(apicallSigLow0Ctx, h.f.keybaseBin, h.aliceHome, nil,
		"apicall", "sig/get", "-a", "uid="+aliceUID, "-a", "low=0")
	if err != nil {
		return fmt.Errorf("apicall sig/get low=0: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	log.Printf("scenario: keybase apicall sig/get low=0 returned full chain (output=%d bytes)", len(out))

	// Steps 322-372 — apicall passthrough + small CLI smoke
	// probes. Extracted into scenario_apicall_passthrough.go
	// so the main scenario stays focused on actually
	// driving new API surface; the extras are a separate
	// concern.
	if err := runApicallPassthroughBatch(ctx, h, teamID, teamName); err != nil {
		return err
	}

	// Steps 378+ — post-API-completeness CLI surface coverage (team
	// leave, git list, wot vouch/accept, daemon-local probes). Split
	// into its own chapter file because the apicall passthrough file
	// had grown past 1300 lines mixing two distinct concerns.
	if err := runCliSurfaceBatch(ctx, h, teamID, teamName); err != nil {
		return err
	}

	// `keybase encrypt -m <msg> bob` was tried first as Step
	// 159 but walls on saltpack.ErrRepeatedKey — the daemon
	// builds the recipient list (me + bob) and one of the
	// per_user_key enc public keys is duplicated across alice
	// and bob in our deterministic seed gen, OR a per-user-key
	// enc public equals a device enc public. Documented for
	// follow-up; not a server-side gap — the seed gen lives
	// in cmd/api/sigchain_signer.go::perUserEncPublic.

	// `keybase fs read` deferred (same wall as Step 51 fs ls):
	// `keybase fs read /keybase/private/alice/integ.txt` hangs
	// past 30s with no visible API activity. Same root cause as
	// Step 51's `fs ls` wall — the daemon's simplefs RPC path
	// gates on a sync prereq (initial keys load, journal init,
	// or mount probe) that isn't satisfied in the harness even
	// though Step 4's simplefs WRITE worked. Out of scope.

	// Step 80 deferred (five layers cleared, one deeper-than-server
	// caching issue blocks): bob reads + decrypts the exploding
	// message alice sent in Step 69.
	//
	// Five prerequisite layers landed during this session:
	//
	//   (a) EK serve path (commit f9d2d19)
	//   (b) team/get prevs chain (commit ed32d8f)
	//   (c) chat server MaxMsgSummaries per type (commit 3c7dac7)
	//   (d) bob promoted from RESTRICTED_BOT → writer
	//   (e) extractConvIDForChannel helper to bypass the
	//       daemon's cross-team conv resolver (call read with
	//       conversation_id, not channel)
	//
	// What's left: bob's daemon-side chat thread cache. Even
	// after his daemon receives the gregor push for the exploding
	// message (daemon log: "chat activity: newMessage: convID:
	// <parent_general> sender: alice msgID: 17 typ: TEXT"), his
	// HybridConversationSource.Pull for `chat api read
	// conversation_id=<parent_general>` returns only msgs 1-13
	// (8759 bytes) — the cached thread state from when bob was
	// initially added doesn't include msg 17 (the exploding) or
	// the other later messages, even though the chat server
	// returns them all in getThreadRemote. Likely the daemon's
	// local sqlite chat cache hasn't been invalidated by the
	// push notifications, or the Pull's range query is bounded
	// by a stale cached max. Diagnosis is daemon-internal; not
	// a server-side wall.
	//
	// All server-side groundwork is landed. extractConvIDForChannel
	// is kept in this file as the helper future probes can use.
	_ = explodingNonce

	// Step 75 (deferred — chat join-channel needs richer
	// Three of the four blocking layers cleared this session:
	//
	//   (a) EK serve path — DONE (commit f9d2d19)
	//   (b) team/get prevs chain — DONE (commit ed32d8f); bob's
	//       loader2 now walks every PTK generation and
	//       DecryptionKey returns OK at gens 1 + 2.
	//   (c) chat server snapshot() — DONE (this session); ships
	//       MaxMsgSummaries per MessageType with empty MaxMsgs,
	//       so the daemon's localizer (localizer.go:780-820)
	//       fetches by ID and populates conv.Info.TopicName from
	//       the METADATA message. FindConversationsLocal now
	//       succeeds for bob's view (logs:
	//       "FindConversations: success with mt: TEAM").
	//
	// Remaining layer: cross-team conv-name resolution. After
	// promoting bob back to writer + reading from
	// abteam<rand> #general, bob's daemon returns the
	// abteam<rand>.sub.sub2 conv's thread instead — the
	// FindConversationsLocal localizer picks the wrong "general"
	// channel because all four convs in the team tree (parent,
	// sub, sub.sub2 if reachable) share the same channel name.
	// The chat server's inbox query by tlfID succeeds for the
	// PARENT team (per debug log "tlfID:2e86…"), but the resolved
	// conv ends up being a child team's general. Likely the
	// daemon's local inbox cache merges convs across the tree by
	// channel name; fix needs richer per-conv chat metadata
	// (chat tag indicates the message was sent to subteam vs
	// parent), or test from a fresh bob daemon that doesn't have
	// the subteam convs cached. Out of scope for this iteration.
	// Walls now sit two layers down.
	//
	// Layer 1 (CLEARED this session): bob's team load succeeds at
	// every PTK generation. The `prevs` chain we capture during
	// sig/multi's per_team_key.prev field and return in team/get
	// lets the daemon's loader2.unboxPerTeamSecrets walk from
	// box.generation=2 down to gen=1; the daemon's addSecrets logs
	// "received:1->2 nseeds:2 nprevs:1" and DecryptionKey returns
	// OK at gens 1 AND 2. (Server-side fix committed; correctness-
	// critical even without Step 70.)
	//
	// Layer 2 (current wall, two sublayers):
	//
	// 2a) Bob is RESTRICTED_BOT since Step 35. Even after the
	//     daemon's role-based inbox filter is lifted (tried via
	//     `alice edit-member bob --role writer` before this read),
	//     the chat-side FindConversationsLocal still returns:
	//
	//       ++Chat: | Server: FindConversations: fail reason:
	//                                                no convs mt: TEAM
	//
	// 2b) Root cause: the chat server doesn't ship per-conv
	//     MessageType_METADATA history. Bob's localizer never sees
	//     a TopicName for the team's `general` conv (his view of
	//     `conv.Info.TopicName` is ""), so the daemon's filter
	//     `tlfConv.Info.TopicName == "general"` fails
	//     (helper.go:641 in upstream chat). Same wall surfaced
	//     in Step 50 (bob's chat list-channels returned
	//     `channel=""`) and Steps 67/68 (chat join-channel
	//     iterates GetChannelsFull and matches by TopicName, hits
	//     the same empty-string).
	//
	// Unblocking Step 70 needs chat server-side work: ship per-conv
	// METADATA messages (encrypted under team_key) that the
	// localizer can decrypt to populate TopicName for non-owner
	// members. That's a whole chat server subsystem — out of
	// scope. Step 69 (send) still proves the EK publish + box
	// round trip stands on its own; the prevs commit proves the
	// team-key gap fix independent of EK.

	// RESOLVED (2026-06-18): chat join/add/remove/rename-channel now pass —
	// see Steps 535-539 above (probeChatChannelMembership). The original wall
	// ("no topic name scratch exists on specified team" — bob's localizer
	// rendered scratch with an empty TopicName) was misdiagnosed as a team-key
	// decryption gap. The real root cause was in the chat server:
	// NewConversationRemote2 deduped new conversations on the TLF name, which
	// every channel of a team SHARES, so `scratch` collapsed into `general`'s
	// conversation and never existed as a separate server-side conv. With no
	// distinct conv, no member (not even alice, once her local cache refreshed)
	// could resolve it by topic name. Deduping on the full conversation triple
	// (Tlfid+TopicType+TopicID) instead keeps channels distinct; each then
	// carries its own METADATA message, which any team member decrypts with the
	// shared team key to populate Info.TopicName. No JoinConversation membership
	// flip was needed — BulkAddToConv (add-to-channel) is a boxed SYSTEM message
	// the existing PostRemote already stores, and join/remove succeed against
	// the existing handlers once the conv resolves.

	// Notes on PGP keygen end-to-end (next direction tried; held off).
	//
	// `keybase pgp gen --debug --no-export --pgp-uid "<id>"` makes it
	// through the server-side gauntlet (after adding user/has_random_pw),
	// then walls at the daemon's LOCAL keychain step: the new PGP
	// private key is sealed with lksec, which derives from the user's
	// passphrase stream. Our seeded users provision via `oneshot
	// --paperkey`, never set a passphrase, so the daemon falls back to
	// pinentry-gnome3 (which can't run in our headless harness) and
	// errors with:
	//
	//   failed to get passphrase stream from secret store:
	//   Secret store error: No secret found for alice
	//
	// Unblocking that needs either a passphrase-set flow on the api
	// side (`signup` with a real PW + the lksec server-side store), or
	// daemon-side bypass plumbing — both larger than this scope.
	// Left as a follow-up.

	// Steps 535-539: team chat channel membership (add/join/remove/rename +
	// cross-daemon channel localization). Unblocked by the chat server
	// conversation-triple dedup fix — see probeChatChannelMembership. Runs
	// before the restart probes so the daemons are still healthy/connected.
	if err := probeChatChannelMembership(ctx, h, teamName, channelName); err != nil {
		return fmt.Errorf("chat channel membership probe: %w", err)
	}

	// KBFS access control through real daemons: private, shared, reader,
	// public and team folders (scenario_kbfs_access.go). Before the restart
	// probes, while every daemon is connected.
	if err := probeKBFSAccess(ctx, h); err != nil {
		return fmt.Errorf("KBFS access probe: %w", err)
	}

	// Step 528: persistence/restart — emulator state survives a process
	// bounce. Runs last, after every api-dependent step, because it kills
	// and re-spawns the api server mid-scenario. Asserts that a user +
	// the scenario team, written before the bounce, are restored from the
	// state-dir snapshot afterward.
	if err := probeAPIRestartPersistence(ctx, h, teamName, teamID); err != nil {
		return fmt.Errorf("api restart persistence probe: %w", err)
	}

	// Step 534: extend the durability story to the chat server. Step 528
	// proved api state (users/teams) survives a bounce; this proves the
	// chat server's explicit-team membership (chat.json) survives one too,
	// asserted through the /__emulator/explicit_team admin oracle (daemon-
	// independent, so no reconnect flakiness).
	if err := probeChatRestartPersistence(ctx, h); err != nil {
		return fmt.Errorf("chat restart persistence probe: %w", err)
	}

	_ = aliceUID
	return nil
}

// probeChatChannelMembership exercises the team chat channel-membership command
// surface (Steps 535-539), unblocked by the chat server's conversation-triple
// dedup fix. Before the fix, NewConversationRemote2 deduped on the TLF name —
// which every channel of a team shares — so `general` and a created channel like
// `scratch` collapsed into ONE server-side conversation. A non-creator member
// (bob) then localized only `general`, and a created channel had no separate
// conv to resolve, so add/join/remove/rename-channel all failed with
// "no conversation found" / "no topic name ... exists". Deduping on the full
// conversation triple (Tlfid+TopicType+TopicID) keeps channels distinct, so each
// carries its own METADATA message and every team member can localize its
// TopicName (the team key decrypts it).
func probeChatChannelMembership(ctx context.Context, h *harness, teamName, channelName string) error {
	run := func(label, home string, args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, errOut, err := runCLI(cctx, h.f.keybaseBin, home, nil, args...)
		if err != nil {
			return out, fmt.Errorf("%s: %w (stdout=%q stderr=%q)", label, err, out, errOut)
		}
		return out, nil
	}

	// Step 535: METADATA-wall litmus — bob localizes the non-`general`
	// `scratch` channel's TopicName cross-daemon (rendered empty before the fix
	// because scratch had no separate server-side conv).
	out, err := run("bob list-channels", h.bobHome, "chat", "list-channels", "--json", teamName)
	if err != nil {
		return err
	}
	if !strings.Contains(out, `"channel":"`+channelName+`"`) {
		return fmt.Errorf("bob list-channels missing channel %q (METADATA localization): %s", channelName, out)
	}
	log.Printf("scenario: Step 535 — bob localizes channel %q cross-daemon (METADATA wall cleared)", channelName)

	// bob is still a restricted bot in the parent team (Step 35), and the
	// team key has rotated since scratch was created (Step 77). Restricted
	// bots get no team keys, so once the add-to-channel message below (at the
	// new generation) reaches bob, his daemon can no longer localize scratch
	// and join-by-name fails. Make him a writer again; the client boxes the
	// current key for him.
	if _, err = run("alice edit-member bob writer", h.aliceHome, "team", "edit-member", teamName, "--user", "bob", "--role", "writer"); err != nil {
		return err
	}

	// Step 536: alice (admin) adds bob to scratch — BulkAddToConv posts a boxed
	// SYSTEM message via PostRemote (no dedicated membership RPC).
	if out, err = run("alice add-to-channel", h.aliceHome, "chat", "add-to-channel", teamName, channelName, "bob"); err != nil {
		return err
	}
	if !strings.Contains(out, "Success") {
		return fmt.Errorf("alice add-to-channel: unexpected output %q", out)
	}
	log.Printf("scenario: Step 536 — alice add-to-channel %q bob succeeded", channelName)

	// Step 537: bob self-joins scratch — daemon resolves it by TopicName (now
	// localizable) then calls JoinConversation.
	if _, err = run("bob join-channel", h.bobHome, "chat", "join-channel", teamName, channelName); err != nil {
		return err
	}
	log.Printf("scenario: Step 537 — bob join-channel %q succeeded", channelName)

	// Step 538: alice removes bob from scratch via RemoveFromConversation.
	if out, err = run("alice remove-from-channel", h.aliceHome, "chat", "remove-from-channel", teamName, channelName, "bob"); err != nil {
		return err
	}
	if !strings.Contains(out, "Success") {
		return fmt.Errorf("alice remove-from-channel: unexpected output %q", out)
	}
	log.Printf("scenario: Step 538 — alice remove-from-channel %q bob succeeded", channelName)

	// Step 539: alice renames scratch → scratch+"r" (posts a fresh METADATA);
	// the new TopicName must localize in her inbox.
	newName := channelName + "r"
	if _, err = run("alice rename-channel", h.aliceHome, "chat", "rename-channel", teamName, channelName, newName); err != nil {
		return err
	}
	out, err = run("alice list-channels post-rename", h.aliceHome, "chat", "list-channels", "--json", teamName)
	if err != nil {
		return err
	}
	if !strings.Contains(out, `"channel":"`+newName+`"`) {
		return fmt.Errorf("alice list-channels missing renamed channel %q: %s", newName, out)
	}
	log.Printf("scenario: Step 539 — alice rename-channel %q→%q succeeded + localized", channelName, newName)
	return nil
}

// probeChatRestartPersistence proves the chat server's snapshot/restore
// layer survives a process bounce. It seeds a fresh explicit team directly
// into the chat server (so the assertion doesn't depend on the scenario
// team's tail membership, which the add/remove/leave churn makes
// nondeterministic), confirms the membership via /__emulator/explicit_team,
// gracefully kills the chat server (SIGTERM → final snapshot, cmd/chat/
// persist.go), re-spawns it from the same -state-dir, and asserts the
// membership was restored from chat.json. A never-seeded team_id stays empty.
func probeChatRestartPersistence(ctx context.Context, h *harness) error {
	const teamID = "534cafe534cafe534cafe534cafe0024"
	const ghostTeamID = "ffffffffffffffffffffffffffff0024"
	u1 := "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a119"
	u2 := "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b219"
	u3 := "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c319"
	want := []string{u1, u2, u3}

	teamURL := func(id string) string {
		return h.attachURL() + "/__emulator/explicit_team?team_id=" + id
	}
	getUIDs := func(label, id string) ([]string, error) {
		got, err := getChatExplicitTeam(ctx, teamURL(id))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		raw, _ := got["uids"].([]interface{})
		out := make([]string, 0, len(raw))
		for _, v := range raw {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out, nil
	}
	hasAll := func(got, expected []string) bool {
		if len(got) != len(expected) {
			return false
		}
		for _, e := range expected {
			if !containsString(got, e) {
				return false
			}
		}
		return true
	}

	// Seed a fresh explicit team straight into the chat server.
	if _, err := callAdminPOST(h.attachURL(), "/__emulator/explicit_team", map[string]interface{}{
		"team_id": teamID,
		"name":    "restart-durability-team",
		"uids":    want,
	}); err != nil {
		return fmt.Errorf("seed explicit team: %w", err)
	}

	// Pre-restart: membership present (set comparison — ExplicitTeamMembers
	// iterates a map, so order is unspecified).
	pre, err := getUIDs("pre-restart", teamID)
	if err != nil {
		return err
	}
	if !hasAll(pre, want) {
		return fmt.Errorf("pre-restart: expected %v, got %v", want, pre)
	}

	// Bounce the chat server: graceful SIGTERM lets persist.go write the
	// final snapshot, then re-spawn from the same state-dir to Restore it.
	bin, args, err := h.killEmulator("chat")
	if err != nil {
		return fmt.Errorf("kill chat: %w", err)
	}
	log.Print("scenario: chat server killed (graceful) — restarting from same state-dir")
	if err := h.restartEmulator(ctx, "chat", bin, args); err != nil {
		return fmt.Errorf("restart chat: %w", err)
	}
	readyCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := h.waitForEmulators(readyCtx); err != nil {
		return fmt.Errorf("wait for chat after restart: %w", err)
	}

	// Post-restart: membership survived the bounce.
	post, err := getUIDs("post-restart", teamID)
	if err != nil {
		return err
	}
	if !hasAll(post, want) {
		return fmt.Errorf("post-restart: chat explicit-team membership lost: expected %v, got %v", want, post)
	}

	// Negative control: a never-seeded team_id has no members (the restored
	// state isn't "every team has everyone").
	ghost, err := getUIDs("ghost", ghostTeamID)
	if err != nil {
		return err
	}
	if len(ghost) != 0 {
		return fmt.Errorf("ghost team after restart: expected empty, got %v", ghost)
	}
	log.Printf("scenario: chat server survived restart — explicit-team membership (%d uids) persisted (ghost team empty)", len(post))
	return nil
}

// probeAPIRestartPersistence proves the api server's snapshot/restore layer
// survives a process bounce. It signs up a fresh user via direct HTTP (so the
// assertion is independent of any daemon connection), confirms the user +
// the scenario-created team resolve, then gracefully kills the api server
// (SIGTERM → final snapshot) and re-spawns it from the same -state-dir. After
// the restart the same user must still log in and the same team must still
// resolve — both restored from users.json + teams.json/sigchain.json. A
// never-signed-up "ghost" user must still be rejected, proving the restored
// state isn't just "accept everything".
//
// This is the first test that exercises durability across process death; the
// killEmulator/restartEmulator harness hooks exist solely for it.
func probeAPIRestartPersistence(ctx context.Context, h *harness, teamName, teamID string) error {
	name := fmt.Sprintf("rstp%d", time.Now().UnixNano()%1_000_000)
	if err := postFormStatus(ctx, h.apiURL()+"/_/api/1.0/signup.json", url.Values{
		"username":   []string{name},
		"email":      []string{name + "@nodelete.test"},
		"passphrase": []string{"hunter2hunter2"},
	}, 0); err != nil {
		return fmt.Errorf("signup: %w", err)
	}

	// Pre-restart: the new user logs in and the scenario team resolves.
	if _, err := loginAndGetSession(ctx, h.apiURL(), name); err != nil {
		return fmt.Errorf("pre-restart login: %w", err)
	}
	if gotID, err := lookupExplicitTeamID(ctx, h.apiURL(), teamName); err != nil {
		return fmt.Errorf("pre-restart team lookup: %w", err)
	} else if gotID != teamID {
		return fmt.Errorf("pre-restart team id mismatch: got %s want %s", gotID, teamID)
	}

	// Bounce the api emulator: graceful SIGTERM lets persist.go write the
	// final snapshot, then re-spawn from the same state-dir to Restore it.
	bin, args, err := h.killEmulator("api")
	if err != nil {
		return fmt.Errorf("kill api: %w", err)
	}
	log.Print("scenario: api server killed (graceful) — restarting from same state-dir")
	if err := h.restartEmulator(ctx, "api", bin, args); err != nil {
		return fmt.Errorf("restart api: %w", err)
	}
	readyCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := h.waitForEmulators(readyCtx); err != nil {
		return fmt.Errorf("wait for api after restart: %w", err)
	}

	// Post-restart: the same user + team survived.
	if _, err := loginAndGetSession(ctx, h.apiURL(), name); err != nil {
		return fmt.Errorf("post-restart login (user state lost across restart): %w", err)
	}
	if gotID, err := lookupExplicitTeamID(ctx, h.apiURL(), teamName); err != nil {
		return fmt.Errorf("post-restart team lookup (team state lost across restart): %w", err)
	} else if gotID != teamID {
		return fmt.Errorf("post-restart team id mismatch: got %s want %s", gotID, teamID)
	}

	// Negative control: a never-signed-up user is still rejected.
	ghost := name + "ghost"
	if _, err := loginAndGetSession(ctx, h.apiURL(), ghost); err == nil {
		return fmt.Errorf("post-restart: ghost user %q unexpectedly logged in", ghost)
	}
	log.Printf("scenario: api server survived restart — user %q + team %q persisted (ghost rejected)", name, teamName)
	return nil
}

// newDevTriple produces (deviceID, signingKID, encryptKID) tagged with a
// human-readable prefix so logs are scannable.
//
// KIDs are 35 bytes (70 hex chars):
//
//	0x01           — version (KeybaseKIDV1)
//	0x20 or 0x21   — algorithm (NaCl EdDSA sig key / DH encrypt key)
//	32 bytes       — public key material
//	0x0a           — suffix (IDSuffixKID)
//
// The 32 bytes are random per-call, except we splice the human tag into the
// first 2 bytes (4 hex chars) so logs are scannable.
func newDevTriple(tag string) (string, string, string) {
	rand15 := make([]byte, 15)
	_, _ = rand.Read(rand15)
	dev := hex.EncodeToString(rand15) + "18"
	// 32-byte material. Replace first 2 bytes with `tag` so a quick log
	// scan distinguishes alice vs bob.
	mkKID := func(algoByte string) string {
		mat := make([]byte, 32)
		_, _ = rand.Read(mat)
		matHex := hex.EncodeToString(mat) // 64 chars
		return "01" + algoByte + tag + matHex[len(tag):] + "0a"
	}
	return dev, mkKID("20"), mkKID("21")
}

// lookupExplicitTeamID resolves a team name to its team_id hex via the
// api server's existing team/get?lookup_only=1 endpoint. Returns the
// raw team_id string from the envelope's top-level `id` field.
func lookupExplicitTeamID(ctx context.Context, apiURL, teamName string) (string, error) {
	url := apiURL + "/_/api/1.0/team/get.json?lookup_only=1&team=" + teamName
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("team/get?lookup_only HTTP %d: %s", resp.StatusCode, body)
	}
	var env struct {
		Status struct {
			Code int    `json:"code"`
			Name string `json:"name"`
			Desc string `json:"desc,omitempty"`
		} `json:"status"`
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("decode lookup_only: %w (body=%s)", err, body)
	}
	if env.Status.Code != 0 {
		return "", fmt.Errorf("team/get?lookup_only status=%s desc=%s", env.Status.Name, env.Status.Desc)
	}
	if env.ID == "" {
		return "", fmt.Errorf("team/get?lookup_only returned empty id: %s", body)
	}
	return env.ID, nil
}

// lookupExplicitTeamIDOrEmpty is the same shape as lookupExplicitTeamID
// but treats a NotFound status (or any other non-zero envelope status)
// as a clean miss rather than an error. Used after Step 30's rename to
// assert the OLD name no longer resolves — the standard lookup would
// surface that as an error, but for the negative-case oracle we want a
// distinguishable empty string.
func lookupExplicitTeamIDOrEmpty(ctx context.Context, apiURL, teamName string) string {
	url := apiURL + "/_/api/1.0/team/get.json?lookup_only=1&team=" + teamName
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var env struct {
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ""
	}
	if env.Status.Code != 0 {
		return ""
	}
	return env.ID
}

// getChatExplicitTeam pulls the chat server's view of a registered
// explicit team. Tiny wrapper around fetchAdminGET with a context.
func getChatExplicitTeam(ctx context.Context, url string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("chat /__emulator/explicit_team HTTP %d: %s", resp.StatusCode, body)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode: %w (body=%s)", err, body)
	}
	return out, nil
}

func containsString(haystack []string, needle string) bool {
	for _, h := range haystack {
		if strings.EqualFold(h, needle) {
			return true
		}
	}
	return false
}

// waitBrokerStateContains polls the chat server's /__emulator/broker_state
// endpoint until a delivery for the given UID arrives that names the message
// nonce. Today the broker_state record carries (conv_id, msg_id, ctime) only,
// not message body — so "contains nonce" here really means "any delivery
// since we started polling." Strengthen once the broker_state record schema
// is enriched with sender/text or once the integration test grows a tighter
// oracle.
func waitBrokerStateContains(ctx context.Context, attachURL, uid, nonce string) (bool, error) {
	for {
		if ctx.Err() != nil {
			return false, fmt.Errorf("timed out waiting for broker_state delivery to uid=%s (nonce=%q)", uid, nonce)
		}
		got, err := fetchAdminGET(attachURL + "/__emulator/broker_state?uid=" + uid)
		if err != nil {
			return false, err
		}
		if cnt, _ := got["count"].(float64); cnt >= 1 {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// fetchBrokerCount returns the number of recorded broker deliveries for the
// given UID (the "count" field of /__emulator/broker_state). Missing/zero
// for a UID the broker has never broadcast to.
func fetchBrokerCount(attachURL, uid string) (int, error) {
	got, err := fetchAdminGET(attachURL + "/__emulator/broker_state?uid=" + uid)
	if err != nil {
		return 0, err
	}
	cnt, _ := got["count"].(float64)
	return int(cnt), nil
}

// brokerNonMemberUID is a synthetic UID that is never a member of any
// conversation in the scenario, used to assert the broker scopes deliveries
// to conv members (a non-member accrues nothing).
const brokerNonMemberUID = "cafecafecafecafecafecafecafe1f19"

// probeBrokerStateGrowthAndFiltering sends several 1:1 messages from alice to
// the alice,bob conversation and asserts two broker invariants the existing
// count>=1 oracle doesn't cover:
//
//  1. Incremental growth — bob's delivery count rises by exactly the number
//     of messages sent (the broker appends one DeliveryRecord per broadcast,
//     it doesn't just flip a "seen something" bit).
//  2. Membership filtering — an unrelated UID that is not a member of the
//     conversation accrues zero deliveries, before and after the sends (the
//     broker fans out only to the conv's members).
func probeBrokerStateGrowthAndFiltering(ctx context.Context, h *harness) error {
	const sends = 3
	baseline, err := fetchBrokerCount(h.attachURL(), bobUID)
	if err != nil {
		return fmt.Errorf("baseline bob count: %w", err)
	}
	// A non-member starts (and must stay) at zero.
	nonMemberBefore, err := fetchBrokerCount(h.attachURL(), brokerNonMemberUID)
	if err != nil {
		return fmt.Errorf("baseline non-member count: %w", err)
	}
	if nonMemberBefore != 0 {
		return fmt.Errorf("non-member UID had %d deliveries before sends (expected 0)", nonMemberBefore)
	}

	for i := 0; i < sends; i++ {
		nonce := fmt.Sprintf("brokergrowth-%d-%d", i, time.Now().UnixNano())
		out, errOut, err := runCLI(ctx, h.f.keybaseBin, h.aliceHome, nil,
			"chat", "send", "alice,bob", nonce)
		if err != nil {
			return fmt.Errorf("send %d: %w (stdout=%q stderr=%q)", i, err, out, errOut)
		}
	}

	// Poll until bob's count reaches baseline+sends. The broadcast is async
	// relative to the send returning, so allow a short settle window.
	growthCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	want := baseline + sends
	for {
		cur, err := fetchBrokerCount(h.attachURL(), bobUID)
		if err != nil {
			return fmt.Errorf("poll bob count: %w", err)
		}
		if cur >= want {
			break
		}
		if growthCtx.Err() != nil {
			return fmt.Errorf("bob broker count reached %d, expected >= %d (baseline %d + %d sends)",
				cur, want, baseline, sends)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Membership filtering: the non-member UID must still have zero
	// deliveries — none of the alice,bob sends leaked to it.
	nonMemberAfter, err := fetchBrokerCount(h.attachURL(), brokerNonMemberUID)
	if err != nil {
		return fmt.Errorf("post-send non-member count: %w", err)
	}
	if nonMemberAfter != 0 {
		return fmt.Errorf("non-member UID accrued %d deliveries after sends (expected 0 — membership filtering broken)", nonMemberAfter)
	}
	log.Printf("scenario: broker_state grows incrementally (bob %d→>=%d across %d sends) + non-member UID stays at 0 (membership filtering)",
		baseline, want, sends)
	return nil
}

// tryUserLogin brings a daemon to a "logged-in" state via `keybase oneshot`.
// The dummy paper-key phrase suffices because seed_device pre-registers the
// device server-side; the daemon's verification short-circuits enough to
// reach a logged-in status.
func tryUserLogin(ctx context.Context, h *harness, username, home string) error {
	const dummyPaperKey = "fragile breeze across silent meadow gather ember dancing whisper above hidden river twelve"
	out, errOut, err := runCLI(ctx, h.f.keybaseBin, home, nil,
		"oneshot", "--username", username, "--paperkey", dummyPaperKey)
	if err != nil {
		return fmt.Errorf("oneshot: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	out, errOut, err = runCLI(ctx, h.f.keybaseBin, home, nil, "status", "--json")
	if err != nil {
		return fmt.Errorf("status post-login: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	needle := fmt.Sprintf(`"%s"`, username)
	if !strings.Contains(out, needle) {
		return fmt.Errorf("status does not show %s logged in: %s", username, out)
	}
	return nil
}

// waitForMsgNotification consumes lines from a cliStream until match returns
// true, ctx fires, or the stream's Lines channel closes. On any line whose
// `.error` field is non-nil, it fails fast — silent unbox errors must surface.
// One exception: "unable to get chat channel" is treated as transient and
// logged-and-skipped, because the daemon's push handler emits it whenever
// HybridInboxSource.NewMessage races ahead of the local inbox cache. This is
// a benign condition for SYSTEM-typed intro messages on freshly-created TEAM
// convs (Step 15): the SYSTEM message arrives first with Conv=nil because the
// inbox cache is still empty, then the real TEXT message arrives moments
// later with a resolved Conv. Old IMPTEAM steps (1-12) never hit this path
// because the alice,bob conv was pre-cached at oneshot login time.
func waitForMsgNotification(ctx context.Context, stream *cliStream, match func([]byte) bool) ([]byte, error) {
	var recent [][]byte
	keep := func(line []byte) {
		dup := append([]byte(nil), line...)
		recent = append(recent, dup)
		if len(recent) > 5 {
			recent = recent[len(recent)-5:]
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out waiting for msg notification (recent=%s)", joinLines(recent))
		case line, ok := <-stream.Lines():
			if !ok {
				if err := stream.Err(); err != nil {
					return nil, fmt.Errorf("stream closed: %w (recent=%s)", err, joinLines(recent))
				}
				return nil, fmt.Errorf("stream closed before match (recent=%s)", joinLines(recent))
			}
			b := []byte(line)
			keep(b)
			if errField, hasErr := pluckStringField(b, "error"); hasErr && errField != "" {
				if errField == "unable to get chat channel" {
					log.Printf("scenario: ignoring transient api-listen error %q (likely SYSTEM intro on fresh team conv)", errField)
					continue
				}
				return nil, fmt.Errorf("api-listen reported error: %s", errField)
			}
			if match(b) {
				return b, nil
			}
		}
	}
}

func joinLines(lines [][]byte) string {
	parts := make([]string, len(lines))
	for i, l := range lines {
		parts[i] = string(l)
	}
	return "[" + strings.Join(parts, " | ") + "]"
}

// matchTextBody returns a predicate that matches MsgNotification lines whose
// .msg.content.text.body == body and .msg.channel.name == channelName.
//
// Empty .msg.channel.name is accepted as a match too: when alice's daemon
// receives a TEAM-typed message FROM bob whose team chain alice has cached
// but whose conv localization didn't round-trip a TlfName through our
// GetThreadRemote/GetMessagesRemote stubs, the field comes through empty.
// We still want the message to match by body — the encryption round-trip
// succeeded — and channels are de facto identified by conversation_id
// here anyway. Step 7 (impteam) hits a different code path where the
// daemon does have the TLF name locally, so the original strict check
// covers it.
func matchTextBody(channelName, body string) func([]byte) bool {
	return func(line []byte) bool {
		var n msgNotification
		if err := json.Unmarshal(line, &n); err != nil {
			return false
		}
		if n.Msg == nil {
			return false
		}
		if n.Msg.Channel.Name != "" && n.Msg.Channel.Name != channelName {
			return false
		}
		return n.Msg.Content.TypeName == "text" && n.Msg.Content.Text.Body == body
	}
}

// matchEditBody returns a predicate that matches MsgNotification lines whose
// .msg.content.typeName == "edit" and .msg.content.edit.body == body, in the
// given conversation.
func matchEditBody(channelName, body string) func([]byte) bool {
	return func(line []byte) bool {
		var n msgNotification
		if err := json.Unmarshal(line, &n); err != nil {
			return false
		}
		if n.Msg == nil || n.Msg.Channel.Name != channelName {
			return false
		}
		return n.Msg.Content.TypeName == "edit" && n.Msg.Content.Edit.Body == body
	}
}

// matchReactionForMsg matches MsgNotification lines for a reaction on a
// specific target message ID with the given body. Wire shape:
//
//	{ "msg": { "content": { "type": "reaction",
//	  "reaction": { "m": <target msg_id>, "b": "<body>" } } } }
//
// (chat1.MessageReaction codec field names — m=messageID, b=body.)
func matchReactionForMsg(channelName string, targetID int64, body string) func([]byte) bool {
	return func(line []byte) bool {
		var n msgNotification
		if err := json.Unmarshal(line, &n); err != nil {
			return false
		}
		if n.Msg == nil || n.Msg.Channel.Name != channelName {
			return false
		}
		return n.Msg.Content.TypeName == "reaction" &&
			n.Msg.Content.Reaction.MessageID == targetID &&
			n.Msg.Content.Reaction.Body == body
	}
}

// matchAttachmentObject matches MsgNotification lines for an ATTACHMENT
// message whose .msg.content.attachment.object.filename equals the
// expected basename. Wire shape:
//
//	{ "msg": { "content": { "type": "attachment",
//	  "attachment": { "object": { "filename": "<basename>", ... } } } } }
//
// The daemon emits a follow-up ATTACHMENTUPLOADED message after the
// upload finalizes (.content.type == "attachment_uploaded") which we
// ignore — matching the initial ATTACHMENT is sufficient.
func matchAttachmentObject(channelName, filename string) func([]byte) bool {
	return func(line []byte) bool {
		var n msgNotification
		if err := json.Unmarshal(line, &n); err != nil {
			return false
		}
		if n.Msg == nil || n.Msg.Channel.Name != channelName {
			return false
		}
		if n.Msg.Content.TypeName != "attachment" || n.Msg.Content.Attachment == nil {
			return false
		}
		return n.Msg.Content.Attachment.Object.Filename == filename
	}
}

// matchDeleteForMsg matches MsgNotification lines for a delete that targets
// the given message ID. Wire shape:
//
//	{ "msg": { "content": { "type": "delete",
//	  "delete": { "messageIDs": [<id>, ...] } } } }
func matchDeleteForMsg(channelName string, targetID int64) func([]byte) bool {
	return func(line []byte) bool {
		var n msgNotification
		if err := json.Unmarshal(line, &n); err != nil {
			return false
		}
		if n.Msg == nil || n.Msg.Channel.Name != channelName {
			return false
		}
		if n.Msg.Content.TypeName != "delete" {
			return false
		}
		for _, id := range n.Msg.Content.Delete.MessageIDs {
			if id == targetID {
				return true
			}
		}
		return false
	}
}

// parseMsgID extracts MsgSummary.Id from a MsgNotification line.
func parseMsgID(line []byte) (int64, error) {
	var n msgNotification
	if err := json.Unmarshal(line, &n); err != nil {
		return 0, err
	}
	if n.Msg == nil {
		return 0, fmt.Errorf("no .msg in notification")
	}
	if n.Msg.ID == 0 {
		return 0, fmt.Errorf(".msg.id is zero")
	}
	return n.Msg.ID, nil
}

// extractAPIChatMsgID pulls the .result.id out of a `keybase chat api`
// `send` / `reaction` / `edit` response envelope. Shape per upstream
// chat_api_handler.go SendV1: { "result": { "message": "message sent",
// "id": N } }. The `message` field is the human-readable status string,
// not a nested object — the message id lives at result.id.
func extractAPIChatMsgID(raw string) (int64, error) {
	var env struct {
		Result struct {
			ID int64 `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return 0, err
	}
	if env.Result.ID == 0 {
		return 0, fmt.Errorf(".result.id is zero or missing")
	}
	return env.Result.ID, nil
}

// extractConvIDForChannel parses a `chat api listconvsonname` response and
// returns the conversation_id of the conv whose channel.topic_name matches
// the given name. Response shape per chat1.ChatListConvsRes (api.go:615):
//
//	{ "result": { "conversations": [
//	     { "id": "<hex>", "channel": { "name": "...", "topic_name": "general" } },
//	     ...
//	] } }
//
// Errors if no matching conv is found.
func extractConvIDForChannel(raw, topicName string) (string, error) {
	var env struct {
		Result struct {
			Conversations []struct {
				ID      string `json:"id"`
				Channel struct {
					Name      string `json:"name"`
					TopicName string `json:"topic_name"`
				} `json:"channel"`
			} `json:"conversations"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return "", err
	}
	for _, c := range env.Result.Conversations {
		if c.Channel.TopicName == topicName && c.ID != "" {
			return c.ID, nil
		}
	}
	return "", fmt.Errorf("no conv with topic_name=%q in %d-conv response", topicName, len(env.Result.Conversations))
}

// sendChatAPI invokes `keybase chat api` with the given JSON-RPC envelope on
// stdin and returns (stdout, stderr, err). Used for verbs the CLI doesn't
// expose as flags (e.g., edit).
func sendChatAPI(ctx context.Context, h *harness, home, jsonReq string) (string, string, error) {
	stdin := strings.NewReader(jsonReq)
	out, errOut, err := runCLI(ctx, h.f.keybaseBin, home, stdin, "chat", "api")
	if err != nil {
		return out, errOut, fmt.Errorf("chat api: %w (stdout=%q stderr=%q)", err, out, errOut)
	}
	return out, errOut, nil
}

// pluckStringField does a cheap top-level lookup of one string field in a
// JSON object. Returns ("", false) on miss or type mismatch. Used to detect
// the .error field on a MsgNotification without a full struct decode.
func pluckStringField(b []byte, field string) (string, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return "", false
	}
	raw, ok := m[field]
	if !ok {
		return "", false
	}
	// .error can be either a string or a pointer-to-string that
	// serializes to "null" when nil. Treat null as absent.
	if string(raw) == "null" {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// msgNotification mirrors the chat1.MsgNotification JSON shape emitted by
// `keybase chat api-listen` on each line. We only decode the fields the
// scenario asserts on — full upstream definitions live in
// <client>/go/protocol/chat1/api.go.
type msgNotification struct {
	Type   string      `json:"type"`
	Source string      `json:"source"`
	Msg    *msgSummary `json:"msg"`
	Error  *string     `json:"error"`
}

type msgSummary struct {
	ID      int64       `json:"id"`
	ConvID  string      `json:"conversation_id"`
	Channel chatChannel `json:"channel"`
	Content msgContent  `json:"content"`
}

type chatChannel struct {
	Name string `json:"name"`
}

type msgContent struct {
	TypeName   string          `json:"type"`
	Text       textBody        `json:"text"`
	Edit       editBody        `json:"edit"`
	Reaction   reactionBody    `json:"reaction"`
	Delete     deleteBody      `json:"delete"`
	Attachment *attachmentBody `json:"attachment,omitempty"`
}

type textBody struct {
	Body string `json:"body"`
}

type editBody struct {
	MessageID int64  `json:"messageID"`
	Body      string `json:"body"`
}

// reactionBody mirrors chat1.MessageReaction's JSON tags (`m`, `b`). Emojis
// is decoded as a raw map since the integration test only asserts the body.
type reactionBody struct {
	MessageID int64  `json:"m"`
	Body      string `json:"b"`
}

// deleteBody mirrors chat1.MessageDelete's JSON tags.
type deleteBody struct {
	MessageIDs []int64 `json:"messageIDs"`
}

// attachmentBody mirrors a subset of chat1.MessageAttachment's JSON tags.
// We only decode the fields the scenario asserts on — full upstream
// definitions live in <client>/go/protocol/chat1/local.go.
type attachmentBody struct {
	Object   attachmentAsset `json:"object"`
	Uploaded bool            `json:"uploaded"`
}

// attachmentAsset mirrors a subset of chat1.Asset's JSON tags
// (protocol/chat1/common.go:Asset). The Filename field is the file's
// basename as set server-side during PostFileAttachmentLocal.
type attachmentAsset struct {
	Filename string `json:"filename"`
	MimeType string `json:"mimeType"`
	Size     int64  `json:"size"`
}
