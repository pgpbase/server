// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"log"
	"net/http"
)

// handlerFunc is the emulator-internal handler signature. Receives the parsed
// endpoint name (e.g. "getsalt") with the leading prefix and ".json" stripped,
// and writes the envelope-wrapped response. Carries every backing store the
// emulator owns — handlers just ignore what they don't need.
type handlerFunc func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, teams *TeamStore, kex *KexStore, merkle *MerkleSigner, sigchain *SigchainStore)

// handlers is the route table from endpoint name → handler. The auth subset
// (8 endpoints), team subset (8 endpoints), and kex2 subset (2 endpoints)
// are implemented; everything else returns a "not implemented" envelope.
var handlers = map[string]handlerFunc{
	"getsalt":                  adaptAuth(handleGetSalt),
	"login":                    adaptAuth(handleLogin),
	"signup":                   adaptAuth(handleSignup),
	"account/recover_username": adaptAuth(handleRecoverUsername),
	"account/reset_password":   adaptAuth(handleResetPassword),
	"user/user_search":         adaptAuth(handleUserSearch),
	"profile-edit-full-name":   adaptAuth(handleProfileEditFullName),
	"profile-edit-bio":         adaptAuth(handleProfileEditBio),
	"profile-edit-location":    adaptAuth(handleProfileEditLocation),
	"profile-edit-avatar":      adaptAuth(handleProfileEditAvatar),
	"new_session":              adaptAuth(handleNewSession),
	"me":                       adaptAuth(handleMe),
	"user/lookup":              adaptAuth(handleUserLookup),
	"user/names":               adaptAuth(handleUserNames),
	"sig/multi":                adaptSig(handleSigMulti),
	"sig/get":                  adaptSig(handleSigGet),
	"sig/next_seqno":           adaptSig(handleSigNextSeqno),
	"check_pwh":                adaptAuth(handleCheckPwh),
	"merkle/path":              adaptMerkleUsers(handleMerklePath),
	"merkle/root":              adaptMerkle(handleMerkleRoot),
	"key/multi":                adaptSig(handleKeyMulti),

	"team/exists":                   adaptTeam(handleTeamExists),
	"team/storage":                  adaptTeam(handleTeamStorage),
	"team/storage/list":             adaptTeam(handleTeamStorageList),
	"team/blocks":                   adaptTeam(handleTeamBlocks),
	"team/mentiondesc":              adaptTeam(handleTeamMentiondesc),
	"team/page_info":                adaptTeam(handleTeamPageInfo),
	"team/key_pseudonym":            adaptTeam(handleTeamKeyPseudonym),
	"team/get_invite_details":       adaptTeam(handleTeamGetInviteDetails),
	"team/reject_invite_acceptance": adaptTeam(handleTeamRejectInviteAcceptance),
	"team/for_user":                 adaptSig(handleTeamForUser),
	"team/teammates_for_user":       adaptSig(handleTeamTeammatesForUser),
	"team/request_access":           adaptTeam(handleTeamRequestAccess),
	"team/access_requests":          adaptTeam(handleTeamAccessRequests),
	"team/laar":                     adaptTeam(handleTeamLaar),
	"team/my_access_requests":       adaptTeam(handleTeamMyAccessRequests),
	"team/deny_access":              adaptTeam(handleTeamDenyAccess),
	"team/disable_tars":             adaptTeam(handleTeamDisableTARS),
	"team/token":                    adaptTeam(handleTeamToken),

	"downgrade/team":   adaptAuthMerkle(handleDowngradeTeam),
	"downgrade/cancel": adaptAuth(handleDowngradeCancel),

	"stellar/shouldcreate":              adaptAuth(handleStellarShouldCreate),
	"stellar/disclaimer":                adaptAuth(handleStellarDisclaimer),
	"stellar/config":                    adaptAuth(handleStellarConfig),
	"stellar/details":                   adaptAuth(handleStellarDetails),
	"stellar/balances":                  adaptAuth(handleStellarBalances),
	"stellar/all_details_plus_payments": adaptAuth(handleStellarAllDetailsPlusPayments),
	"stellar/recentpayments":            adaptAuth(handleStellarRecentPayments),
	"stellar/pendingpayments":           adaptAuth(handleStellarPendingPayments),
	"stellar/lookup":                    adaptAuth(handleStellarLookup),
	"stellar/ticker":                    adaptAuth(handleStellarTicker),

	"kex2/send":    handleKex2Send,
	"kex2/receive": handleKex2Receive,

	// Corpus-derived stubs (corpus-only endpoints + shape additions). See
	// misc_handlers.go for shapes/justification.
	"user/user_ek":                    adaptMisc(dispatchUserUserEK),
	"user/user_ek_box":                adaptMisc(handleUserUserEKBox),
	"user/get_user_ek_batch":          adaptMisc(handleUserGetUserEKBatch),
	"user/device_ek":                  adaptMisc(handleUserDeviceEK),
	"user/device_eks":                 adaptMisc(handleUserDeviceEKs),
	"team/team_ek":                    adaptTeam(dispatchTeamTeamEK),
	"team/team_ek_box":                adaptTeam(handleTeamTeamEKBox),
	"team/member_eks":                 adaptTeam(handleTeamMemberEKs),
	"device/update":                   adaptMisc(handleDeviceUpdate),
	"follow":                          adaptSigchain(handleFollow),
	"sig/post":                        adaptSigchain(handleSigPost),
	"key/add":                         adaptSigchain(handleKeyAdd),
	"image/upload_user_avatar":        adaptAuth(handleImageUploadUserAvatar),
	"image/user_avatar":               adaptAuth(handleImageUserAvatar),
	"image/upload_team_avatar":        adaptAuth(handleImageUploadTeamAvatar),
	"image/team_avatar":               adaptAuth(handleImageTeamAvatar),
	"account/billing_update":          adaptAuth(handleAccountBillingUpdate),
	"admin/verify":                    adaptAuth(handleAdminVerify),
	"account/subscribe":               adaptAuth(handleAccountSubscribe),
	"account/subscriptions":           adaptAuth(handleAccountSubscriptions),
	"key/fetch_private":               adaptMisc(handleKeyFetchPrivate),
	"key/fetch_private_pgp":           adaptMisc(handleKeyFetchPrivatePGP),
	"key/delete_private":              adaptMisc(handleKeyDeletePrivate),
	"key/delete_public":               adaptMisc(handleKeyDeletePublic),
	"msg/post":                        adaptMisc(handleMsgPost),
	"key/fetch_per_user_key_secrets":  adaptMisc(handleKeyFetchPerUserKeySecrets),
	"merkle/first_root_with_skips":    adaptMerkle(handleMerkleFirstRootWithSkips),
	"passphrase/recover":              adaptMisc(handlePassphraseRecover),
	"kbfs/favorite/list":              adaptMisc(handleKBFSFavoriteList),
	"kbfs/favorite/add":               adaptMisc(handleKBFSFavoriteAdd),
	"home":                            adaptMisc(handleHome),
	"home/visit":                      adaptMisc(handleHomeVisit),
	"home/todo/skip":                  adaptMisc(handleHomeTodoSkip),
	"home/poll":                       adaptMisc(handleHomePoll),
	"user/private":                    adaptMisc(handleUserPrivate),
	"user/phone_numbers":              adaptMisc(handleUserPhoneNumbers),
	"teamsearch/search":               adaptMisc(handleTeamSearchSearch),
	"teamsearch/refresh":              adaptMisc(handleTeamSearchRefresh),
	"logdump/send":                    adaptMisc(handleLogdumpSend),
	"device/clone_detection_token":    adaptMisc(handleDeviceCloneDetectionToken),
	"featured_bots/search":            adaptMisc(handleFeaturedBotsSearch),
	"featured_bots/featured":          adaptMisc(handleFeaturedBotsFeatured),
	"wot/get":                         adaptMisc(handleWotGet),
	"ping":                            adaptMisc(handlePing),
	"user/get_blocks":                 adaptMisc(handleUserGetBlocks),
	"teambot/key":                     adaptMisc(handleTeambotKey),
	"account/contact_settings":        adaptMisc(handleAccountContactSettings),
	"kbfs/upgrade":                    adaptMisc(handleKBFSUpgrade),
	"invite_friends/num_invites":      adaptMisc(handleInviteFriendsNumInvites),
	"team/member_showcase":            adaptMisc(handleTeamMemberShowcase),
	"team/team_showcase":              adaptTeam(handleTeamTeamShowcase),
	"user/card":                       adaptMisc(handleUserCard),
	"user/list_followers_for_display": adaptMisc(handleUserListFollowersForDisplay),
	"user/list_following_for_display": adaptMisc(handleUserListFollowingForDisplay),
	"sesscheck":                       adaptMisc(handleSessCheck),
	"team/implicit":                   adaptSig(handleTeamImplicit),
	"team/conflict_info":              adaptMisc(handleTeamConflictInfo),
	"user/has_random_pw":              adaptMisc(handleUserHasRandomPW),
	"team/get":                        adaptSigchain(handleTeamGet),
	"user/features":                   adaptMisc(handleUserFeatures),

	// Auxiliary endpoints daemon hits at startup or during common
	// flows. Implementations live in auxiliary_handlers.go.
	"merkle/first_root_with_hidden":  adaptMerkle(handleMerkleFirstRootWithHidden),
	"device/check_name":              adaptAuth(handleDeviceCheckName),
	"account/lockdown":               adaptAuth(handleAccountLockdown),
	"kbfs/pseudonym/put":             adaptAuth(handleKbfsPseudonymPut),
	"kbfs/pseudonym/get":             adaptAuth(handleKbfsPseudonymGet),
	"bot/token/list":                 adaptAuth(handleBotTokenList),
	"bot/token/create":               adaptAuth(handleBotTokenCreate),
	"bot/token/delete":               adaptAuth(handleBotTokenDelete),
	"contacts/lookup":                adaptAuth(handleContactsLookup),
	"contacts/resolved":              adaptAuth(handleContactsResolved),
	"stellar/acctbundle":             adaptAuth(handleStellarAcctBundle),
	"stellar/accountseqno":           adaptAuth(handleStellarAccountSeqno),
	"teambot/box":                    adaptAuth(handleTeambotBox),
	"teambot/key_needed":             adaptAuth(handleTeambotKeyNeeded),
	"device/for_users":               adaptAuth(handleDeviceForUsers),
	"device/error":                   adaptAuth(handleDeviceError),
	"key/basics":                     adaptAuth(handleKeyBasics),
	"key/owner/device":               adaptAuth(handleKeyOwnerDevice),
	"email/add":                      adaptAuth(handleEmailAdd),
	"email/delete":                   adaptAuth(handleEmailDelete),
	"email/set-primary":              adaptAuth(handleEmailSetPrimary),
	"email/set-visibility":           adaptAuth(handleEmailSetVisibility),
	"email/send-verify":              adaptAuth(handleEmailSendVerify),
	"passphrase/sign":                adaptAuth(handlePassphraseSign),
	"passphrase/replace":             adaptAuth(handlePassphraseReplace),
	"key/revoke":                     adaptAuth(handleKeyRevoke),
	"kbfs/bump_rekey":                adaptAuth(handleKbfsBumpRekey),
	"invitation_request":             adaptAuth(handleInvitationRequest),
	"invitation_bypass_request":      adaptAuth(handleInvitationBypassRequest),
	"invitation/check":               adaptAuth(handleInvitationCheck),
	"image/set_preference":           adaptAuth(handleImageSetPreference),
	"image/username_pic_lookups":     adaptAuth(handleImageUsernamePicLookups),
	"image/team_avatar_lookups":      adaptAuth(handleImageTeamAvatarLookups),
	"account/email_update_signed":    adaptAuth(handleAccountEmailUpdateSigned),
	"user/username_available":        adaptAuth(handleUserUsernameAvailable),
	"autoreset/enter":                adaptAuth(handleAutoresetEnter),
	"autoreset/status":               adaptAuth(handleAutoresetStatus),
	"autoreset/cancel":               adaptAuth(handleAutoresetCancel),
	"user/keys":                      adaptAuth(handleUserKeys),
	"user/block":                     adaptAuth(handleUserBlock),
	"user/set_blocks":                adaptAuth(handleUserSetBlocks),
	"user/phone_number_verify":       adaptAuth(handleUserPhoneNumberVerify),
	"user/phone_number_visibility":   adaptAuth(handleUserPhoneNumberVisibility),
	"selfcheck":                      adaptAuth(handleSelfCheck),
	"kbfs/git/team/put":              adaptAuth(handleKBFSGitTeamPut),
	"kbfs/git/team/get":              adaptAuth(handleKBFSGitTeamGet),
	"kbfs/git/team/delete":           adaptAuth(handleKBFSGitTeamDelete),
	"kbfs/git/team/settings":         adaptAuth(handleKBFSGitTeamSettings),
	"downgrade/key":                  adaptAuthMerkle(handleDowngradeKey),
	"downgrade/sig":                  adaptAuthMerkle(handleDowngradeSig),
	"account/location_suggest":       adaptAuth(handleAccountLocationSuggest),
	"invite_friends/invite":          adaptAuth(handleInviteFriendsInvite),
	"report/conversation":            adaptAuth(handleReportConversation),
	"key/special":                    adaptAuth(handleKeySpecial),
	"remotes/check":                  adaptAuth(handleRemotesCheck),
	"pubsub/poll":                    adaptAuth(handlePubsubPoll),
	"device/update_lks_client_half":  adaptAuth(handleDeviceUpdateLksClientHalf),
	"profile-edit":                   adaptAuth(handleProfileEdit),
	"sig/posted":                     adaptAuth(handleSigPosted),
	"sig/hints":                      adaptAuth(handleSigHints),
	"send-reset-pw":                  adaptAuth(handleSendResetPw),
	"send_invitation":                adaptAuth(handleSendInvitation),
	"stellar/network_options":        adaptAuth(handleStellarNetworkOptions),
	"stellar/timebounds":             adaptAuth(handleStellarTimebounds),
	"stellar/paymentdetail":          adaptAuth(handleStellarPaymentDetail),
	"stellar/requestdetails":         adaptAuth(handleStellarRequestDetails),
	"stellar/cancelrequest":          adaptAuth(handleStellarCancelRequest),
	"stellar/markasread":             adaptAuth(handleStellarMarkAsRead),
	"stellar/accountcurrency":        adaptAuth(handleStellarAccountCurrency),
	"stellar/inflation_destinations": adaptAuth(handleStellarInflationDestinations),
	"stellar/details_plus_payments":  adaptAuth(handleStellarDetailsPlusPayments),
	"stellar/fuzzy_asset_search":     adaptAuth(handleStellarFuzzyAssetSearch),
	"stellar/list_popular_assets":    adaptAuth(handleStellarListPopularAssets),
	"stellar/setinflation":           adaptAuth(handleStellarSetInflation),
	"stellar/change_trustline":       adaptAuth(handleStellarChangeTrustline),
	"stellar/postanytransaction":     adaptAuth(handleStellarPostAnyTransaction),
	"stellar/findpaymentpath":        adaptAuth(handleStellarFindPaymentPath),
	"stellar/submitrequest":          adaptAuth(handleStellarSubmitRequest),
	"stellar/acquireautoclaimlock":   adaptAuth(handleStellarAcquireAutoClaimLock),
	"stellar/releaseautoclaimlock":   adaptAuth(handleStellarReleaseAutoClaimLock),
	"stellar/nextautoclaim":          adaptAuth(handleStellarNextAutoClaim),
	"stellar/submitpayment":          adaptAuth(handleStellarSubmitPayment),
	"stellar/submitrelaypayment":     adaptAuth(handleStellarSubmitRelayPayment),
	"stellar/submitpathpayment":      adaptAuth(handleStellarSubmitPathPayment),
	"stellar/submitmultipayment":     adaptAuth(handleStellarSubmitMultiPayment),
	"stellar/submitrelayclaim":       adaptAuth(handleStellarSubmitRelayClaim),
	"stellar/airdrop/register":       adaptAuth(handleStellarAirdropRegister),
	"stellar/airdrop/status_check":   adaptAuth(handleStellarAirdropStatusCheck),
	"stellar/airdrop/details":        adaptAuth(handleStellarAirdropDetails),
	"sig/post_auth":                  adaptAuth(handleSigPostAuth),
	"sig/get_high":                   adaptSig(handleSigGet),
	"sig/revoke":                     adaptAuth(handleSigRevoke),
	"kbfs/problem_sets":              adaptAuth(handleKBFSProblemSets),
	"kbfs/unkeyed_tlfs_from_pair":    adaptAuth(handleKBFSUnkeyedTLFsFromPair),

	// Account reset/delete. Endpoint names are built dynamically by
	// libkb.resetOrDeleteAccount ("nuke" = reset, "delete" = delete), so they
	// were absent from the literal Endpoint: grep and previously hit the 404
	// fallback. See account_lifecycle_handlers.go.
	"nuke":   adaptAuth(handleAccountNuke),
	"delete": adaptAuth(handleAccountDelete),
}

// adaptAuth wraps an auth-only handler (no team or kex store) so it satisfies
// handlerFunc.
func adaptAuth(f func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, _ *TeamStore, _ *KexStore, _ *MerkleSigner, _ *SigchainStore) {
		f(w, r, s, sessions)
	}
}

// adaptTeam wraps a team handler (no kex store) so it satisfies handlerFunc.
func adaptTeam(f func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, teams *TeamStore)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, teams *TeamStore, _ *KexStore, _ *MerkleSigner, _ *SigchainStore) {
		f(w, r, s, sessions, teams)
	}
}

// adaptMerkle wraps a handler that only needs the MerkleSigner.
func adaptMerkle(f func(w http.ResponseWriter, r *http.Request, merkle *MerkleSigner)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, _ *UserStore, _ *Sessions, _ *TeamStore, _ *KexStore, merkle *MerkleSigner, _ *SigchainStore) {
		f(w, r, merkle)
	}
}

// adaptAuthMerkle wraps a handler that needs auth (UserStore + Sessions for
// identifyCaller) plus the MerkleSigner (for lease seqno + hash_meta). Used
// by /downgrade/team where the response includes a freshly minted lease
// pinned to the current merkle seqno.
func adaptAuthMerkle(f func(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, merkle *MerkleSigner)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, _ *TeamStore, _ *KexStore, merkle *MerkleSigner, _ *SigchainStore) {
		f(w, r, s, sessions, merkle)
	}
}

// adaptMerkleUsers wraps a handler that needs both the MerkleSigner and the
// UserStore (used by handleMerklePath to look up usernames + emit the leaf).
func adaptMerkleUsers(f func(w http.ResponseWriter, r *http.Request, store *UserStore, merkle *MerkleSigner)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, _ *Sessions, _ *TeamStore, _ *KexStore, merkle *MerkleSigner, _ *SigchainStore) {
		f(w, r, s, merkle)
	}
}

// adaptSig wraps a sigchain-store handler (also gets UserStore for
// signing_kid → uid lookups).
func adaptSig(f func(w http.ResponseWriter, r *http.Request, users *UserStore, sessions *Sessions, sigchain *SigchainStore)) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, s *UserStore, sessions *Sessions, _ *TeamStore, _ *KexStore, _ *MerkleSigner, sigchain *SigchainStore) {
		f(w, r, s, sessions, sigchain)
	}
}

// handleGetSalt implements the `getsalt` endpoint described in
// upstream go/libkb/login_session.go (LoginSession.Load and LookupSaltForUID).
//
// Request (query string):
//
//	email_or_username = <string>   OR   uid = <hex>
//	pdpka_login       = <bool>     (set when called from the passphrase login flow)
//
// Response body fields (alongside top-level `status`):
//
//	salt          = <hex string, 32 chars>
//	login_session = <base64-encoded random challenge>  (only when looking up by username)
func handleGetSalt(w http.ResponseWriter, r *http.Request, store *UserStore, sessions *Sessions) {
	// Real keybase.io's /getsalt accepts both GET (params in the query string)
	// and POST (params form-encoded in the body). r.FormValue checks both,
	// matching that behavior. The unmodified daemon GETs; the website's
	// server-side login proxy POSTs.
	emailOrUsername := r.FormValue("email_or_username")
	uid := r.FormValue("uid")

	var (
		user *User
		ok   bool
	)
	switch {
	case emailOrUsername != "":
		user, ok = store.ByUsername(emailOrUsername)
	case uid != "":
		user, ok = store.ByUID(uid)
	default:
		writeEnvelope(w, http.StatusOK,
			statusErr(SCInputError, "INPUT_ERROR", "getsalt requires email_or_username or uid"),
			nil)
		return
	}
	if !ok || user.Deleted {
		// A deleted account (post /delete.json) is treated as non-existent here
		// so a re-login attempt can't get past the salt lookup.
		writeEnvelope(w, http.StatusOK,
			statusErr(SCNotFound, "NOT_FOUND", "no such user"),
			nil)
		return
	}

	body := map[string]interface{}{
		"salt":       user.SaltHex(),
		"csrf_token": randomHex(16),
	}
	if emailOrUsername != "" {
		// Issue a TRACKED login_session so a subsequent PDPKA login can prove its
		// signature is over a challenge this server actually minted.
		sess, err := sessions.IssueLoginSession()
		if err != nil {
			writeEnvelope(w, http.StatusOK,
				statusErr(SCGeneric, "GENERIC", "could not mint login session"),
				nil)
			return
		}
		body["login_session"] = sess
		body["pwh_version"] = 3
	}
	writeEnvelope(w, http.StatusOK, statusOK(), body)
	log.Printf("getsalt: served %s (uid=%s)", user.Username, user.UID)
}
