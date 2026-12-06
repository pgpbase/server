// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"encoding/json"
	"net/http"
)

// AppStatus mirrors libkb.AppStatus. It is the top-level "status" field of
// every Keybase API response.
type AppStatus struct {
	Code   int               `json:"code"`
	Name   string            `json:"name"`
	Desc   string            `json:"desc,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Status codes used by libkb (see go/libkb/status_codes.go in upstream).
// Only the handful needed by the emulator are listed.
const (
	SCOk                        = 0
	SCBadSession                = 33
	SCLoginRequired             = 201
	SCBadLoginUserNotFound      = 203
	SCBadLoginPassword          = 204
	SCGeneric                   = 218
	SCInputError                = 219
	SCBadSignupUsernameTaken    = 701
	SCBadSignupUsernameReserved = 710
	SCEmailTaken                = 713
	SCEmailCannotDeletePrimary  = 716
	SCEmailUnknown              = 717
	SCTeamNotFound              = 2614
	SCTeamInviteBadToken        = 2646
	SCTeamStorageWrongRevision  = 2760
	SCTeamStorageBadGeneration  = 2761
	SCTeamStorageNotFound       = 2762
	SCNotFound                  = 901
	SCKeyBadSig                 = 918
	SCSigWrongKey               = 1008
	SCSigOldSeqno               = 1010
	SCSigBadTotalOrder          = 1022
	SCTeamWritePermDenied       = 2625
	SCTeamBadGeneration         = 2634
	SCTeamNeedOwner             = 2674
)

// statusOK is the canonical success envelope status field.
func statusOK() AppStatus {
	return AppStatus{Code: SCOk, Name: "OK"}
}

// statusErr builds an error envelope status field.
func statusErr(code int, name, desc string) AppStatus {
	return AppStatus{Code: code, Name: name, Desc: desc}
}

// writeEnvelope marshals a response with the Keybase envelope shape:
// `{status: {...}, ...extra fields at the top level}`. Body fields are
// merged into the top-level object via a map; this matches how the upstream
// client reads responses via `jw.AtKey(...)` directly on the parsed JSON.
func writeEnvelope(w http.ResponseWriter, httpStatus int, status AppStatus, body map[string]interface{}) {
	out := make(map[string]interface{}, len(body)+1)
	for k, v := range body {
		out[k] = v
	}
	out["status"] = status
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(out)
}

// writeNotImplemented emits a generic error envelope for endpoints that
// exist in the route table but have no real handler yet.
func writeNotImplemented(w http.ResponseWriter, endpoint string) {
	writeEnvelope(w, http.StatusOK,
		statusErr(SCGeneric, "GENERIC", "endpoint "+endpoint+" is not implemented by this emulator"),
		nil)
}
