// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import "errors"

var (
	errConvNotFound = errors.New("conversation not found")
	// errNotAuthenticated: the call needs a connection that has
	// authenticated (chat.1.remote.syncAll or
	// gregor.1.auth.authenticateSessionToken) and this one hasn't.
	errNotAuthenticated = errors.New("connection not authenticated")
	// errWrongUID: the call names a uid other than the connection's.
	errWrongUID = errors.New("uid does not match the authenticated connection")
	// errNotMember: the caller is not a member of the team or TLF named.
	errNotMember = errors.New("not a member")
)
