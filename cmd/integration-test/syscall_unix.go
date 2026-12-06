// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"syscall"
)

// procAttr returns SysProcAttr that detaches the child into a new process
// group. That way SIGINT to the test (or harness ctx-cancel) doesn't also
// SIGINT the children — we manage their lifetime explicitly via SIGTERM.
func procAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
