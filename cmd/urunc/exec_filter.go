// Copyright (c) 2023-2026, Nubificus LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"io"
	"os"

	"github.com/NOFireAI/urunit/go/termfilter"
)

// TerminalFilterEnv turns the guest-output filter off: "off", "0", "none" or
// "false".
const TerminalFilterEnv = "URUNC_TERMINAL_FILTER"

func terminalFilterDisabled() bool {
	return termfilter.Disabled(os.Getenv(TerminalFilterEnv))
}

// guestTerminalWriter wraps f in the guest-output filter when f is an
// interactive terminal and the filter is on.
func guestTerminalWriter(f *os.File) io.Writer {
	if terminalFilterDisabled() {
		return f
	}
	return termfilter.Writer(f)
}

// sanitizeGuestText makes a guest-chosen string safe to print, unless the
// filter is off.
func sanitizeGuestText(s string) string {
	if terminalFilterDisabled() {
		return s
	}
	return termfilter.Sanitize(s)
}
