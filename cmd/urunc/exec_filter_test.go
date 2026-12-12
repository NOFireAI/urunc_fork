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
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/NOFireAI/urunit/go/termfilter"
)

// A CSI abandoned at an ESC must not carry a clipboard query past the filter:
// the fragment is dropped and the stream resynchronises on the OSC.
func TestTerminalFilterEscapeSmuggle(t *testing.T) {
	var out bytes.Buffer
	if _, err := termfilter.NewWriter(&out).Write([]byte("\x1b[\x1b]52;c;?\x07")); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, "52") || strings.Contains(got, "\x1b") {
		t.Errorf("escape-smuggled clipboard query leaked: %q", got)
	}
}

func TestSanitizeGuestTextHonoursTheSwitch(t *testing.T) {
	const q = "a\x1b]52;c;?\x07b"
	t.Setenv(TerminalFilterEnv, "")
	if got := sanitizeGuestText(q); got != "ab" {
		t.Errorf("filter on: %q", got)
	}
	t.Setenv(TerminalFilterEnv, "off")
	if got := sanitizeGuestText(q); got != q {
		t.Errorf("filter off: %q", got)
	}
}

func TestGuestTerminalWriterLeavesAFileAlone(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if w := guestTerminalWriter(f); w != f {
		t.Errorf("a non-terminal destination was wrapped: %T", w)
	}
}
