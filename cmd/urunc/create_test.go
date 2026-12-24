// Copyright (c) 2023-2026, Nubificus LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/urunc-dev/urunc/pkg/unikontainers"
)

// urunc create returns only once reexec has said that it listens on
// reexec.sock, and fails when reexec exits without saying so.
func TestAwaitReexecReady(t *testing.T) {
	t.Run("the ready message", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := w.Write([]byte(unikontainers.ReexecStarted)); err != nil {
			t.Fatal(err)
		}
		w.Close()
		if err := awaitReexecReady(r); err != nil {
			t.Fatalf("awaitReexecReady: %v", err)
		}
	})
	t.Run("reexec exits before it listens", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		w.Close()
		err = awaitReexecReady(r)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("awaitReexecReady = %v, want EOF", err)
		}
	})
	t.Run("reexec exits in the middle of the message", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := w.Write([]byte(unikontainers.ReexecStarted)[:3]); err != nil {
			t.Fatal(err)
		}
		w.Close()
		err = awaitReexecReady(r)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("awaitReexecReady = %v, want an unexpected EOF", err)
		}
	})
	t.Run("another message", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		other := strings.Repeat("x", len(unikontainers.ReexecStarted))
		if _, err := w.Write([]byte(other)); err != nil {
			t.Fatal(err)
		}
		w.Close()
		err = awaitReexecReady(r)
		if err == nil || !strings.Contains(err.Error(), "unexpected message") {
			t.Fatalf("awaitReexecReady = %v, want an unexpected message", err)
		}
	})
}
