// Copyright (c) 2023-2026, Nubificus LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestFCVsockConnectHandshake checks that hybridVsockConnect sends firecracker's
// "CONNECT <port>" line, accepts the "OK" reply, and leaves the bytes that
// follow the reply on the connection for the session to read.
func TestFCVsockConnectHandshake(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		line, _ := br.ReadString('\n')
		if line != "CONNECT 1024\n" {
			t.Errorf("firecracker got %q, want %q", line, "CONNECT 1024\n")
		}
		_, _ = io.WriteString(server, "OK 12345\n")
		// The first session bytes right after the reply must survive.
		_, _ = io.WriteString(server, "SESSION")
	}()

	if err := hybridVsockConnect(client, 1024); err != nil {
		t.Fatalf("hybridVsockConnect: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, len("SESSION"))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("reading session bytes after handshake: %v", err)
	}
	if string(buf) != "SESSION" {
		t.Fatalf("session bytes after handshake = %q, want %q (reply parser must not swallow them)", buf, "SESSION")
	}
}

// TestFCVsockConnectRefused checks that a non-OK reply is reported as an error.
func TestFCVsockConnectRefused(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(server, "ERROR Connection refused\n")
	}()

	if err := hybridVsockConnect(client, 1024); err == nil {
		t.Fatal("expected an error for a non-OK reply, got nil")
	}
}

// The agent socket's directory belongs to the container's user. A symlink
// swapped in at the socket's name must not point urunc, which runs as root,
// at a socket outside the monitor rootfs, and anything that is not a socket
// is refused.
func TestDialUnixInStaysInRoot(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sockDir := filepath.Join(root, "run", "urunc")
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const agentSock = "/run/urunc/urunc-agent.vsock"
	sock := filepath.Join(root, agentSock)
	accepted := listenCount(t, sock)

	conn, err := dialUnixIn(root, agentSock)
	if err != nil {
		t.Fatalf("dialUnixIn: %v", err)
	}
	_ = conn.Close()
	waitCount(t, accepted, 1)

	// A host socket, here in a directory of its own, as containerd's.
	host := filepath.Join(t.TempDir(), "host.sock")
	hostAccepted := listenCount(t, host)
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, sock); err != nil {
		t.Fatal(err)
	}
	if conn, err := dialUnixIn(root, agentSock); err == nil {
		_ = conn.Close()
		t.Fatal("dialUnixIn followed a symlink out of the monitor rootfs")
	}
	// The same symlink through a relative target.
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(sockDir, host)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, sock); err != nil {
		t.Fatal(err)
	}
	if conn, err := dialUnixIn(root, agentSock); err == nil {
		_ = conn.Close()
		t.Fatal("dialUnixIn followed a relative symlink out of the monitor rootfs")
	}
	time.Sleep(100 * time.Millisecond)
	if n := hostAccepted.Load(); n != 0 {
		t.Fatalf("the host socket got %d connections", n)
	}

	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dialUnixIn(root, agentSock); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("dialUnixIn on a regular file: %v, want a \"not a socket\" error", err)
	}
}

// listenCount listens on the unix socket sock and counts the connections it
// accepts.
func listenCount(t *testing.T, sock string) *atomic.Int32 {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = conn.Close()
		}
	}()
	return &n
}

func waitCount(t *testing.T, n *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for n.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("got %d connections, want %d", n.Load(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
