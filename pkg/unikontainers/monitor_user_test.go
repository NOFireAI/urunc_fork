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

package unikontainers

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMonitorUser(t *testing.T) {
	t.Parallel()

	user := specs.User{UID: 500, GID: 501, AdditionalGids: []uint32{502}}
	// Its own group alone: an empty list would keep the groups of the user who
	// started containerd, such as docker.
	nsUser := specs.User{AdditionalGids: []uint32{0}}
	tests := []struct {
		name     string
		rootless bool
		user     specs.User
		rootfs   string
		want     specs.User
	}{
		{name: "rootful", user: user, rootfs: rootfsOverlayBlock, want: user},
		{name: "rootless", rootless: true, user: user, rootfs: rootfsOverlayBlock, want: nsUser},
		{name: "rootless virtiofs", rootless: true, user: user, rootfs: "virtiofs", want: nsUser},
		{name: "rootless 9pfs serves files as the container user", rootless: true, user: user, rootfs: "9pfs", want: user},
		{name: "a root container keeps its groups", rootless: true, user: specs.User{AdditionalGids: []uint32{10}},
			rootfs: rootfsOverlayBlock, want: specs.User{AdditionalGids: []uint32{10}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, monitorUser(tt.user, tt.rootfs, tt.rootless))
		})
	}
}

// A spec that does not say that the monitor runs as root, such as one of an
// older urunc, keeps it on the container's user.
func TestMonitorSpecMonitorUser(t *testing.T) {
	t.Parallel()
	user := specs.User{UID: 500, GID: 500}
	assert.Equal(t, user, monitorSpec{User: user}.monitorUser())
	assert.Equal(t, rootlessMonitorUser(), monitorSpec{User: user, MonitorAsRoot: true}.monitorUser())
}

const monitorUserHelperEnv = "URUNC_TEST_MONITOR_USER_HELPER"

// TestMonitorUserHelper is no test: runInRootlessNamespace runs it in a user
// namespace. It stands in for "urunc create" writing the monitor spec in the
// mode "spec", and for urunc up to the monitor's execve in the others.
func TestMonitorUserHelper(t *testing.T) {
	mode := os.Getenv(monitorUserHelperEnv)
	if mode == "" {
		t.Skip("run by runInRootlessNamespace")
	}
	if mode == "spec" {
		monRootfs := t.TempDir()
		u, rootfsParams := newSpecUnikontainer(t, monRootfs)
		require.NoError(t, u.writeMonitorSpec(rootfsParams, monitorResources{}))
		ms := readMonitorSpecFile(t, monRootfs)
		require.True(t, ms.MonitorAsRoot)
		require.Equal(t, u.Spec.Process.User, ms.User)

		u.Spec.Process.User = specs.User{}
		require.NoError(t, u.writeMonitorSpec(rootfsParams, monitorResources{}))
		require.False(t, readMonitorSpecFile(t, monRootfs).MonitorAsRoot)
		return
	}
	runtime.LockOSThread()
	container := specs.User{UID: 500, GID: 500}
	if mode == "root" {
		container = specs.User{}
	}
	monUser := monitorUser(container, rootfsOverlayBlock, rootlessNS())
	require.Zero(t, monUser.UID)
	// The kernel allows no setgroups in a namespace made without newgidmap.
	monUser.AdditionalGids = nil
	require.NoError(t, setupMonitorUser(monUser, container))
	require.NoError(t, syscall.Exec("/bin/cat", []string{"cat", "/proc/self/status"}, nil))
}

// runInRootlessNamespace runs TestMonitorUserHelper in the given mode, as the
// root of a user namespace that maps it onto the unprivileged user running the
// test, and returns its output.
func runInRootlessNamespace(t *testing.T, mode string) string {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("needs an unprivileged user, whom the namespace maps to root")
	}
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestMonitorUserHelper$") //nolint:gosec // G204: the test binary
	cmd.Env = append(os.Environ(), monitorUserHelperEnv+"="+mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		t.Skipf("no unprivileged user namespaces here: %v", err)
	}
	require.NoError(t, err, "%s", out)
	return string(out)
}

// The spec "urunc create" writes tells the monitor process, which libcontainer
// starts, that it runs as root in place of the container's user.
func TestWriteMonitorSpecRootless(t *testing.T) {
	t.Parallel()
	assert.Contains(t, runInRootlessNamespace(t, "spec"), "--- PASS: TestMonitorUserHelper")
}

// The execve of the monitor as uid 0 of a rootless namespace must not give it
// back the capabilities setupMonitorUser dropped.
func TestMonitorAsRootHasNoCapabilities(t *testing.T) {
	t.Parallel()

	status := func(mode string) map[string]string {
		out := runInRootlessNamespace(t, mode)
		fields := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		return fields
	}

	got := status("non-root")
	assert.Equal(t, "0\t0\t0\t0", got["Uid"])
	assert.Equal(t, "1", got["NoNewPrivs"])
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		assert.Equal(t, "0000000000000000", got[set], set)
	}

	// The monitor of a root container keeps what it had.
	got = status("root")
	assert.Equal(t, "0", got["NoNewPrivs"])
	assert.NotEqual(t, "0000000000000000", got["CapEff"])
}

// The disk of a sandbox made when the monitor still ran as the container user
// belongs to that user. The monitor that runs as another one gets it, with
// what the guest wrote.
func TestEnsureUpperImageHandsOverAsRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to give files away")
	}
	t.Parallel()
	snap := t.TempDir()
	disk := filepath.Join(snap, overlayBlockUpperName)
	require.NoError(t, os.WriteFile(disk, []byte("kept"), 0o600))
	require.NoError(t, os.Chown(disk, 500, 500))

	got, err := ensureUpperImage("/no/mke2fs", snap, 0, 0)
	require.NoError(t, err)
	assert.Equal(t, disk, got)
	info, err := os.Stat(disk)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, [2]uint32{0, 0}, [2]uint32{st.Uid, st.Gid})
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	data, err := os.ReadFile(disk)
	require.NoError(t, err)
	assert.Equal(t, "kept", string(data))
}
