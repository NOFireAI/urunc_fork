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

package hypervisors

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

const testCHBinary = "/usr/bin/cloud-hypervisor"

func TestCloudHypervisorBuildExecCmd(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		args           types.ExecArgs
		unikernel      types.Unikernel
		mustContain    []string
		mustNotContain []string
	}{
		{
			name: "configured SocketPath renders --api-socket on that path",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
				SocketPath:    "/run/urunc/ch.sock",
			},
			unikernel:   &fakeUnikernel{},
			mustContain: []string{"--api-socket path=/run/urunc/ch.sock"},
		},
		{
			name: "unset SocketPath omits --api-socket",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
				ContainerID:   "abc123",
			},
			unikernel:      &fakeUnikernel{},
			mustNotContain: []string{"--api-socket"},
		},
		{
			name: "hvc0 guest console renders a virtio console and no serial port",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       "console=hvc0 8250.nr_uarts=0 " + testCommand,
			},
			unikernel:      &fakeUnikernel{},
			mustContain:    []string{"--console tty --serial off"},
			mustNotContain: []string{"--serial tty"},
		},
		{
			name: "ttyS0 guest console keeps the serial port on the tty",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       "console=ttyS0 " + testCommand,
			},
			unikernel:      &fakeUnikernel{},
			mustContain:    []string{"--console off --serial tty"},
			mustNotContain: []string{"--console tty"},
		},
		{
			name: "hvc0 after -- is an init argument and keeps the serial port",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       "console=ttyS0 init=/bin/echo -- console=hvc0",
			},
			unikernel:      &fakeUnikernel{},
			mustContain:    []string{"--console off --serial tty"},
			mustNotContain: []string{"--console tty"},
		},
		{
			name: "no block device renders no --disk",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
			},
			unikernel:      &fakeUnikernel{},
			mustContain:    []string{"--kernel " + testKernelPath},
			mustNotContain: []string{"--disk"},
		},
		{
			name: "a block device names its image type",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
			},
			unikernel: &fakeUnikernel{
				blockCli: []types.MonitorBlockArgs{
					{ID: "rootfs", Path: "/dev/mapper/urunc-rootfs"},
				},
			},
			mustContain: []string{
				"--disk path=/dev/mapper/urunc-rootfs,id=rootfs,image_type=raw",
			},
		},
		{
			name: "a block device without an id still names its image type",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
			},
			unikernel: &fakeUnikernel{
				blockCli: []types.MonitorBlockArgs{{Path: "/tmp/rootfs.img"}},
			},
			mustContain: []string{"--disk path=/tmp/rootfs.img,image_type=raw"},
		},
		{
			name: "exact block arguments pass through untouched",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
			},
			unikernel: &fakeUnikernel{
				blockCli: []types.MonitorBlockArgs{
					{ExactArgs: []string{"--disk", "path=/tmp/custom.img,readonly=on"}},
				},
			},
			mustContain:    []string{"--disk path=/tmp/custom.img,readonly=on"},
			mustNotContain: []string{"image_type"},
		},
		{
			name: "a read-only disk and a serial reach the --disk spec",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
			},
			unikernel: &fakeUnikernel{
				blockCli: []types.MonitorBlockArgs{
					{ID: "disk0", Path: "/disks/lower.ext4", Serial: "disk0", ReadOnly: true},
					{ID: "disk1", Path: "/disks/upper.ext4", Serial: "disk1"},
				},
			},
			mustContain: []string{
				"--disk path=/disks/lower.ext4,id=disk0,readonly=on,serial=disk0,image_type=raw",
				"--disk path=/disks/upper.ext4,id=disk1,serial=disk1,image_type=raw",
			},
		},
		{
			name: "virtio-fs exports share the guest memory and get one --fs each",
			args: types.ExecArgs{
				UnikernelPath: testKernelPath,
				Command:       testCommand,
				MemSizeB:      512 * 1000 * 1000,
				VirtiofsExports: []types.VirtiofsExport{
					{Tag: "share0", Socket: "/tmp/vfs-share0.sock"},
					{Tag: "share1", Socket: "/tmp/vfs-share1.sock"},
				},
			},
			unikernel: &fakeUnikernel{},
			mustContain: []string{
				"--memory size=512M,shared=on",
				"--fs tag=share0,socket=/tmp/vfs-share0.sock",
				"--fs tag=share1,socket=/tmp/vfs-share1.sock",
			},
			mustNotContain: []string{"tag=fs0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: testCHBinary}
			out, err := ch.BuildExecCmd(tt.args, tt.unikernel)
			assert.NoError(t, err)
			assert.NotEmpty(t, out)

			assert.Equal(t, testCHBinary, out[0], "binary path must be the first element")
			joined := strings.Join(out, " ")

			for _, want := range tt.mustContain {
				assert.Contains(t, joined, want, "expected %q to be present", want)
			}
			for _, notWant := range tt.mustNotContain {
				assert.NotContains(t, joined, notWant, "expected %q to be absent", notWant)
			}
		})
	}
}

func TestCloudHypervisorBuildExecCmdRefuses(t *testing.T) {
	t.Parallel()

	ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: testCHBinary}
	_, err := ch.BuildExecCmd(types.ExecArgs{UnikernelPath: testKernelPath},
		&fakeUnikernel{blockCli: []types.MonitorBlockArgs{{Path: "/disks/a,b.img"}}})
	assert.ErrorContains(t, err, "comma")

	_, err = ch.BuildExecCmd(types.ExecArgs{
		UnikernelPath:   testKernelPath,
		VirtiofsExports: []types.VirtiofsExport{{Tag: "share0", Socket: "/tmp/s.sock,cache=always"}},
	}, &fakeUnikernel{})
	assert.Error(t, err)
}

// The monitor runs as the container's user, and setting a tap's MTU needs
// CAP_NET_ADMIN, which that user does not have for an image that runs as
// anyone but root. urunc sets the MTU itself while it still can, so asking
// Cloud Hypervisor to set it again fails the boot for every non-root image
// and gains nothing when it works.
func TestCloudHypervisorNetLeavesTheTapMTUAlone(t *testing.T) {
	ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: "/usr/bin/cloud-hypervisor"}
	argv, err := ch.BuildExecCmd(types.ExecArgs{
		UnikernelPath: "/rootfs/unikernel.bin",
		Command:       "init=/bin/sh",
		Net:           types.NetDevParams{TapDev: "tap0", MAC: "52:54:00:12:34:56", MTU: 1500},
	}, &fakeUnikernel{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "tap=tap0") || !strings.Contains(joined, "mac=52:54:00:12:34:56") {
		t.Errorf("expected the tap and mac in:\n%s", joined)
	}
	if strings.Contains(joined, "mtu=") {
		t.Errorf("mtu= makes Cloud Hypervisor call SIOCSIFMTU, which a non-root monitor "+
			"cannot do:\n%s", joined)
	}
}

// The monitor binds this socket itself, after urunc has dropped it to the
// container image's user. The rootfs root belongs to root, so a socket there
// cannot be created by an image whose user is anyone else.
func TestCloudHypervisorAgentSocketIsNotAtTheRootfsRoot(t *testing.T) {
	if filepath.Dir(constants.AgentVsockUDSPath) != constants.MonitorSockDir {
		t.Fatalf("the agent socket %s is not in %s, the directory urunc hands to "+
			"the monitor's user", constants.AgentVsockUDSPath, constants.MonitorSockDir)
	}
	ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: "/usr/bin/cloud-hypervisor"}
	argv, err := ch.BuildExecCmd(types.ExecArgs{
		UnikernelPath: "/rootfs/unikernel.bin",
		Command:       "init=/bin/sh",
		AgentVsockCID: 42,
		AgentVsockUDS: constants.AgentVsockUDSPath,
	}, &fakeUnikernel{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "socket="+constants.AgentVsockUDSPath) {
		t.Errorf("expected socket=%s in:\n%s", constants.AgentVsockUDSPath, joined)
	}
}

// serveUnixHTTP serves handler on a unix socket, the way Cloud Hypervisor
// serves its REST API, and returns the socket path.
func serveUnixHTTP(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(handler)
	require.NoError(t, srv.Listener.Close())
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return sock
}

func TestCloudHypervisorPressPowerButton(t *testing.T) {
	t.Parallel()
	ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: testCHBinary}

	t.Run("presses the power button", func(t *testing.T) {
		t.Parallel()
		var method, path string
		sock := serveUnixHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			method, path = r.Method, r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, ch.pressPowerButton(sock))
		assert.Equal(t, http.MethodPut, method)
		assert.Equal(t, "/api/v1/vm.power-button", path)
	})

	t.Run("reports an API error", func(t *testing.T) {
		t.Parallel()
		sock := serveUnixHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		err := ch.pressPowerButton(sock)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "500")
	})

	t.Run("reports a missing socket", func(t *testing.T) {
		t.Parallel()
		require.Error(t, ch.pressPowerButton(filepath.Join(t.TempDir(), "none.sock")))
	})
}

func TestCloudHypervisorSignal(t *testing.T) {
	t.Parallel()
	ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: testCHBinary}

	tests := []struct {
		name       string
		signal     unix.Signal
		withSocket bool
		apiStatus  int
		wantPress  bool
		wantSignal bool // whether the monitor gets the signal
	}{
		{name: "SIGTERM presses the power button", signal: unix.SIGTERM, withSocket: true, apiStatus: http.StatusNoContent, wantPress: true},
		{name: "SIGINT presses the power button", signal: unix.SIGINT, withSocket: true, apiStatus: http.StatusNoContent, wantPress: true},
		{name: "SIGTERM falls back on an API error", signal: unix.SIGTERM, withSocket: true, apiStatus: http.StatusInternalServerError, wantPress: true, wantSignal: true},
		{name: "SIGTERM without a socket signals", signal: unix.SIGTERM, wantSignal: true},
		{name: "SIGKILL never uses the API", signal: unix.SIGKILL, withSocket: true, apiStatus: http.StatusNoContent, wantSignal: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var presses atomic.Int32
			ctrlSock := ""
			if tt.withSocket {
				ctrlSock = serveUnixHTTP(t, func(w http.ResponseWriter, _ *http.Request) {
					presses.Add(1)
					w.WriteHeader(tt.apiStatus)
				})
			}
			mon := exec.Command("sleep", "60")
			require.NoError(t, mon.Start())
			t.Cleanup(func() {
				_ = mon.Process.Kill()
				_ = mon.Wait()
			})

			require.NoError(t, ch.Signal(mon.Process.Pid, tt.signal, ctrlSock))
			assert.Equal(t, tt.wantPress, presses.Load() == 1)
			if !tt.wantSignal {
				require.NoError(t, mon.Process.Signal(syscall.Signal(0)), "the monitor must keep running")
				return
			}
			var exitErr *exec.ExitError
			require.ErrorAs(t, mon.Wait(), &exitErr)
			status, ok := exitErr.Sys().(syscall.WaitStatus)
			require.True(t, ok)
			assert.Equal(t, syscall.Signal(tt.signal), status.Signal())
		})
	}
}

// fakeCloudHypervisor writes a script named name in dir that stands for a
// cloud-hypervisor printing out for --version and exiting with code.
func fakeCloudHypervisor(t *testing.T, dir, name, out string, code int) string {
	t.Helper()
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\nprintf '%s\\n' '" + out + "'\nexit " + strconv.Itoa(code) + "\n"
	require.NoError(t, os.WriteFile(path, []byte(script), 0o700)) //nolint:gosec // the fake monitor must be executable
	return path
}

// The version comes from cloud-hypervisor --version and is cached per binary.
// The test is not parallel, since a fork of another test could keep a script
// open for writing and make its exec fail with ETXTBSY.
func TestCloudHypervisorVersion(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		out  string
		code int
		want chVersion
		ok   bool
	}{
		{"cloud-hypervisor v50.0", 0, chVersion{50, 0}, true},
		{"cloud-hypervisor v52.0.0", 0, chVersion{52, 0}, true},
		{"cloud-hypervisor v54.1-12-gdeadbeef", 0, chVersion{54, 1}, true},
		{"cloud-hypervisor 51.0.0", 0, chVersion{51, 0}, true},
		{"cloud-hypervisor", 0, chVersion{}, false},
		{"cloud-hypervisor v52.0.0", 1, chVersion{}, false},
	}
	for i, tc := range cases {
		path := fakeCloudHypervisor(t, dir, "ch"+strconv.Itoa(i), tc.out, tc.code)
		got, ok := cloudHypervisorVersion(path)
		assert.Equal(t, tc.ok, ok, tc.out)
		assert.Equal(t, tc.want, got, tc.out)
	}
	_, ok := cloudHypervisorVersion(filepath.Join(dir, "missing"))
	assert.False(t, ok)

	// The answer is cached: the binary is not run again.
	path := filepath.Join(dir, "ch0")
	require.NoError(t, os.Chmod(path, 0o600))
	got, ok := cloudHypervisorVersion(path)
	assert.True(t, ok)
	assert.Equal(t, chVersion{50, 0}, got)
}

// A cloud-hypervisor older than v51.0 rejects image_type, so its disks go
// without it, and one that has it gets it on every disk. One whose version is
// unknown gets it too, and refuses the disk if it is older. A disk that the
// guest writes and that outlives the boot needs the type, so only a
// cloud-hypervisor older than v51.0 fails CheckRawDiskType.
func TestCloudHypervisorImageTypeByVersion(t *testing.T) {
	dir := t.TempDir()
	disks := &fakeUnikernel{blockCli: []types.MonitorBlockArgs{
		{ID: "disk0", Path: "/disks/lower.ext4", ReadOnly: true},
		{ID: "disk1", Path: "/disks/upper.ext4"},
	}}
	cases := []struct {
		name, binary string
		imageType    bool
		refused      bool
	}{
		{"v50.0", fakeCloudHypervisor(t, dir, "v50", "cloud-hypervisor v50.0", 0), false, true},
		{"v51.0", fakeCloudHypervisor(t, dir, "v51", "cloud-hypervisor v51.0.0", 0), true, false},
		{"v54.0", fakeCloudHypervisor(t, dir, "v54", "cloud-hypervisor v54.0", 0), true, false},
		{"unknown", filepath.Join(dir, "missing"), true, false},
	}
	for _, tc := range cases {
		ch := &CloudHypervisor{binary: CloudHypervisorBinary, binaryPath: tc.binary}
		out, err := ch.BuildExecCmd(types.ExecArgs{UnikernelPath: testKernelPath, Command: testCommand}, disks)
		require.NoError(t, err, tc.name)
		joined := strings.Join(out, " ")
		if tc.imageType {
			assert.Contains(t, joined, "--disk path=/disks/lower.ext4,id=disk0,readonly=on,image_type=raw", tc.name)
			assert.Contains(t, joined, "--disk path=/disks/upper.ext4,id=disk1,image_type=raw", tc.name)
		} else {
			assert.Contains(t, joined, "--disk path=/disks/lower.ext4,id=disk0,readonly=on", tc.name)
			assert.Contains(t, joined, "--disk path=/disks/upper.ext4,id=disk1", tc.name)
			assert.NotContains(t, joined, "image_type", tc.name)
		}

		err = CheckRawDiskType(ch)
		if tc.refused {
			assert.ErrorContains(t, err, "needs v51.0 or newer", tc.name)
			assert.ErrorContains(t, err, "is v50.0", tc.name)
		} else {
			assert.NoError(t, err, tc.name)
		}
	}
	assert.NoError(t, CheckRawDiskType(&Qemu{binaryPath: filepath.Join(dir, "v50")}))
}
