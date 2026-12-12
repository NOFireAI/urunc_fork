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
	"path/filepath"
	"runtime"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
	"github.com/urunc-dev/urunc/pkg/network"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// containerInNetns returns a stopped container that joins the network
// namespace at nsPath, recorded as the owner of its tap when owner is set.
func containerInNetns(t *testing.T, nsPath string, owner bool) *Unikontainer {
	t.Helper()
	u := unikontainerWithoutMonitor(t, -1)
	u.Spec.Linux.Namespaces = []specs.LinuxNamespace{
		{Type: specs.NetworkNamespace, Path: nsPath},
	}
	if owner {
		require.NoError(t, markNetOwner(u.BaseDir))
	}
	return u
}

// Only the container that made the tap joins the namespace to remove it. A
// file that is not a namespace makes the join, and so the delete, fail.
func TestDeleteJoinsNetnsOnlyForTheOwner(t *testing.T) {
	nsPath := filepath.Join(t.TempDir(), "not-a-netns")
	require.NoError(t, os.WriteFile(nsPath, nil, 0o600))

	require.NoError(t, containerInNetns(t, nsPath, false).Delete(false))
	require.ErrorContains(t, containerInNetns(t, nsPath, true).Delete(false), "namespace")
}

// A container that booted without a network shares the pod's namespace with
// the guest that has it. Deleting it must leave that guest's tap, and so must
// deleting the tap's former owner while another guest holds the namespace.
// The owner's delete removes the tap once nothing holds the namespace.
func TestDeleteRemovesTapOnlyForItsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create network namespaces and tap devices")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("needs /dev/net/tun")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	require.NoError(t, err)
	defer orig.Close()
	ns, err := netns.New()
	require.NoError(t, err)
	defer func() {
		require.NoError(t, netns.Set(orig))
		ns.Close()
	}()
	// The thread is locked, so this is the namespace made above.
	nsPath := "/proc/thread-self/ns/net"

	tap := &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: "tap0_urunc"},
		Mode:      netlink.TUNTAP_MODE_TAP,
		Queues:    1,
		Flags:     netlink.TUNTAP_ONE_QUEUE | netlink.TUNTAP_VNET_HDR,
	}
	require.NoError(t, netlink.LinkAdd(tap))
	for _, f := range tap.Fds {
		require.NoError(t, f.Close())
	}
	tapExists := func() bool {
		_, err := netlink.LinkByName("tap0_urunc")
		return err == nil
	}
	require.True(t, tapExists())

	require.NoError(t, containerInNetns(t, nsPath, false).Delete(false))
	require.True(t, tapExists(), "the delete of a container without a network removed the tap")

	// Another guest's setup or monitor holds the namespace.
	claim, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Bind(claim, &unix.SockaddrUnix{Name: network.NetnsClaimAddr}))
	require.NoError(t, containerInNetns(t, nsPath, true).Delete(false))
	require.True(t, tapExists(), "the delete removed the tap of a guest that holds the namespace")
	require.NoError(t, unix.Close(claim))

	require.NoError(t, containerInNetns(t, nsPath, true).Delete(false))
	require.False(t, tapExists(), "the owner's delete left its tap")
}

// In libcontainer mode the monitor reports over the ready pipe whether its
// setup made the tap, and "urunc start" records it, for a failed setup too.
func TestReadyPipeRecordsNetOwner(t *testing.T) {
	for _, tc := range []struct {
		ok, netOwner bool
	}{
		{true, false}, {true, true}, {false, true}, {false, false},
	} {
		u := unikontainerWithoutMonitor(t, -1)
		r, w, err := os.Pipe()
		require.NoError(t, err)
		_, err = w.Write([]byte{readyStatus(tc.ok, tc.netOwner)})
		require.NoError(t, err)
		require.NoError(t, w.Close())
		u.readyPipe = r

		err = u.awaitReadyPipe()
		require.NoError(t, r.Close())
		if tc.ok {
			require.NoError(t, err, "%+v", tc)
		} else {
			require.ErrorContains(t, err, "failed start", "%+v", tc)
		}
		require.Equal(t, tc.netOwner, ownsNet(u.BaseDir), "%+v", tc)
	}
}
