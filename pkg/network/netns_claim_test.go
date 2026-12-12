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

package network

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// stubDynamicSetup makes DynamicNetwork.NetworkSetup run on stubs, with eth0
// as the container interface and no tap in the namespace.
func stubDynamicSetup(t *testing.T, infoErr error) *setupStubs {
	t.Helper()
	s := &setupStubs{}
	s.install(t)
	stubHandle(t, eth0Handle(t), nil)
	origIfaces := netInterfacesFn
	netInterfacesFn = func() ([]net.Interface, error) { return []net.Interface{{Name: "lo"}, {Name: "eth0"}}, nil }
	origInfo := getInterfaceInfoFn
	getInterfaceInfoFn = func(string) (Interface, error) { return Interface{IP: "10.4.1.2"}, infoErr }
	origWait := claimWait
	claimWait = 50 * time.Millisecond
	t.Cleanup(func() {
		netInterfacesFn = origIfaces
		getInterfaceInfoFn = origInfo
		claimWait = origWait
		releaseClaim()
	})
	return s
}

// claimFree reports whether the claim of the current network namespace can
// be taken, and leaves it free.
func claimFree(t *testing.T) bool {
	t.Helper()
	fd, err := claimNetns()
	if errors.Is(err, errNetnsClaimed) {
		return false
	}
	require.NoError(t, err)
	unix.Close(fd)
	return true
}

// While another container's setup or monitor holds the claim, the setup is
// refused before it touches any tap or the container interface.
func TestNetworkSetupRefusedWhileClaimed(t *testing.T) {
	s := stubDynamicSetup(t, nil)
	other, err := claimNetns()
	require.NoError(t, err)
	defer unix.Close(other)

	info, err := DynamicNetwork{}.NetworkSetup(0, 0)

	require.ErrorIs(t, err, errNetnsClaimed)
	require.ErrorIs(t, err, ErrNetnsInUse)
	assert.Nil(t, info)
	assert.Empty(t, s.calls)
}

// The tap cleanup of a container being deleted holds the claim for its
// sweep. A setup that starts meanwhile waits for it, and gets the network
// instead of booting its guest without one.
func TestNetworkSetupWaitsForACleanup(t *testing.T) {
	stubDynamicSetup(t, nil)
	claimWait = 5 * time.Second
	cleanup, err := claimNetns()
	require.NoError(t, err)
	released := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		unix.Close(cleanup)
		close(released)
	}()

	info, err := DynamicNetwork{}.NetworkSetup(0, 0)
	<-released

	require.NoError(t, err)
	require.Equal(t, "tap0_urunc", info.TapDevice)
}

// A claim that stays held, as a running monitor holds it, refuses the setup
// once claimWait is over.
func TestNetworkSetupClaimWaitIsBounded(t *testing.T) {
	stubDynamicSetup(t, nil)
	other, err := claimNetns()
	require.NoError(t, err)
	defer unix.Close(other)

	start := time.Now()
	_, err = DynamicNetwork{}.NetworkSetup(0, 0)

	require.ErrorIs(t, err, ErrNetnsInUse)
	assert.GreaterOrEqual(t, time.Since(start), claimWait)
	assert.Less(t, time.Since(start), claimWait+time.Second)
}

func TestStaticNetworkSetupRefusedWhileClaimed(t *testing.T) {
	s := stubDynamicSetup(t, nil)
	other, err := claimNetns()
	require.NoError(t, err)
	defer unix.Close(other)

	info, err := StaticNetwork{}.NetworkSetup(0, 0)

	require.ErrorIs(t, err, ErrNetnsInUse)
	assert.Nil(t, info)
	assert.Empty(t, s.calls)
}

// A monitor attached to tap0_urunc without the claim, of an older urunc for
// instance, still keeps the static setup from taking the tap.
func TestStaticNetworkSetupRefusedWhileTapAttached(t *testing.T) {
	s := stubDynamicSetup(t, nil)
	orig := tapAttached
	tapAttached = func(name string) bool { return name == "tap0_urunc" }
	t.Cleanup(func() { tapAttached = orig })

	info, err := StaticNetwork{}.NetworkSetup(0, 0)

	require.ErrorIs(t, err, ErrNetnsInUse)
	assert.Nil(t, info)
	assert.Empty(t, s.calls)
	assert.True(t, claimFree(t), "a refused setup kept the claim")
}

// A setup that succeeds keeps the claim, and hands it to the monitor's exec
// without FD_CLOEXEC.
func TestNetworkSetupKeepsClaimForMonitor(t *testing.T) {
	stubDynamicSetup(t, nil)

	info, err := DynamicNetwork{}.NetworkSetup(0, 0)
	require.NoError(t, err)
	require.Equal(t, "tap0_urunc", info.TapDevice)
	assert.False(t, claimFree(t), "a successful setup released the claim")

	flags, err := unix.FcntlInt(uintptr(heldClaim), unix.F_GETFD, 0)
	require.NoError(t, err)
	require.NotZero(t, flags&unix.FD_CLOEXEC, "the claim leaks into processes spawned before the monitor")

	require.NoError(t, InheritNetnsClaim())
	flags, err = unix.FcntlInt(uintptr(heldClaim), unix.F_GETFD, 0)
	require.NoError(t, err)
	assert.Zero(t, flags&unix.FD_CLOEXEC, "the monitor would not inherit the claim")

	releaseClaim()
	assert.True(t, claimFree(t), "the claim outlived its holder")
}

// A setup that fails releases the claim, so the container's retry is not
// refused by its own failed attempt.
func TestNetworkSetupReleasesClaimOnFailure(t *testing.T) {
	stubDynamicSetup(t, errors.New("no gateway"))

	_, err := DynamicNetwork{}.NetworkSetup(0, 0)

	require.ErrorContains(t, err, "no gateway")
	assert.Equal(t, -1, heldClaim)
	assert.True(t, claimFree(t), "a failed setup kept the claim")
}

func TestInheritNetnsClaimWithoutClaim(t *testing.T) {
	releaseClaim()
	assert.NoError(t, InheritNetnsClaim())
}

// The delete of a container leaves the taps of a guest that holds the
// namespace, and removes them, with the claim held, otherwise.
func TestCleanupUnclaimedUruncTaps(t *testing.T) {
	h := eth0Handle(t)
	h.links = append(h.links, testLink(9, "tap0_urunc", net.FlagUp))
	stubHandle(t, h, nil)
	var deleted []string
	claimedDuring := false
	of, oq, ot := deleteAllTCFiltersFn, deleteAllQDiscsFn, deleteTapDeviceFn
	deleteAllTCFiltersFn = func(netlink.Link, netlink.Link) error { return nil }
	deleteAllQDiscsFn = func(netlink.Link, netlink.Link) error { return nil }
	deleteTapDeviceFn = func(l netlink.Link) error {
		deleted = append(deleted, l.Attrs().Name)
		claimedDuring = !claimFree(t)
		return nil
	}
	t.Cleanup(func() { deleteAllTCFiltersFn, deleteAllQDiscsFn, deleteTapDeviceFn = of, oq, ot })

	other, err := claimNetns()
	require.NoError(t, err)
	require.NoError(t, CleanupUnclaimedUruncTaps())
	assert.Empty(t, deleted, "removed the tap of a guest that holds the namespace")
	unix.Close(other)

	require.NoError(t, CleanupUnclaimedUruncTaps())
	assert.Equal(t, []string{"tap0_urunc"}, deleted)
	assert.True(t, claimedDuring, "removed the taps without the claim")
	assert.True(t, claimFree(t), "the cleanup kept the claim")
}
