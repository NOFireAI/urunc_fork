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
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// NetnsClaimAddr is the abstract unix socket address that marks the network
// namespace as taken by a guest. Abstract socket addresses are scoped to the
// network namespace, and the kernel frees one when the last fd of its socket
// is closed. The setup binds it before it touches any tap, and the monitor
// inherits the socket across its exec, so the claim lasts from the tap's
// creation until the monitor exits, whichever way it exits.
//
// Binding an abstract address takes no privilege, and the claim does not
// check its holder: any process in the namespace can hold it, so that the
// guests of the namespace boot without network and its taps are left on
// delete. The namespace is a pod's, whose containers are one trust domain,
// so the effect stays in that pod (see docs/design/index.md).
const NetnsClaimAddr = "@urunc/netns-claim"

// errNetnsClaimed is returned when another guest's setup or monitor holds the
// claim of the network namespace.
var errNetnsClaimed = errors.New("another guest holds the network namespace")

// heldClaim is the fd of the claim a successful setup took, or -1. It stays
// open, with FD_CLOEXEC, until InheritNetnsClaim hands it to the monitor.
var heldClaim = -1

// claimNetns binds NetnsClaimAddr in the current network namespace and
// returns the socket's fd. It returns errNetnsClaimed when the address is
// already bound.
func claimNetns() (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("failed to create the network namespace claim socket: %w", err)
	}
	err = unix.Bind(fd, &unix.SockaddrUnix{Name: NetnsClaimAddr})
	if err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			return -1, errNetnsClaimed
		}
		return -1, fmt.Errorf("failed to bind the network namespace claim: %w", err)
	}
	return fd, nil
}

// claimWait bounds how long a setup waits for a claim that someone else
// holds, trying again every claimRetry. The tap cleanup of a container being
// deleted holds the claim for the few milliseconds of its sweep, and a setup
// that starts meanwhile gets it once the sweep is done. A monitor holds it for
// as long as it runs, so a second guest in the namespace is refused after the
// wait.
var (
	claimWait  = 500 * time.Millisecond
	claimRetry = 10 * time.Millisecond
)

// claimNetnsWait takes the claim as claimNetns does, and tries again for up
// to claimWait while another holds it.
func claimNetnsWait() (int, error) {
	deadline := time.Now().Add(claimWait)
	for {
		fd, err := claimNetns()
		if !errors.Is(err, errNetnsClaimed) || !time.Now().Before(deadline) {
			return fd, err
		}
		time.Sleep(claimRetry)
	}
}

// withNetnsClaim runs setup with the namespace's claim held. It keeps the
// claim when setup succeeds and releases it when setup fails. It returns
// ErrNetnsInUse when another guest holds the claim after claimWait.
func withNetnsClaim(setup func() (*UnikernelNetworkInfo, error)) (*UnikernelNetworkInfo, error) {
	claim, err := claimNetnsWait()
	if errors.Is(err, errNetnsClaimed) {
		return nil, fmt.Errorf("%w: %w", ErrNetnsInUse, err)
	}
	if err != nil {
		return nil, err
	}
	info, err := setup()
	if err != nil {
		unix.Close(claim)
		return nil, err
	}
	keepClaim(claim)
	return info, nil
}

// keepClaim records fd as the claim of a setup that succeeded.
func keepClaim(fd int) {
	releaseClaim()
	heldClaim = fd
}

// releaseClaim closes the claim a setup holds, if any.
func releaseClaim() {
	if heldClaim >= 0 {
		unix.Close(heldClaim)
		heldClaim = -1
	}
}

// CleanupUnclaimedUruncTaps removes every urunc tap in the current network
// namespace, as CleanupAllUruncTaps does, and holds the namespace's claim
// while it does, so no setup makes a tap in between: a setup that starts
// meanwhile waits for the claim (see claimWait). It leaves the taps when
// another guest's setup or monitor holds the claim: they are that guest's,
// set up after the monitor of the container being deleted exited.
func CleanupUnclaimedUruncTaps() error {
	claim, err := claimNetns()
	if errors.Is(err, errNetnsClaimed) {
		netlog.Debug("keeping the tap devices: another guest holds the network namespace")
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(claim)
	return CleanupAllUruncTaps()
}

// InheritNetnsClaim clears FD_CLOEXEC on the claim the network setup took, so
// the monitor exec'd next holds it for as long as it runs. Call it right
// before the exec: a process spawned before then would hold the claim too. It
// does nothing when the setup took no claim.
func InheritNetnsClaim() error {
	if heldClaim < 0 {
		return nil
	}
	if _, err := unix.FcntlInt(uintptr(heldClaim), unix.F_SETFD, 0); err != nil {
		return fmt.Errorf("failed to pass the network namespace claim to the monitor: %w", err)
	}
	return nil
}
