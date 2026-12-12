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
	"fmt"
	"strconv"
	"strings"
)

type DynamicNetwork struct {
}

// NetworkSetup claims the current netns for the guest and checks if any tap device is available in it. If another
// guest's setup or monitor holds the claim, or a tap is still attached, it assumes a running unikernel is present in
// the current netns and returns ErrNetnsInUse, because network functionality for more than one unikernel is not yet
// implemented. On success the claim is kept for InheritNetnsClaim to hand to the monitor.
// If no TAP devices are available in the current netns, it creates a new tap device and
// sets TC rules between the veth interface and the tap device inside the namespace.
//
// FIXME: Currently only one tap device per netns can provide functional networking. We need to find a proper way to handle networking
// for multiple unikernels in the same pod/network namespace.
// See: https://github.com/urunc-dev/urunc/issues/13
func (n DynamicNetwork) NetworkSetup(uid uint32, gid uint32) (*UnikernelNetworkInfo, error) {
	// The claim keeps a concurrent setup in this namespace from taking the
	// tap made below before this guest's monitor attaches to it.
	return withNetnsClaim(func() (*UnikernelNetworkInfo, error) {
		return n.setup(uid, gid)
	})
}

// setup does the work of NetworkSetup, which holds the namespace's claim.
func (n DynamicNetwork) setup(uid uint32, gid uint32) (*UnikernelNetworkInfo, error) {
	// A previous container of this pod may have left its tap behind if its
	// monitor exited on its own. Remove it, so that container's restart gets
	// the namespace's network instead of being refused it.
	if err := ReclaimStaleUruncTaps(); err != nil {
		netlog.Warnf("failed to reclaim stale tap devices: %v", err)
	}

	tapIndex, err := getTapIndex()
	if err != nil {
		return nil, fmt.Errorf("getTapIndex failed: %w", err)
	}
	if tapIndex > 0 {
		return nil, ErrNetnsInUse
	}

	redirectLink, err := discoverContainerIface()
	if err != nil {
		return nil, fmt.Errorf("failed to find container interface, (unikernel may have been spawned using ctr): %w", err)
	}
	netlog.Debugf("found interface %s (index=%d)", redirectLink.Attrs().Name, redirectLink.Attrs().Index)

	// A previous tap's redirect that was not torn down would make the
	// ingress qdisc added below fail, so remove it first. An ingress or
	// clsact qdisc that something else installed is left alone, and the
	// setup fails.
	if err = deleteStaleRedirectQdiscFn(redirectLink); err != nil {
		return nil, fmt.Errorf("failed to remove a stale ingress qdisc from %s: %w", redirectLink.Attrs().Name, err)
	}

	newTapName := strings.ReplaceAll(DefaultTap, "X", strconv.Itoa(tapIndex))
	netlog.Debugf("creating tap device %s", newTapName)

	newTapDevice, err := networkSetup(newTapName, "", redirectLink, true, uid, gid)
	if err != nil {
		return nil, fmt.Errorf("networkSetup(%s) failed: %w", newTapName, err)
	}
	netlog.Debugf("tap device created: %s", newTapDevice.Attrs().Name)

	netlog.Debugf("fetching info for %s", redirectLink.Attrs().Name)
	ifInfo, err := getInterfaceInfoFn(redirectLink.Attrs().Name)
	if err != nil {
		rollbackTap(newTapDevice, redirectLink, true)
		return nil, fmt.Errorf("getInterfaceInfo(%s) failed: %w", redirectLink.Attrs().Name, err)
	}

	return &UnikernelNetworkInfo{
		TapDevice: newTapDevice.Attrs().Name,
		EthDevice: ifInfo,
	}, nil
}

// getInterfaceInfoFn is the seam the setup rollback tests replace.
var getInterfaceInfoFn = getInterfaceInfo
