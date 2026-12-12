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
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// fakeTC stands for the tc state of one link, and for the links that its
// redirects may target.
type fakeTC struct {
	qdiscs  []netlink.Qdisc
	filters []netlink.Filter
	links   map[int]netlink.Link
	deleted []string
}

func (f *fakeTC) install(t *testing.T) {
	t.Helper()
	oq, od, of, ol := qdiscListFn, qdiscDelFn, filterListFn, linkByIndexFn
	qdiscListFn = func(netlink.Link) ([]netlink.Qdisc, error) { return f.qdiscs, nil }
	qdiscDelFn = func(q netlink.Qdisc) error {
		f.deleted = append(f.deleted, q.Type())
		return nil
	}
	filterListFn = func(_ netlink.Link, parent uint32) ([]netlink.Filter, error) {
		if parent != netlink.MakeHandle(0xffff, 0) {
			return nil, fmt.Errorf("unexpected parent %x", parent)
		}
		return f.filters, nil
	}
	linkByIndexFn = func(index int) (netlink.Link, error) {
		if l, ok := f.links[index]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	t.Cleanup(func() { qdiscListFn, qdiscDelFn, filterListFn, linkByIndexFn = oq, od, of, ol })
}

func redirectTo(ifindex int) []netlink.Action {
	return []netlink.Action{&netlink.MirredAction{
		ActionAttrs:  netlink.ActionAttrs{Action: netlink.TC_ACT_STOLEN},
		MirredAction: netlink.TCA_EGRESS_REDIR,
		Ifindex:      ifindex,
	}}
}

// Only a plain ingress qdisc whose filters redirect to a urunc tap, or to a
// device that is gone, is urunc's to remove. A clsact qdisc, a bpf filter, a
// redirect to another device, a u32 police or class and a basic filter belong
// to someone else, such as a CNI plugin, and stay.
func TestDeleteStaleRedirectQdisc(t *testing.T) {
	eth := testLink(2, "eth0", net.FlagUp)
	ingress := &netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 2, Parent: netlink.HANDLE_INGRESS}}
	clsact := &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 2, Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact"}
	root := &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 2, Parent: netlink.HANDLE_ROOT}, QdiscType: "noqueue"}
	links := map[int]netlink.Link{
		7: testLink(7, "tap0_urunc", net.FlagUp),
		8: testLink(8, "lxc1234", net.FlagUp),
	}
	bpf := &netlink.BpfFilter{Name: "bpf_host.o:[from-netdev]", DirectAction: true}

	tests := []struct {
		name    string
		qdiscs  []netlink.Qdisc
		filters []netlink.Filter
		deleted []string
		foreign bool
	}{
		{"no ingress qdisc", []netlink.Qdisc{root}, nil, nil, false},
		{"empty ingress qdisc", []netlink.Qdisc{root, ingress}, nil, []string{"ingress"}, false},
		{"u32 to a tap that is gone", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{}, &netlink.U32{Actions: redirectTo(0)},
		}, []string{"ingress"}, false},
		{"matchall to an index with no device", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.MatchAll{Actions: redirectTo(42)},
		}, []string{"ingress"}, false},
		{"flower to a urunc tap", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.Flower{Actions: redirectTo(7)},
		}, []string{"ingress"}, false},
		{"u32 to a tap that is gone, with the hash table as the kernel lists it", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{FilterAttrs: netlink.FilterAttrs{Handle: 0x80000000}, Divisor: 1},
			&netlink.U32{FilterAttrs: netlink.FilterAttrs{Handle: 0x80000800}, Sel: &netlink.TcU32Sel{}, Actions: redirectTo(0)},
		}, []string{"ingress"}, false},
		{"basic, whose actions netlink does not decode", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.GenericFilter{FilterType: "basic"},
		}, nil, true},
		{"u32 with a police", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{}, &netlink.U32{Sel: &netlink.TcU32Sel{}, Police: &netlink.PoliceAction{Rate: 1 << 20}},
		}, nil, true},
		{"u32 redirect to a urunc tap with a police", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{Police: &netlink.PoliceAction{Rate: 1 << 20}, Actions: redirectTo(7)},
		}, nil, true},
		{"u32 with a class and no action", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{Sel: &netlink.TcU32Sel{}, ClassId: netlink.MakeHandle(1, 1)},
		}, nil, true},
		{"u32 hash table of 256 buckets", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{FilterAttrs: netlink.FilterAttrs{Handle: 0x10000000}, Divisor: 256},
		}, nil, true},
		{"u32 link to another hash table", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{FilterAttrs: netlink.FilterAttrs{Handle: 0x80000800}, Sel: &netlink.TcU32Sel{}, Link: 0x10000000},
		}, nil, true},
		{"clsact with bpf", []netlink.Qdisc{root, clsact}, []netlink.Filter{bpf}, nil, true},
		{"clsact without filters", []netlink.Qdisc{clsact}, nil, nil, true},
		{"ingress with bpf", []netlink.Qdisc{ingress}, []netlink.Filter{bpf}, nil, true},
		{"ingress with a stale redirect and bpf", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.U32{Actions: redirectTo(0)}, bpf,
		}, nil, true},
		{"redirect to another device", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.MatchAll{Actions: redirectTo(8)},
		}, nil, true},
		{"mirror, not redirect", []netlink.Qdisc{ingress}, []netlink.Filter{
			&netlink.MatchAll{Actions: []netlink.Action{&netlink.MirredAction{MirredAction: netlink.TCA_EGRESS_MIRROR}}},
		}, nil, true},
		{"filter with no action", []netlink.Qdisc{ingress}, []netlink.Filter{&netlink.MatchAll{}}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeTC{qdiscs: tt.qdiscs, filters: tt.filters, links: links}
			f.install(t)
			err := deleteStaleRedirectQdisc(eth)
			if tt.foreign {
				require.ErrorIs(t, err, errForeignIngressQdisc)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.deleted, f.deleted)
		})
	}
}

// A failed lookup of a redirect's target is not taken as a gone device.
func TestDeleteStaleRedirectQdiscLookupError(t *testing.T) {
	f := &fakeTC{
		qdiscs:  []netlink.Qdisc{&netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 2, Parent: netlink.HANDLE_INGRESS}}},
		filters: []netlink.Filter{&netlink.U32{Actions: redirectTo(7)}},
	}
	f.install(t)
	linkByIndexFn = func(int) (netlink.Link, error) { return nil, errors.New("netlink busy") }

	err := deleteStaleRedirectQdisc(testLink(2, "eth0", net.FlagUp))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errForeignIngressQdisc)
	assert.Empty(t, f.deleted)
}

// An ingress qdisc with a u32 police that someone else installed stays, with
// the filter, as the kernel lists it.
func TestDeleteStaleRedirectQdiscKeepsAPolice(t *testing.T) {
	inPodNetns(t, func(eth netlink.Link) {
		ingress := &netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: eth.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_INGRESS,
		}}
		require.NoError(t, netlink.QdiscAdd(ingress))
		police := netlink.NewPoliceAction()
		police.Rate = 1 << 20
		police.Burst = 1 << 16
		police.ExceedAction = netlink.TC_POLICE_SHOT
		require.NoError(t, netlink.FilterAdd(&netlink.U32{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: eth.Attrs().Index,
				Parent:    netlink.MakeHandle(0xffff, 0),
				Priority:  1,
				Protocol:  unix.ETH_P_ALL,
			},
			Sel:    &netlink.TcU32Sel{Flags: nl.TC_U32_TERMINAL, Keys: []netlink.TcU32Key{{}}},
			Police: police,
		}))

		err := deleteStaleRedirectQdisc(eth)
		require.ErrorIs(t, err, errForeignIngressQdisc)
		qdiscs, err := netlink.QdiscList(eth)
		require.NoError(t, err)
		kept := false
		for _, q := range qdiscs {
			kept = kept || q.Type() == "ingress"
		}
		assert.True(t, kept, "the ingress qdisc with the police was deleted")
	})
}
