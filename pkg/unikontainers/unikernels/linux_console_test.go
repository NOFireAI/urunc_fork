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

package unikernels

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLinuxConsolePerMonitor pins the whole kernel command line of a Linux
// guest that is not a container boot on each monitor. It brings its own
// kernel, which may lack a virtio console, so it keeps the UART: ttyAMA0 for
// QEMU and hvi on arm64, ttyS0 everywhere else.
func TestLinuxConsolePerMonitor(t *testing.T) {
	t.Parallel()

	const (
		head = "panic=-1 quiet "
		tail = " root=fs0 rw rootfstype=virtiofs" +
			" ip=10.0.0.2::10.0.0.1:255.255.255.0:urunc:eth0:off" +
			" retain_initrd URUNIT_CONFIG=/sys/firmware/initrd" +
			" init=/bin/sh -- -c true"
	)

	pl011 := "console=ttyS0"
	if runtime.GOARCH == "arm64" {
		pl011 = "console=ttyAMA0"
	}

	tests := []struct {
		monitor string
		console string
	}{
		{"qemu", pl011},
		{"firecracker", "console=ttyS0"},
		{"cloud-hypervisor", "console=ttyS0"},
		{"hvi", pl011},
	}

	for _, tt := range tests {
		t.Run(tt.monitor, func(t *testing.T) {
			t.Parallel()

			l := &Linux{
				App:        "/bin/sh",
				Command:    "-c true",
				Monitor:    tt.monitor,
				RootFsType: "virtiofs",
				InitrdConf: true,
				Net:        LinuxNet{Address: "10.0.0.2", Gateway: "10.0.0.1", Mask: "255.255.255.0"},
			}
			cmdline, err := l.CommandString()
			require.NoError(t, err)
			assert.Equal(t, head+tt.console+tail, cmdline)
			assert.NotContains(t, cmdline, "hvc0")
			assert.NotContains(t, cmdline, "8250.nr_uarts")
		})
	}
}

// TestLinuxContainerBootConsolePerMonitor: a container boot gets the virtio
// console on QEMU and Cloud Hypervisor on every architecture. Firecracker
// and hvi keep their UART.
func TestLinuxContainerBootConsolePerMonitor(t *testing.T) {
	t.Parallel()

	const virtioConsole = "console=hvc0 8250.nr_uarts=0"

	hviConsole := "console=ttyS0"
	if runtime.GOARCH == "arm64" {
		hviConsole = "console=ttyAMA0"
	}

	tests := []struct {
		monitor string
		console string
	}{
		{"qemu", virtioConsole},
		{"firecracker", "console=ttyS0"},
		{"cloud-hypervisor", virtioConsole},
		{"hvi", hviConsole},
	}

	for _, tt := range tests {
		t.Run(tt.monitor, func(t *testing.T) {
			t.Parallel()

			l := &Linux{
				Command:       "/bin/sh -c true",
				Monitor:       tt.monitor,
				RootFsType:    "virtiofs",
				InitrdConf:    true,
				ContainerBoot: true,
			}
			cmdline, err := l.CommandString()
			require.NoError(t, err)
			assert.Contains(t, " "+cmdline+" ", " "+tt.console+" ")
		})
	}
}
