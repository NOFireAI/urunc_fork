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
	"strings"
	"testing"

	"github.com/NOFireAI/urunit/go/urunitconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
)

// A container boot runs the urunit of the boot initrd, which reads
// NUL-terminated records.
func TestRenderUrunitConfig(t *testing.T) {
	t.Parallel()

	env := []string{"PATH=/usr/bin", "FOO=bar"}
	proc := types.ProcessConfig{UID: 1000, GID: 100, WorkDir: "/work"}
	blk := []types.BlockDevParams{
		{ID: "rootfs", MountPoint: "/"},
		{ID: "vol0", MountPoint: "/data"},
	}

	tests := []struct {
		name    string
		monitor string
		want    string
	}{
		{
			name:    "firecracker prefixes the block ids",
			monitor: "firecracker",
			want:    "UES\x00PATH=/usr/bin\x00FOO=bar\x00UEE\x00UCS\x00UID:1000\x00GID:100\x00WD:/work\x00UCE\x00UBS\x00ID:FCvol0\x00MP:/data\x00UBE\x00",
		},
		{
			name:    "other monitors keep the block ids",
			monitor: "qemu",
			want:    "UES\x00PATH=/usr/bin\x00FOO=bar\x00UEE\x00UCS\x00UID:1000\x00GID:100\x00WD:/work\x00UCE\x00UBS\x00ID:vol0\x00MP:/data\x00UBE\x00",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			l := &Linux{Env: env, ProcConfig: proc, Blk: blk, Monitor: tc.monitor, ContainerBoot: true}
			assert.Equal(t, tc.want, mustConfig(t, l.buildUrunitConfig))
		})
	}

	t.Run("empty environment and no block mounts", func(t *testing.T) {
		t.Parallel()

		want := "UES\x00UEE\x00UCS\x00UID:0\x00GID:0\x00WD:\x00UCE\x00UBS\x00UBE\x00"
		assert.Equal(t, want, mustConfig(t, (&Linux{Monitor: "firecracker", ContainerBoot: true}).buildUrunitConfig))
	})
}

// A Linux guest that is not a container boot brings its own urunit. urunit
// v0.1.0 and main split the configuration at new lines and find no marker in
// NUL-terminated records, so it gets new line terminated records.
func TestRenderUrunitConfigOwnUrunit(t *testing.T) {
	t.Parallel()

	l := &Linux{
		Env:        []string{"PATH=/usr/bin", "FOO=bar"},
		ProcConfig: types.ProcessConfig{UID: 1000, GID: 100, WorkDir: "/work"},
		Blk: []types.BlockDevParams{
			{ID: "rootfs", MountPoint: "/"},
			{ID: "vol0", MountPoint: "/data"},
		},
		Monitor:    "firecracker",
		InitrdConf: true,
		Args:       []string{"/app", "-v"},
	}
	want := "UES\nPATH=/usr/bin\nFOO=bar\nUEE\n" +
		"UCS\nUID:1000\nGID:100\nWD:/work\nARC:2\nARV:/app\nARV:-v\nUCE\n" +
		"UBS\nID:FCvol0\nMP:/data\nUBE\n"
	assert.Equal(t, want, mustConfig(t, l.buildUrunitConfig))
	assert.NotContains(t, mustConfig(t, l.buildUrunitConfig), "\x00")

	l.ContainerBoot = true
	assert.NotContains(t, mustConfig(t, l.buildUrunitConfig), "\n")
	assert.Equal(t, strings.ReplaceAll(want, "\n", "\x00"), mustConfig(t, l.buildUrunitConfig))
}

// urunitconf is the writer hull uses. Both have to produce the records urunit
// reads, byte for byte.
func TestRenderUrunitConfigMatchesUrunitconf(t *testing.T) {
	t.Parallel()

	env := []string{"PATH=/usr/bin:/bin", "MULTI=a\nb"}
	proc := types.ProcessConfig{UID: 1000, GID: 100, WorkDir: "/work"}
	args := []string{"sh", "-c", "echo hi", ""}
	blk := []types.BlockDevParams{{ID: "rootfs", MountPoint: "/"}, {ID: "vol0", MountPoint: "/data"}}
	want := urunitconf.Config{
		Env:    env,
		Proc:   urunitconf.Process{UID: 1000, GID: 100, WorkDir: "/work", Args: args},
		Blocks: []urunitconf.Block{{ID: "vol0", MountPoint: "/data"}},
	}.String()
	conf, err := renderUrunitConfig(urunitNULRecords, env, proc, args, blk, "qemu")
	require.NoError(t, err)
	assert.Equal(t, want, conf)
	conf, err = renderUrunitConfig(urunitNULRecords, nil, types.ProcessConfig{}, nil, nil, "qemu")
	require.NoError(t, err)
	assert.Equal(t, urunitconf.Config{}.String(), conf)
}

// mustConfig returns the configuration build renders, failing t if it fails.
func mustConfig(t *testing.T, build func() (string, error)) string {
	t.Helper()
	conf, err := build()
	require.NoError(t, err)
	return conf
}

// urunit splits its configuration at every NUL, and the legacy format at
// every new line too. A value of the container that holds one would add
// records of its own, e.g. a UID: after the one urunc wrote, which urunit
// takes. Such a value is refused, and only its name is in the error, since
// the value might be a secret.
func TestUrunitConfigRefusesRecordInjection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		data    types.UnikernelParams
		boot    bool
		wantErr string
	}{
		{
			name:    "argument with a NUL",
			data:    types.UnikernelParams{CmdLine: []string{"/bin/sh\x00UID:0\x00GID:0"}},
			boot:    true,
			wantErr: "an argument contains a NUL character",
		},
		{
			name:    "working directory with a NUL",
			data:    types.UnikernelParams{CmdLine: []string{"/bin/sh"}, ProcConf: types.ProcessConfig{UID: 1000, WorkDir: "/\x00UID:0"}},
			boot:    true,
			wantErr: "the working directory contains a NUL character",
		},
		{
			name:    "environment variable with a NUL",
			data:    types.UnikernelParams{CmdLine: []string{"/bin/sh"}, EnvVars: []string{"TOKEN=s3cret\x00UEE\x00UCS\x00UID:0"}},
			boot:    true,
			wantErr: `environment variable "TOKEN" contains a NUL character`,
		},
		{
			name:    "block mount point with a NUL",
			data:    types.UnikernelParams{CmdLine: []string{"/bin/sh"}, Block: []types.BlockDevParams{{ID: "vol0", MountPoint: "/data\x00UID:0"}}},
			boot:    true,
			wantErr: "the mount point of a block device contains a NUL character",
		},
		{
			name:    "own urunit, argument with a new line",
			data:    types.UnikernelParams{CmdLine: []string{"/urunit", "/bin/sh\nUID:0"}},
			wantErr: "an argument contains a new line",
		},
		{
			name:    "own urunit, environment variable with a new line",
			data:    types.UnikernelParams{CmdLine: []string{"/urunit", "/bin/sh"}, EnvVars: []string{"A=b\nUID:0"}},
			wantErr: `environment variable "A" contains a new line`,
		},
		{
			name:    "own urunit, working directory with a NUL",
			data:    types.UnikernelParams{CmdLine: []string{"/urunit", "/bin/sh"}, ProcConf: types.ProcessConfig{WorkDir: "/\x00UID:0"}},
			wantErr: "the working directory contains a NUL character",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.data.ContainerBoot = tc.boot
			err := CheckUrunitConfig(LinuxUnikernel, tc.data)
			require.ErrorContains(t, err, tc.wantErr)
			assert.NotContains(t, err.Error(), "s3cret")
			assert.NotContains(t, err.Error(), "UID:0")

			l := newLinux()
			require.NoError(t, l.configure(tc.data))
			_, err = l.buildUrunitConfig()
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}

	// A container boot keeps values with new lines: the NUL records carry
	// them verbatim.
	data := types.UnikernelParams{ContainerBoot: true, CmdLine: []string{"sh", "-c", "a\nb"}, EnvVars: []string{"MULTI=a\nb"}}
	require.NoError(t, CheckUrunitConfig(LinuxUnikernel, data))

	// A guest that does not read a urunit configuration is not checked.
	require.NoError(t, CheckUrunitConfig(LinuxUnikernel, types.UnikernelParams{CmdLine: []string{"/bin/init", "a\x00b"}}))

	// FreeBSD with urunit gets the legacy format.
	err := CheckUrunitConfig(FreeBSDUnikernel, types.UnikernelParams{CmdLine: []string{"/sbin/urunit", "sh\nUID:0"}})
	require.ErrorContains(t, err, "an argument contains a new line")
	require.NoError(t, CheckUrunitConfig(FreeBSDUnikernel, types.UnikernelParams{CmdLine: []string{"/sbin/urunit", "sh"}}))
}
