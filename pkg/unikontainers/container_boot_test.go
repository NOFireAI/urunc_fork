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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
)

func containerBootSpec(extra map[string]string) *specs.Spec {
	annot := map[string]string{
		annotBootKernel: "/opt/urunc/boot/bzImage",
		annotBootInitrd: "/opt/urunc/boot/container-initrd",
	}
	for k, v := range extra {
		annot[k] = v
	}
	return &specs.Spec{Annotations: annot}
}

func TestContainerBootAnnotations(t *testing.T) {
	t.Parallel()

	t.Run("the boot annotations alone describe a Linux guest on qemu", func(t *testing.T) {
		t.Parallel()
		config := getConfigFromSpec(containerBootSpec(nil))

		assert.Equal(t, unikernels.LinuxUnikernel, config.UnikernelType)
		assert.Equal(t, string(hypervisors.QemuVmm), config.Hypervisor)
		assert.Equal(t, "true", config.MountRootfs)
		assert.Empty(t, config.UnikernelBinary)
		require.NoError(t, config.validate(), "binary must not be required with a host kernel")
		require.NoError(t, config.validateValues())

		// The boot annotations must reach the persisted state through Map.
		m := config.Map()
		assert.Equal(t, "/opt/urunc/boot/bzImage", m[annotBootKernel])
		assert.Equal(t, "/opt/urunc/boot/container-initrd", m[annotBootInitrd])
	})

	t.Run("explicit matching annotations are accepted", func(t *testing.T) {
		t.Parallel()
		config := getConfigFromSpec(containerBootSpec(map[string]string{
			annotType:        unikernels.LinuxUnikernel,
			annotHypervisor:  string(hypervisors.QemuVmm),
			annotMountRootfs: "true",
		}))
		require.NoError(t, config.validate())
		require.NoError(t, config.validateValues())
	})

	for _, mon := range []hypervisors.VmmType{hypervisors.FirecrackerVmm, hypervisors.CloudHypervisorVmm, hypervisors.HviVmm} {
		t.Run("monitor "+string(mon)+" is accepted", func(t *testing.T) {
			t.Parallel()
			config := getConfigFromSpec(containerBootSpec(map[string]string{
				annotType:        unikernels.LinuxUnikernel,
				annotHypervisor:  string(mon),
				annotMountRootfs: "true",
			}))
			require.NoError(t, config.validate())
			require.NoError(t, config.validateValues())
		})
	}

	rejected := []struct {
		name  string
		extra map[string]string
		want  string
	}{
		{"a relative kernel path", map[string]string{annotBootKernel: "boot/bzImage"}, "absolute host path"},
		{"a relative initrd path", map[string]string{annotBootInitrd: "container-initrd"}, "absolute host path"},
		{"an unclean kernel path", map[string]string{annotBootKernel: "/opt/../boot/bzImage"}, "clean path"},
		{"a kernel path with unsafe characters", map[string]string{annotBootKernel: "/opt/boot/bz,Image"}, "must match"},
		{"a unikernel binary as well", map[string]string{annotBinary: "/unikernel/app"}, "mutually exclusive"},
		{"a guest initrd as well", map[string]string{annotInitrd: "/initrd.img"}, "mutually exclusive"},
		{"a block image as well", map[string]string{annotBlock: "/rootfs.img", annotBlockMntPoint: "/"}, "block image"},
		{"a non-linux guest", map[string]string{annotType: unikernels.UnikraftUnikernel}, annotType},
		{"mountRootfs disabled", map[string]string{annotMountRootfs: "false"}, annotMountRootfs},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			t.Parallel()
			config := getConfigFromSpec(containerBootSpec(tc.extra))
			err := config.validateValues()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("rejects a lone boot annotation", func(t *testing.T) {
		t.Parallel()
		for _, key := range []string{annotBootKernel, annotBootInitrd} {
			config := getConfigFromSpec(&specs.Spec{Annotations: map[string]string{key: "/opt/urunc/boot/file"}})
			// A lone boot annotation still marks the image as a urunc workload
			// (so it is not silently handed to the default runtime) and is then
			// rejected with a clear message by the value validation.
			assert.Equal(t, unikernels.LinuxUnikernel, config.UnikernelType)
			require.NoError(t, config.validate())
			assert.ErrorContains(t, config.validateValues(), "must be set together")
		}
	})

	t.Run("boot annotations never come from urunc.json", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		data := `{"com.urunc.unikernel.unikernelType":"bGludXg=","com.urunc.unikernel.hypervisor":"cWVtdQ==",` +
			`"com.urunc.unikernel.binary":"L3VuaWtlcm5lbA==","com.urunc.unikernel.bootKernel":"L2hvc3Qva2VybmVs",` +
			`"com.urunc.unikernel.bootInitrd":"L2hvc3QvaW5pdHJk","com.urunc.unikernel.mountRootfs":"dHJ1ZQ=="}`
		require.NoError(t, os.WriteFile(filepath.Join(dir, uruncJSONFilename), []byte(data), 0o600))

		config, err := getConfigFromJSON(dir)
		require.NoError(t, err)
		assert.Empty(t, config.BootKernel)
		assert.Empty(t, config.BootInitrd)
	})
}

func TestSharedfsRootfsContainerBoot(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	kernel := filepath.Join(dir, "bzImage")
	bootInitrd := filepath.Join(dir, "container-initrd")
	require.NoError(t, os.WriteFile(kernel, []byte("kernel"), 0o600))
	require.NoError(t, os.WriteFile(bootInitrd, []byte("initrd"), 0o600))

	s := sharedfsRootfs{
		mountedPath:    dir,
		sfsType:        "virtiofs",
		vfsdConfig:     types.ExtraBinConfig{Path: "/usr/libexec/virtiofsd"},
		sharedPath:     containerRootfsMountPath,
		bootKernelHost: kernel,
		bootInitrdHost: bootInitrd,
	}

	t.Run("boot files are mounted read-only into the monitor rootfs", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, s.preSetup())

		mounts, _, err := s.getMounts()
		require.NoError(t, err)

		byDest := map[string]specs.Mount{}
		for _, m := range mounts {
			byDest[m.Destination] = m
		}
		for dest, src := range map[string]string{
			constants.ContainerBootKernelPath: kernel,
			constants.ContainerBootInitrdPath: bootInitrd,
		} {
			m, ok := byDest[dest]
			require.True(t, ok, "expected a mount at %s", dest)
			assert.Equal(t, "bind", m.Type)
			assert.Equal(t, src, m.Source)
			assert.Contains(t, m.Options, "ro", "the host boot files are shared by every container and must not be written")
			assert.Contains(t, m.Options, "bind")
		}
		// The boot files live next to the shared container rootfs, never inside it.
		for dest := range byDest {
			if dest == constants.ContainerBootKernelPath || dest == constants.ContainerBootInitrdPath {
				assert.NotContains(t, dest, containerRootfsMountPath)
			}
		}
	})

	t.Run("a missing boot file fails at create", func(t *testing.T) {
		t.Parallel()
		missing := s
		missing.bootInitrdHost = filepath.Join(dir, "no-such-initrd")
		err := missing.preSetup()
		require.Error(t, err)
		assert.ErrorContains(t, err, annotBootInitrd)
	})

	t.Run("a directory is not a boot file", func(t *testing.T) {
		t.Parallel()
		notFile := s
		notFile.bootKernelHost = dir
		err := notFile.preSetup()
		require.Error(t, err)
		assert.ErrorContains(t, err, "regular file")
	})

	t.Run("without boot annotations nothing changes", func(t *testing.T) {
		t.Parallel()
		plain := sharedfsRootfs{mountedPath: dir, sfsType: "virtiofs", vfsdConfig: types.ExtraBinConfig{Path: "/usr/libexec/virtiofsd"}, sharedPath: containerRootfsMountPath}
		require.NoError(t, plain.preSetup())
		mounts, _, err := plain.getMounts()
		require.NoError(t, err)
		for _, m := range mounts {
			assert.NotEqual(t, constants.ContainerBootKernelPath, m.Destination)
			assert.NotEqual(t, constants.ContainerBootInitrdPath, m.Destination)
		}
	})
}

func TestContainerBootSelectorSkipsBlock(t *testing.T) {
	t.Parallel()

	rs := &rootfsSelector{annot: map[string]string{
		annotBootKernel: "/opt/urunc/boot/bzImage",
		annotBootInitrd: "/opt/urunc/boot/container-initrd",
	}}
	assert.True(t, rs.hasContainerBoot())

	rs = &rootfsSelector{annot: map[string]string{annotBootInitrd: "/opt/urunc/boot/container-initrd"}}
	assert.False(t, rs.hasContainerBoot(), "both boot annotations are needed")

	// The host boot initrd is not the guest rootfs initrd.
	_, ok := rs.tryInitrd()
	assert.False(t, ok)
}

// Only qemu opens /dev/vhost-vsock for the exec agent. The other monitors
// serve vsock over a unix socket, so a host without the node still boots them.
func TestAgentHostDevices(t *testing.T) {
	t.Parallel()
	vhost := specs.LinuxDevice{Path: vhostVsockDevice, Type: "c", Major: 10, Minor: 241}
	var looked []string
	present := func(path string) (specs.LinuxDevice, error) {
		looked = append(looked, path)
		return vhost, nil
	}
	missing := func(path string) (specs.LinuxDevice, error) {
		looked = append(looked, path)
		return specs.LinuxDevice{}, os.ErrNotExist
	}

	devs, err := agentHostDevices(hypervisors.QemuVmm, present)
	require.NoError(t, err)
	assert.Equal(t, []specs.LinuxDevice{vhost}, devs)

	_, err = agentHostDevices(hypervisors.QemuVmm, missing)
	require.Error(t, err)
	assert.True(t, errors.Is(err, os.ErrNotExist))
	assert.Contains(t, err.Error(), vhostVsockDevice)

	looked = nil
	for _, vmm := range []hypervisors.VmmType{hypervisors.FirecrackerVmm, hypervisors.CloudHypervisorVmm, hypervisors.HviVmm} {
		devs, err = agentHostDevices(vmm, missing)
		require.NoError(t, err, "%s", vmm)
		assert.Empty(t, devs, "%s", vmm)
	}
	assert.Empty(t, looked, "only qemu looks up %s", vhostVsockDevice)
}

func TestAgentTransportInfo(t *testing.T) {
	t.Parallel()
	bundle := t.TempDir()
	monRootfs := filepath.Join(bundle, monitorRootfsDirName)
	transport := func(annot map[string]string) AgentTransport {
		u := &Unikontainer{State: &specs.State{ID: "ctr", Bundle: bundle, Annotations: annot}}
		return u.AgentTransportInfo()
	}

	qemu := transport(map[string]string{annotHypervisor: string(hypervisors.QemuVmm)})
	assert.NotZero(t, qemu.CID)
	assert.Empty(t, qemu.VsockUDS)

	for _, vmm := range []hypervisors.VmmType{hypervisors.FirecrackerVmm, hypervisors.CloudHypervisorVmm} {
		got := transport(map[string]string{annotHypervisor: string(vmm)})
		assert.Equal(t, AgentTransport{CID: got.CID, Root: monRootfs, VsockUDS: constants.AgentVsockUDSPath}, got, "%s", vmm)

		// vAccel over vsock takes the single vsock device, and the agent is
		// reached through its socket.
		got = transport(map[string]string{annotHypervisor: string(vmm), annotVAccel: "vsock"})
		assert.Equal(t, AgentTransport{CID: got.CID, Root: monRootfs, VsockUDS: "/vaccel/vaccel.sock"}, got, "%s", vmm)
	}

	hvi := transport(map[string]string{annotHypervisor: string(hypervisors.HviVmm)})
	assert.Equal(t, AgentTransport{CID: hvi.CID, Root: monRootfs, VsockUDS: constants.AgentVsockUDSPath, Relay: true}, hvi)
}

// /run/urunc is made, and given to the container user, only for a monitor
// that binds a socket there: the agent's vsock socket of a container boot on
// firecracker, cloud-hypervisor or hvi, or a control socket placed there. A
// unikernel, or a container boot on qemu, does without it, so a container
// without CAP_CHOWN still boots there under libcontainer.
func TestNeedsMonitorSockDir(t *testing.T) {
	t.Parallel()
	boot := types.ExecArgs{AgentVsockCID: 42, AgentVsockUDS: constants.AgentVsockUDSPath}
	for _, tc := range []struct {
		name    string
		vmm     hypervisors.VmmType
		args    types.ExecArgs
		control bool
		want    bool
	}{
		{"a container boot on firecracker", hypervisors.FirecrackerVmm, boot, false, true},
		{"a container boot on cloud-hypervisor", hypervisors.CloudHypervisorVmm, boot, false, true},
		{"a container boot on hvi", hypervisors.HviVmm, boot, false, true},
		{"a container boot on qemu", hypervisors.QemuVmm, boot, false, false},
		{"a unikernel on qemu", hypervisors.QemuVmm, types.ExecArgs{}, true, false},
		{"a unikernel on firecracker", hypervisors.FirecrackerVmm, types.ExecArgs{}, false, false},
		{"a control socket there", hypervisors.QemuVmm,
			types.ExecArgs{SocketPath: constants.MonitorSockDir + "/qmp.sock"}, true, true},
		{"a control socket there on a monitor without one", hypervisors.QemuVmm,
			types.ExecArgs{SocketPath: constants.MonitorSockDir + "/qmp.sock"}, false, false},
		{"a control socket elsewhere", hypervisors.FirecrackerVmm,
			types.ExecArgs{SocketPath: "/tmp/fc.sock"}, true, false},
		{"a control socket in a sibling directory", hypervisors.FirecrackerVmm,
			types.ExecArgs{SocketPath: constants.MonitorSockDir + "-x/fc.sock"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, needsMonitorSockDir(tc.vmm, tc.args, tc.control))
		})
	}
}

// A monitor socket directory that already belongs to the container user is
// kept as it is, so a libcontainer monitor without CAP_CHOWN starts in the
// directory "urunc create" made for it. One of another owner is chowned.
func TestMakeSockDirKeepsAnOwnedDir(t *testing.T) {
	t.Parallel()
	me := specs.User{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())} //nolint:gosec
	denied := func(string, int, int) error { return os.ErrPermission }

	dir := filepath.Join(t.TempDir(), "run", "urunc")
	require.NoError(t, makeSockDir(dir, me, denied))
	fi, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, fi.IsDir())

	other := specs.User{UID: me.UID + 1, GID: me.GID}
	err = makeSockDir(dir, other, denied)
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrPermission)
}

// prepareMonitorSockDir makes /run/urunc in the monitor rootfs for the
// container user and does not follow a symlink of that rootfs out of it.
func TestPrepareMonitorSockDir(t *testing.T) {
	t.Parallel()
	me := specs.User{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())} //nolint:gosec

	monRootfs := t.TempDir()
	require.NoError(t, prepareMonitorSockDir(monRootfs, me))
	fi, err := os.Lstat(filepath.Join(monRootfs, constants.MonitorSockDir))
	require.NoError(t, err)
	assert.True(t, fi.IsDir())

	monRootfs = t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(monRootfs, "run")))
	_ = prepareMonitorSockDir(monRootfs, me)
	_, err = os.Lstat(filepath.Join(outside, "urunc"))
	assert.True(t, errors.Is(err, os.ErrNotExist), "a directory was made outside the monitor rootfs")
}
