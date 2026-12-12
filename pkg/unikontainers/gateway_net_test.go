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
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/network"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

func TestGatewayNet(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "gw.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	u := &Unikontainer{State: &specs.State{ID: "abc123", Annotations: map[string]string{
		annotNetSocket:  sock,
		annotNetAddress: "10.87.0.10/24",
		annotNetGateway: "10.87.0.1",
	}}}
	got, err := u.gatewayNet()
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, types.NetDevParams{
		IP:         "10.87.0.10",
		Mask:       "255.255.255.0",
		Gateway:    "10.87.0.1",
		MAC:        gatewayMAC("abc123"),
		UnixSocket: constants.NetGatewaySocketPath,
	}, *got)

	// Without the annotation there is no gateway.
	none := &Unikontainer{State: &specs.State{ID: "abc123", Annotations: map[string]string{}}}
	got, err = none.gatewayNet()
	assert.NoError(t, err)
	assert.Nil(t, got)

	// hvi would boot a guest on a missing socket with no way out, so the
	// create fails, and on a path that is no socket as well.
	u.State.Annotations[annotNetSocket] = filepath.Join(t.TempDir(), "missing.sock")
	_, err = u.gatewayNet()
	assert.ErrorIs(t, err, os.ErrNotExist)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	u.State.Annotations[annotNetSocket] = file
	_, err = u.gatewayNet()
	assert.ErrorContains(t, err, "is not a socket")
}

// Every guest on a gateway gets a MAC of its own, locally administered and
// unicast, and the same one for the same container.
func TestGatewayMAC(t *testing.T) {
	a, b := gatewayMAC("abc123"), gatewayMAC("abc124")
	assert.NotEqual(t, a, b)
	assert.Equal(t, a, gatewayMAC("abc123"))
	for _, s := range []string{a, b} {
		mac, err := net.ParseMAC(s)
		require.NoError(t, err)
		assert.Equal(t, byte(0x02), mac[0]&0x03, "%s must be locally administered and unicast", s)
	}
}

// guestNet hands back a gateway's network as it is: it sets nothing up in
// the network namespace, and only warns about an interface it finds there.
func TestGuestNetOnAGateway(t *testing.T) {
	stubNetworkManager(t, nil, errors.New("the network manager must not be used on a gateway"))
	orig := containerIface
	t.Cleanup(func() { containerIface = orig })
	looked := false
	containerIface = func() (network.Interface, error) {
		looked = true
		return network.Interface{Interface: "eth0", IP: "10.44.0.5"}, nil
	}

	gw := &types.NetDevParams{IP: "10.87.0.10", UnixSocket: constants.NetGatewaySocketPath}
	got, err := guestNet(gw, true, "static", 0, 0)
	require.NoError(t, err)
	assert.Equal(t, *gw, got)
	assert.True(t, looked, "guestNet should look for an interface to warn about")

	// Without a gateway, the network manager sets the network up.
	_, err = guestNet(nil, true, "static", 0, 0)
	assert.ErrorContains(t, err, "must not be used on a gateway")
}

// A socket's place taken by a symlink is refused at create, and so, at
// mount time, is anything that is not a socket, the symlink included,
// before anything is mounted.
func TestGatewaySocketRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "gw.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	link := filepath.Join(dir, "link.sock")
	require.NoError(t, os.Symlink(sock, link))

	u := &Unikontainer{State: &specs.State{ID: "abc123", Annotations: map[string]string{
		annotNetSocket:  link,
		annotNetAddress: "10.87.0.10/24",
		annotNetGateway: "10.87.0.1",
	}}}
	_, err = u.gatewayNet()
	assert.ErrorContains(t, err, "is not a socket")

	gwFile := func(src string) hostFileMount {
		return hostFileMount{Source: src, Destination: constants.NetGatewaySocketPath, Socket: true}
	}
	monRootfs := t.TempDir()
	assert.ErrorContains(t, mountHostFile(monRootfs, gwFile(link)), "is not a socket")
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	assert.ErrorContains(t, mountHostFile(monRootfs, gwFile(file)), "is not a socket")
	assert.ErrorIs(t, mountHostFile(monRootfs, gwFile(filepath.Join(dir, "missing.sock"))), os.ErrNotExist)
	// A directory above the socket that is a symlink is refused too, on
	// both launch paths.
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o700))
	l2, err := net.Listen("unix", filepath.Join(realDir, "gw.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l2.Close() })
	require.NoError(t, os.Symlink(realDir, filepath.Join(dir, "net")))
	viaLink := filepath.Join(dir, "net", "gw.sock")
	assert.ErrorIs(t, mountHostFile(monRootfs, gwFile(viaLink)), unix.ENOTDIR)
	assert.ErrorIs(t, MountHostFilesHook([]string{monRootfs, "socket", viaLink, constants.NetGatewaySocketPath}), unix.ENOTDIR)
	_, err = os.Stat(filepath.Join(monRootfs, constants.NetGatewaySocketPath))
	assert.ErrorIs(t, err, os.ErrNotExist, "nothing is mounted for a refused socket")
}

// openNoSymlinks reaches a path with no symlink, and opens a symlink at the
// last component itself.
func TestOpenNoSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	file := filepath.Join(dir, "a", "file")
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "b")))
	require.NoError(t, os.Symlink(file, filepath.Join(dir, "a", "last")))

	fd, err := openNoSymlinks(file)
	require.NoError(t, err)
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &st))
	unix.Close(fd)
	assert.Equal(t, uint32(unix.S_IFREG), st.Mode&unix.S_IFMT)

	fd, err = openNoSymlinks(filepath.Join(dir, "a", "last"))
	require.NoError(t, err)
	require.NoError(t, unix.Fstat(fd, &st))
	unix.Close(fd)
	assert.Equal(t, uint32(unix.S_IFLNK), st.Mode&unix.S_IFMT)

	_, err = openNoSymlinks(filepath.Join(dir, "b", "file"))
	assert.ErrorIs(t, err, unix.ENOTDIR)
	_, err = openNoSymlinks("relative/file")
	assert.Error(t, err)
	_, err = openNoSymlinks(dir + "/a/../a/file")
	assert.Error(t, err)
}

// The kernel and the boot initrd of a generic container boot are refused
// through a directory that is a symlink, as a user who owns a directory of
// their path could swap one in between create and start, and so is anything
// but a regular file. Nothing is mounted for a refused file.
func TestBootFilesRefuseASymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(realDir, "bzImage"), []byte("kernel"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(realDir, "initrd"), []byte("initrd"), 0o600))
	require.NoError(t, os.Symlink(realDir, filepath.Join(dir, "boot")))
	monRootfs := t.TempDir()

	for _, tc := range []struct{ dest, name, key string }{
		{constants.ContainerBootKernelPath, "bzImage", annotBootKernel},
		{constants.ContainerBootInitrdPath, "initrd", annotBootInitrd},
	} {
		viaLink := filepath.Join(dir, "boot", tc.name)
		err := mountHostFile(monRootfs, hostFileMount{Source: viaLink, Destination: tc.dest})
		assert.ErrorIs(t, err, unix.ENOTDIR)
		assert.ErrorContains(t, err, tc.key)
		assert.ErrorIs(t, MountHostFilesHook([]string{monRootfs, "file", viaLink, tc.dest}), unix.ENOTDIR)

		err = mountHostFile(monRootfs, hostFileMount{Source: realDir, Destination: tc.dest})
		assert.ErrorContains(t, err, "is not a regular file")
		_, err = os.Stat(filepath.Join(monRootfs, tc.dest))
		assert.ErrorIs(t, err, os.ErrNotExist, "nothing is mounted for a refused file")
	}
}

// The boot files leave the mounts of a rootfs builder for the host files,
// and the other mounts stay in order.
func TestSplitHostFiles(t *testing.T) {
	mounts := []specs.Mount{
		bindMount("/usr/libexec/virtiofsd", "/usr/libexec/virtiofsd", true, true),
		bindMount("/opt/urunc/bzImage", constants.ContainerBootKernelPath, true, true, "nodev", "nosuid", "noexec"),
		bindMount("/opt/urunc/initrd", constants.ContainerBootInitrdPath, true, true, "nodev", "nosuid", "noexec"),
		tmpfsMount("/tmp", "64m"),
	}
	rest, files := splitHostFiles(mounts)
	assert.Equal(t, []specs.Mount{mounts[0], mounts[3]}, rest)
	assert.Equal(t, []hostFileMount{
		{Source: "/opt/urunc/bzImage", Destination: constants.ContainerBootKernelPath},
		{Source: "/opt/urunc/initrd", Destination: constants.ContainerBootInitrdPath},
	}, files)
}

// As root, the host files are mounted in the monitor rootfs, through
// MountHostFilesHook as libcontainer runs it.
func TestMountHostFilesHook(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to mount")
	}
	dir, err := os.MkdirTemp("", "urunc-gw")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	sock := filepath.Join(dir, "gw.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	kernel := filepath.Join(dir, "bzImage")
	require.NoError(t, os.WriteFile(kernel, []byte("kernel"), 0o600))

	monRootfs := t.TempDir()
	files := []hostFileMount{
		{Source: kernel, Destination: constants.ContainerBootKernelPath},
		{Source: sock, Destination: constants.NetGatewaySocketPath, Socket: true},
	}
	require.NoError(t, MountHostFilesHook(mountHostFilesArgs(monRootfs, files)))
	for _, f := range files {
		target := filepath.Join(monRootfs, f.Destination)
		t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })
	}
	info, err := os.Stat(filepath.Join(monRootfs, constants.NetGatewaySocketPath))
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type())
	data, err := os.ReadFile(filepath.Join(monRootfs, constants.ContainerBootKernelPath))
	require.NoError(t, err)
	assert.Equal(t, "kernel", string(data))
	err = os.WriteFile(filepath.Join(monRootfs, constants.ContainerBootKernelPath), nil, 0o600)
	assert.ErrorIs(t, err, unix.EROFS, "the boot files are mounted read-only")

	assert.ErrorContains(t, MountHostFilesHook([]string{monRootfs}), "three arguments per file")
	assert.ErrorContains(t, MountHostFilesHook([]string{"rootfs", "socket", sock, constants.NetGatewaySocketPath}), "not an absolute path")
	assert.ErrorContains(t, MountHostFilesHook([]string{monRootfs, "dir", sock, constants.NetGatewaySocketPath}), "unknown kind")
	assert.ErrorContains(t, MountHostFilesHook([]string{monRootfs, "file", kernel, "/etc/passwd"}), "not a destination")
}

// The monitor spec of both launch paths carries the gateway's network.
// libcontainer's spec has no mount of the socket, which the mount-host-files
// hook mounts instead (see TestBuildContainerConfigMountHostFilesHook).
func TestMonitorSpecsCarryTheGateway(t *testing.T) {
	gw := &types.NetDevParams{IP: "10.87.0.10", UnixSocket: constants.NetGatewaySocketPath}
	monRes := monitorResources{GatewayNet: gw, HostFiles: []hostFileMount{
		{Source: "/run/user/1000/gw.sock.qemu", Destination: constants.NetGatewaySocketPath, Socket: true},
	}}

	u, rootfsParams := newSpecUnikontainer(t, t.TempDir())
	got := u.buildMonitorSpec(rootfsParams, monRes)
	assert.Equal(t, gw, got.GatewayNet)
	assert.Nil(t, u.buildMonitorSpec(rootfsParams, monitorResources{}).GatewayNet)

	monSpec := monitorOCISpec(u.Spec, monRes, rootfsParams)
	for _, m := range monSpec.Mounts {
		assert.NotEqual(t, constants.NetGatewaySocketPath, m.Destination)
	}
}

// A monitor without a tap gets neither the tun device nor the capability a
// tap needs, which is what InitialSetup asks for when the guest is on a
// gateway.
func TestNoTapNoTunNoNetAdmin(t *testing.T) {
	devs, err := getMonitorDevices(false, false)
	require.NoError(t, err)
	for _, d := range devs {
		assert.NotEqual(t, "/dev/net/tun", d.Path)
	}
	caps := monitorCapabilities(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{
		Bounding: []string{"CAP_CHOWN"}, Effective: []string{"CAP_CHOWN"}, Permitted: []string{"CAP_CHOWN"},
	}}}, false)
	require.NotNil(t, caps)
	assert.NotContains(t, caps.Ambient, "CAP_NET_ADMIN")
	assert.NotContains(t, caps.Bounding, "CAP_NET_ADMIN")
}
