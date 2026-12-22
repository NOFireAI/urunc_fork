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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/moby/sys/mountinfo"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
	"golang.org/x/sys/unix"
)

func TestParseOverlayOptions(t *testing.T) {
	t.Parallel()

	l, err := parseOverlayOptions("rw,lowerdir=/s/snapshots/3/fs:/s/snapshots/2/fs:/s/snapshots/1/fs," +
		"upperdir=/s/snapshots/4/fs,workdir=/s/snapshots/4/work,uuid=on,userxattr")
	require.NoError(t, err)
	assert.Equal(t, []string{"/s/snapshots/3/fs", "/s/snapshots/2/fs", "/s/snapshots/1/fs"}, l.lowers)
	assert.Equal(t, "/s/snapshots/4/fs", l.upper)
	assert.True(t, l.userxattr)

	l, err = parseOverlayOptions("rw,lowerdir+=/s/snapshots/2/fs,lowerdir+=/s/snapshots/1/fs,upperdir=/s/snapshots/4/fs")
	require.NoError(t, err)
	assert.Equal(t, []string{"/s/snapshots/2/fs", "/s/snapshots/1/fs"}, l.lowers)
	assert.False(t, l.userxattr)

	for _, opts := range []string{
		"rw,upperdir=/s/snapshots/4/fs",
		"rw,lowerdir=/s/snapshots/1/fs",
		// containerd's relative layers for a long list
		"rw,lowerdir=3/fs:2/fs,upperdir=/s/snapshots/4/fs",
		// an escaped colon
		`rw,lowerdir=/s/a\:b,upperdir=/s/snapshots/4/fs`,
	} {
		_, err = parseOverlayOptions(opts)
		assert.Error(t, err, opts)
	}
}

func TestFindOverlayLayout(t *testing.T) {
	t.Parallel()

	all := []*mountinfo.Info{
		{Mountpoint: "/run/c/rootfs", FSType: "overlay", VFSOptions: "rw,lowerdir=/s/snapshots/1/fs,upperdir=/s/snapshots/2/fs"},
		{Mountpoint: "/run/d/rootfs", FSType: "ext4", VFSOptions: "rw"},
	}
	l, err := findOverlayLayout(all, "/run/c/rootfs")
	require.NoError(t, err)
	assert.Equal(t, "/s/snapshots/2/fs", l.upper)

	_, err = findOverlayLayout(all, "/run/d/rootfs")
	assert.ErrorContains(t, err, "overlayfs snapshotter")
	_, err = findOverlayLayout(all, "/run/e/rootfs")
	assert.ErrorContains(t, err, "not a mount point")
}

// The upper disk goes next to the snapshot only in the overlayfs
// snapshotter's own layout. Anything else is refused, not written into.
func TestOverlayBlockDirs(t *testing.T) {
	t.Parallel()

	snap, cache, err := overlayBlockDirs("/var/lib/c/snapshotter/snapshots/42/fs", "")
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/c/snapshotter/snapshots/42", snap)
	assert.Equal(t, "/var/lib/c/snapshotter/urunc-rootfs-cache", cache)

	_, cache, err = overlayBlockDirs("/var/lib/c/snapshotter/snapshots/42/fs", "/srv/cache")
	require.NoError(t, err)
	assert.Equal(t, "/srv/cache", cache)

	for _, upper := range []string{"/var/lib/c/snapshotter/snapshots/42/upper", "/home/u/upper/fs", "/fs"} {
		_, _, err = overlayBlockDirs(upper, "")
		assert.Error(t, err, upper)
	}
}

func TestOverlayBlockVolumes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	data := filepath.Join(dir, "data")
	require.NoError(t, os.Mkdir(proj, 0o755))
	require.NoError(t, os.Mkdir(data, 0o755))
	resolv := filepath.Join(dir, "resolv.conf")
	hosts := filepath.Join(dir, "hosts")
	other := filepath.Join(dir, "other")
	require.NoError(t, os.WriteFile(resolv, []byte("nameserver 10.4.0.1\n"), 0o600))
	require.NoError(t, os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o600))
	require.NoError(t, os.WriteFile(other, []byte("x"), 0o600))

	root := t.TempDir()
	exports, files, err := overlayBlockVolumes(root, []specs.Mount{
		{Type: "proc", Source: "proc", Destination: "/proc"},
		{Type: "bind", Source: proj, Destination: "/work/proj", Options: []string{"rbind", "rw"}},
		{Type: "bind", Source: data, Destination: "/data/", Options: []string{"rbind", "ro"}},
		{Type: "bind", Source: resolv, Destination: "/etc/resolv.conf", Options: []string{"rbind"}},
		{Type: "bind", Source: hosts, Destination: "/etc/hosts", Options: []string{"rbind"}},
		{Type: "bind", Source: other, Destination: "/etc/other", Options: []string{"rbind"}},
	})
	require.NoError(t, err)
	require.Len(t, exports, 2)
	assert.Equal(t, "share0", exports[0].tag)
	assert.Equal(t, "/urunc-shares/0", exports[0].share)
	assert.Equal(t, "/work/proj", exports[0].dest)
	assert.False(t, exports[0].ro)
	assert.Equal(t, "share1", exports[1].tag)
	assert.Equal(t, "/data", exports[1].dest)
	assert.True(t, exports[1].ro)
	assert.Equal(t, []types.InitrdFile{
		{Name: "/urunc-resolv.conf", Data: "nameserver 10.4.0.1\n"},
		{Name: "/urunc-hosts", Data: "127.0.0.1 localhost\n"},
	}, files)

	for _, dest := range []string{"/", "relative", "/a\tb", "/a\nb", "/a\x00b"} {
		_, _, err = overlayBlockVolumes(root, []specs.Mount{{Type: "bind", Source: proj, Destination: dest, Options: []string{"rbind"}}})
		assert.Error(t, err, "%q", dest)
	}
	_, _, err = overlayBlockVolumes(root, []specs.Mount{{Type: "bind", Source: filepath.Join(dir, "missing"), Destination: "/m", Options: []string{"rbind"}}})
	assert.Error(t, err)
}

// The guest init mounts a directory volume before it switches to the new
// root, so the destination reaches it with the symlinks of the image resolved
// in the container rootfs, never against the initrd or the host.
func TestOverlayBlockVolumesResolveImageSymlinks(t *testing.T) {
	t.Parallel()

	src := t.TempDir()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "run"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "var"), 0o755))
	require.NoError(t, os.Symlink("/run", filepath.Join(root, "var", "run")))
	require.NoError(t, os.Symlink("../../../../..", filepath.Join(root, "up")))
	require.NoError(t, os.Symlink("/", filepath.Join(root, "slash")))
	require.NoError(t, os.Symlink("/a\nUID:0", filepath.Join(root, "nl")))

	volume := func(dest string) ([]overlayBlockExport, error) {
		exports, _, err := overlayBlockVolumes(root, []specs.Mount{{Type: "bind", Source: src, Destination: dest, Options: []string{"rbind"}}})
		return exports, err
	}

	exports, err := volume("/var/run/secrets/kubernetes.io/serviceaccount")
	require.NoError(t, err)
	require.Len(t, exports, 1)
	assert.Equal(t, "/run/secrets/kubernetes.io/serviceaccount", exports[0].dest)

	// A symlink out of the rootfs stays inside it, as with runc.
	exports, err = volume("/up/etc")
	require.NoError(t, err)
	assert.Equal(t, "/etc", exports[0].dest)

	// A destination that resolves to the root itself, or to a path
	// /urunc-mounts can not carry, is refused.
	_, err = volume("/slash")
	assert.ErrorContains(t, err, "resolves to \"/\"")
	_, err = volume("/up")
	assert.Error(t, err)
	_, err = volume("/nl/x")
	assert.Error(t, err)
}

func TestOverlayBlockGuestFiles(t *testing.T) {
	t.Parallel()

	vfsd := fakeVirtiofsd(t, true)
	o := &overlayBlockRootfs{
		vfsdConfig:   types.ExtraBinConfig{Path: vfsd, Options: "--cache always --sandbox none"},
		containerUID: 1000,
		containerGID: 1000,
		exports: []overlayBlockExport{
			{tag: "share0", share: "/urunc-shares/0", dest: "/work/proj", owner: bindMountOwner{uid: 1001, gid: 1000}},
			{tag: "share1", share: "/urunc-shares/1", dest: "/data", ro: true, owner: bindMountOwner{uid: 1000, gid: 1000}},
		},
		files: []types.InitrdFile{{Name: "/urunc-hosts", Data: "127.0.0.1 localhost\n"}},
	}
	exports, cmds := o.virtiofsExports()
	assert.Equal(t, []types.VirtiofsExport{
		{Tag: "share0", Socket: "/tmp/vfs-share0.sock"},
		{Tag: "share1", Socket: "/tmp/vfs-share1.sock"},
	}, exports)
	assert.Equal(t, [][]string{
		{vfsd, "--socket-path=/tmp/vfs-share0.sock", "--shared-dir", "/urunc-shares/0",
			"--cache", "always", "--sandbox", "none", "--translate-uid", "map:1000:1001:1"},
		{vfsd, "--socket-path=/tmp/vfs-share1.sock", "--shared-dir", "/urunc-shares/1",
			"--cache", "always", "--sandbox", "none"},
	}, cmds)
	// Exec waits for each daemon's socket before the monitor starts.
	for i, c := range cmds {
		assert.Equal(t, exports[i].Socket, vhostSocketPath(c))
	}
	// A virtiofsd older than 1.13 gets no id translation.
	old := *o
	old.vfsdConfig.Path = fakeVirtiofsd(t, false)
	_, cmds = old.virtiofsExports()
	assert.NotContains(t, cmds[0], "--translate-uid")

	// Under a rootless containerd, a volume owned by the namespace's root, the
	// user who started it, is mapped onto, and virtiofsd keeps no capability.
	rootless := *o
	rootless.exports = []overlayBlockExport{{tag: "share0", share: "/urunc-shares/0", dest: "/work/proj", owner: bindMountOwner{}}}
	rootless.root = nsRoot{uid: true, gid: true}
	_, cmds = rootless.virtiofsExports()
	assert.Equal(t, []string{vfsd, "--socket-path=/tmp/vfs-share0.sock", "--shared-dir", "/urunc-shares/0",
		"--cache", "always", "--sandbox", "none",
		"--translate-uid", "map:1000:0:1", virtiofsdNoFileHandles, virtiofsdNoCaps, "--translate-gid", "map:1000:0:1"}, cmds[0])
	// virtiofsd takes the last --inode-file-handles, so urunc's comes after the
	// one of the configured options.
	handles := rootless
	handles.vfsdConfig.Options = "--cache always --sandbox none --inode-file-handles=prefer"
	_, cmds = handles.virtiofsExports()
	assert.Equal(t, []string{"--inode-file-handles=prefer",
		"--translate-uid", "map:1000:0:1", virtiofsdNoFileHandles, virtiofsdNoCaps, "--translate-gid", "map:1000:0:1"}, cmds[0][8:])
	// The same volume under a rootful containerd is root's, and gets no map.
	rootful := rootless
	rootful.root = nsRoot{}
	_, cmds = rootful.virtiofsExports()
	assert.NotContains(t, cmds[0], "--translate-uid")
	assert.NotContains(t, cmds[0], virtiofsdNoCaps)

	assert.Equal(t, []types.InitrdFile{
		{Name: "/urunc-rootfs-lower", Data: "block:disk0:ext4\n"},
		{Name: "/urunc-rootfs-upper", Data: "block:disk1\n"},
		{Name: "/urunc-mounts", Data: "share0\t/work/proj\trw\nshare1\t/data\tro\n"},
		{Name: "/urunc-hosts", Data: "127.0.0.1 localhost\n"},
	}, o.initrdFiles())

	blocks, err := o.getBlockDevs()
	require.NoError(t, err)
	assert.Equal(t, []types.BlockDevParams{
		{ID: "disk0", Source: overlayBlockLowerPath, ReadOnly: true},
		{ID: "disk1", Source: overlayBlockUpperPath},
	}, blocks)

	// A read-only volume is a read-only bind in the monitor rootfs, so
	// virtiofsd cannot write it whatever the guest asks.
	o.lower, o.upper = "/cache/k.ext4", "/snap/42/urunc-rootfs-upper.ext4"
	o.bootKernelHost, o.bootInitrdHost = "/boot/bzImage", "/boot/initrd"
	o.exports[0].source, o.exports[1].source = "/home/u/proj", "/srv/data"
	mounts, _, err := o.getMounts()
	require.NoError(t, err)
	byDest := map[string]specs.Mount{}
	for _, m := range mounts {
		byDest[m.Destination] = m
	}
	assert.Contains(t, byDest[overlayBlockLowerPath].Options, "ro")
	assert.NotContains(t, byDest[overlayBlockUpperPath].Options, "ro")
	assert.Contains(t, byDest["/urunc-shares/1"].Options, "ro")
	assert.NotContains(t, byDest["/urunc-shares/0"].Options, "ro")
	assert.Equal(t, "/srv/data", byDest["/urunc-shares/1"].Source)
	assert.Contains(t, byDest, vfsd)
}

func requireMke2fs(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/usr/sbin/mke2fs", "/sbin/mke2fs"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("mke2fs is not installed")
	return ""
}

// The lower is built once per list of layers, and concurrent containers of
// one image build it once.
func TestEnsureLowerImage(t *testing.T) {
	t.Parallel()
	mke2fs := requireMke2fs(t)

	layer := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(layer, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(layer, "etc", "os-release"), []byte("ID=test\n"), 0o600))
	cache := filepath.Join(t.TempDir(), "cache")
	l := overlayLayout{lowers: []string{layer}, upper: "/unused"}

	var wg sync.WaitGroup
	disks := make([]string, 4)
	errs := make([]error, 4)
	for i := range disks {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			disks[i], errs[i] = ensureLowerImage(mke2fs, cache, l)
		}(i)
	}
	wg.Wait()
	for i := range disks {
		require.NoError(t, errs[i])
		assert.Equal(t, disks[0], disks[i])
	}
	info, err := os.Stat(disks[0])
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o444), info.Mode().Perm())
	info, err = os.Stat(cache)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "other users can reach the cache")
	entries, err := os.ReadDir(cache)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".tmp", "staging file left behind")
	}

	if out, err := exec.Command("debugfs", "-R", "cat /etc/os-release", disks[0]).CombinedOutput(); err == nil { //nolint:gosec // G204: reads the image this test built
		assert.Contains(t, string(out), "ID=test")
	}

	// The image is removed, and the next image's build drops its lower.
	rec := strings.TrimSuffix(disks[0], ".ext4") + lowerLayersExt
	data, err := os.ReadFile(rec)
	require.NoError(t, err)
	id, err := layerIdentity(layer)
	require.NoError(t, err)
	assert.Equal(t, layer+"\t"+id+"\n", string(data))
	require.NoError(t, os.RemoveAll(layer))
	other := t.TempDir()
	_, err = ensureLowerImage(mke2fs, cache, overlayLayout{lowers: []string{other}, upper: "/unused"})
	require.NoError(t, err)
	assert.NoFileExists(t, disks[0])
	assert.NoFileExists(t, rec)
}

// A cache that other users can search is made root's alone, also when its
// image is already built.
func TestEnsureLowerImageRestrictsCache(t *testing.T) {
	t.Parallel()

	cache := filepath.Join(t.TempDir(), "cache")
	require.NoError(t, os.Mkdir(cache, 0o711))
	require.NoError(t, os.Chmod(cache, 0o711))
	l := overlayLayout{lowers: []string{t.TempDir()}, upper: "/unused"}
	key, _, err := lowerImageKey(l.lowers)
	require.NoError(t, err)
	disk := filepath.Join(cache, key+".ext4")
	require.NoError(t, os.WriteFile(disk, nil, 0o444)) //nolint:gosec // the mode ensureLowerImage gives a cached image

	got, err := ensureLowerImage("/nonexistent/mke2fs", cache, l)
	require.NoError(t, err)
	assert.Equal(t, disk, got)
	info, err := os.Stat(cache)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	notDir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notDir, nil, 0o600))
	_, err = ensureLowerImage("/nonexistent/mke2fs", notDir, l)
	assert.Error(t, err)
}

// An image whose layers containerd removed loses its lower; one still in
// use, one without a record and the one being built keep theirs.
func TestPruneLowerImages(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	present := t.TempDir()
	gone := filepath.Join(t.TempDir(), "removed-layer")
	entry := func(key string, layers ...string) string {
		disk := filepath.Join(cache, key+".ext4")
		require.NoError(t, os.WriteFile(disk, []byte("ext4"), 0o400))
		if layers != nil {
			rec := strings.Join(layers, "\n") + "\n"
			require.NoError(t, os.WriteFile(filepath.Join(cache, key+lowerLayersExt), []byte(rec), 0o600))
		}
		return disk
	}
	inUse := entry("inuse", present)
	stale := entry("stale", present, gone)
	legacy := entry("legacy")
	building := entry("building", gone)
	// A record urunc did not write (a relative or unclean path) keeps its image.
	foreign := entry("foreign", "removed-layer", gone+"/../removed-layer")
	orphan := filepath.Join(cache, "orphan"+lowerLayersExt)
	require.NoError(t, os.WriteFile(orphan, []byte(gone+"\n"), 0o600))
	// A record with identities keeps its image while every layer has the
	// recorded identity, and loses it once a layer was made again.
	id, err := layerIdentity(present)
	require.NoError(t, err)
	current := entry("current", present+"\t"+id)
	replaced := entry("replaced", present+"\t1:0.000000000")

	pruneLowerImages(cache, "building")

	assert.FileExists(t, current)
	assert.NoFileExists(t, replaced)
	assert.NoFileExists(t, filepath.Join(cache, "replaced"+lowerLayersExt))

	assert.FileExists(t, inUse)
	assert.FileExists(t, legacy)
	assert.FileExists(t, building)
	assert.FileExists(t, foreign)
	assert.NoFileExists(t, stale)
	assert.NoFileExists(t, filepath.Join(cache, "stale"+lowerLayersExt))
	assert.NoFileExists(t, orphan)
}

// A layer directory that is made again under the same path, as containerd
// reuses its snapshot ids after its state was removed, is another image: the
// old image is not served for it, and is pruned.
func TestEnsureLowerImageReplacedLayer(t *testing.T) {
	t.Parallel()
	mke2fs := requireMke2fs(t)

	layer := filepath.Join(t.TempDir(), "snapshots", "1", "fs")
	write := func(id string) {
		require.NoError(t, os.MkdirAll(filepath.Join(layer, "etc"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(layer, "etc", "os-release"), []byte("ID="+id+"\n"), 0o600))
	}
	cache := filepath.Join(t.TempDir(), "cache")
	l := overlayLayout{lowers: []string{layer}, upper: "/unused"}

	write("old")
	before, err := ensureLowerImage(mke2fs, cache, l)
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(layer))
	// The change time has the kernel's coarse clock resolution.
	time.Sleep(50 * time.Millisecond)
	write("new")
	after, err := ensureLowerImage(mke2fs, cache, l)
	require.NoError(t, err)
	assert.NotEqual(t, before, after, "the image of the removed layer was served")
	assert.NoFileExists(t, before)

	if out, err := exec.Command("debugfs", "-R", "cat /etc/os-release", after).CombinedOutput(); err == nil { //nolint:gosec // G204: reads the image this test built
		assert.Contains(t, string(out), "ID=new")
	}
}

// fakeMke2fs returns a script that stands for mke2fs: it writes the source
// directory it was given (-d) into the image, its next to last argument.
func fakeMke2fs(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mke2fs")
	script := `#!/bin/sh
src=; prev=; last=
while [ $# -gt 0 ]; do
	[ "$1" = -d ] && src=$2
	prev=$last; last=$1; shift
done
echo "$src" > "$prev"
`
	require.NoError(t, os.WriteFile(path, []byte(script), 0o700)) //nolint:gosec // the fake mke2fs must be executable
	return path
}

// A build killed with urunc create leaves its staging file and the directory
// of its overlay behind. The next build, under the lock, removes them.
func TestEnsureLowerImageClearsAStaleBuild(t *testing.T) {
	t.Parallel()

	layer := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	require.NoError(t, os.Mkdir(cache, 0o700))
	l := overlayLayout{lowers: []string{layer}, upper: "/unused"}
	key, _, err := lowerImageKey(l.lowers)
	require.NoError(t, err)
	disk := filepath.Join(cache, key+".ext4")
	require.NoError(t, os.Mkdir(disk+".mnt", 0o700))
	require.NoError(t, os.WriteFile(disk+".tmp", []byte("half"), 0o600))

	got, err := ensureLowerImage(fakeMke2fs(t), cache, l)
	require.NoError(t, err)
	assert.Equal(t, disk, got)
	data, err := os.ReadFile(disk)
	require.NoError(t, err)
	assert.Equal(t, layer+"\n", string(data))
	assert.NoDirExists(t, disk+".mnt")
	assert.NoFileExists(t, disk+".tmp")
}

// The overlays that killed builds left mounted, one per build, are unmounted
// before the next build mounts its own, and two or more layers make one image.
func TestEnsureLowerImageUnmountsAStaleOverlay(t *testing.T) {
	t.Parallel()
	if os.Getuid() != 0 {
		t.Skip("mounting needs root")
	}
	mke2fs := requireMke2fs(t)

	lower, upper := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(lower, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(lower, "etc", "os-release"), []byte("ID=lower\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(upper, "app"), []byte("app\n"), 0o600))
	cache := filepath.Join(t.TempDir(), "cache")
	require.NoError(t, os.Mkdir(cache, 0o700))
	// overlayfs lists the upper layer first.
	l := overlayLayout{lowers: []string{upper, lower}, upper: "/unused"}
	key, _, err := lowerImageKey(l.lowers)
	require.NoError(t, err)
	disk := filepath.Join(cache, key+".ext4")
	mnt := disk + ".mnt"
	require.NoError(t, os.Mkdir(mnt, 0o700))
	for range 2 {
		require.NoError(t, unix.Mount("tmpfs", mnt, "tmpfs", 0, "size=1m"))
	}
	t.Cleanup(func() {
		for range 3 {
			_ = unix.Unmount(mnt, unix.MNT_DETACH)
		}
	})

	got, err := ensureLowerImage(mke2fs, cache, l)
	require.NoError(t, err)
	assert.Equal(t, disk, got)
	assert.NoDirExists(t, mnt)
	for _, f := range []string{"/etc/os-release", "/app"} {
		if out, err := exec.Command("debugfs", "-R", "cat "+f, disk).CombinedOutput(); err == nil { //nolint:gosec // G204: reads the image this test built
			assert.NotContains(t, string(out), "File not found", f)
		}
	}
}

// A second build of one image waits for the first under the lock and takes
// the image it built.
func TestEnsureLowerImageWaitsForTheBuild(t *testing.T) {
	t.Parallel()

	cache := filepath.Join(t.TempDir(), "cache")
	require.NoError(t, os.Mkdir(cache, 0o700))
	l := overlayLayout{lowers: []string{t.TempDir()}, upper: "/unused"}
	key, _, err := lowerImageKey(l.lowers)
	require.NoError(t, err)
	disk := filepath.Join(cache, key+".ext4")
	unlock, err := lockPath(disk + ".lock")
	require.NoError(t, err)

	type result struct {
		disk string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		got, err := ensureLowerImage("/nonexistent/mke2fs", cache, l)
		done <- result{got, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("the build did not wait for the lock: %v", r)
	case <-time.After(200 * time.Millisecond):
	}
	require.NoError(t, os.WriteFile(disk, nil, 0o444)) //nolint:gosec // the mode ensureLowerImage gives a cached image
	unlock()
	r := <-done
	require.NoError(t, r.err)
	assert.Equal(t, disk, r.disk)
}

// mke2fs dies with urunc, whose caller kills it at its deadline.
func TestMke2fsDiesWithURunc(t *testing.T) {
	t.Parallel()
	cmd := mke2fsCommand("/sbin/mke2fs", "-q")
	require.NotNil(t, cmd.SysProcAttr)
	assert.Equal(t, syscall.SIGKILL, cmd.SysProcAttr.Pdeathsig)
}

func TestEnsureUpperImage(t *testing.T) {
	t.Parallel()
	mke2fs := requireMke2fs(t)

	snap := t.TempDir()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) //nolint:gosec // G115: Linux uids and gids are 32-bit
	disk, err := ensureUpperImage(mke2fs, snap, uid, gid)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(snap, overlayBlockUpperName), disk)
	info, err := os.Stat(disk)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Equal(t, int64(16)<<30, info.Size(), "16 GiB apparent")

	// A second boot of the container reuses it, with what the guest wrote.
	require.NoError(t, os.WriteFile(disk, []byte("kept"), 0o600))
	again, err := ensureUpperImage(mke2fs, snap, uid, gid)
	require.NoError(t, err)
	got, err := os.ReadFile(again)
	require.NoError(t, err)
	assert.Equal(t, "kept", string(got))
}

func TestOverlayBlockSelection(t *testing.T) {
	t.Parallel()

	boot := map[string]string{
		annotBootKernel:  "/opt/urunc/boot/bzImage",
		annotBootInitrd:  "/opt/urunc/boot/container-initrd",
		annotMountRootfs: "true",
		annotRootfsMode:  RootfsModeOverlayBlock,
	}
	linux, err := unikernels.New(unikernels.LinuxUnikernel)
	require.NoError(t, err)
	rs := &rootfsSelector{annot: boot, cntrRootfs: "/run/c/rootfs", unikernel: linux}
	res, err := rs.overlayBlock()
	require.NoError(t, err)
	assert.Equal(t, rootfsOverlayBlock, res.Type)
	assert.Equal(t, "/run/c/rootfs", res.MountedPath)
	assert.Equal(t, "ext4", res.FsType)

	noBoot := map[string]string{annotMountRootfs: "true", annotRootfsMode: RootfsModeOverlayBlock}
	_, err = (&rootfsSelector{annot: noBoot, unikernel: linux}).overlayBlock()
	assert.Error(t, err)
}

// The guest writes the upper disk of an overlay-block root, which outlives the
// boot, so a cloud-hypervisor that cannot be told the disk is raw, one older
// than v51.0, is refused. The test is not parallel, since a fork of another
// test could keep a script open for writing and make its exec fail with
// ETXTBSY.
func TestOverlayBlockNeedsRawDiskType(t *testing.T) {
	boot := map[string]string{
		annotBootKernel:  "/opt/urunc/boot/bzImage",
		annotBootInitrd:  "/opt/urunc/boot/container-initrd",
		annotMountRootfs: "true",
		annotRootfsMode:  RootfsModeOverlayBlock,
	}
	linux, err := unikernels.New(unikernels.LinuxUnikernel)
	require.NoError(t, err)
	dir := t.TempDir()
	for version, refused := range map[string]bool{"v50.0": true, "v54.0": false} {
		bin := filepath.Join(dir, "cloud-hypervisor-"+version)
		require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho cloud-hypervisor "+version+"\n"), 0o700)) //nolint:gosec // the fake monitor must be executable
		vmm, err := hypervisors.NewVMM(hypervisors.CloudHypervisorVmm, map[string]types.MonitorConfig{
			string(hypervisors.CloudHypervisorVmm): {BinaryPath: bin},
		})
		require.NoError(t, err)
		rs := &rootfsSelector{annot: boot, cntrRootfs: "/run/c/rootfs", unikernel: linux, vmm: vmm}
		_, err = rs.overlayBlock()
		if refused {
			assert.ErrorContains(t, err, annotRootfsMode+"="+RootfsModeOverlayBlock+": cloud-hypervisor "+bin+" is v50.0")
			assert.ErrorContains(t, err, "needs v51.0 or newer")
		} else {
			assert.NoError(t, err)
		}
	}
}

func TestValidateRootfsMode(t *testing.T) {
	t.Parallel()

	for _, mon := range []hypervisors.VmmType{hypervisors.HviVmm, hypervisors.CloudHypervisorVmm, hypervisors.QemuVmm} {
		config := getConfigFromSpec(containerBootSpec(map[string]string{
			annotHypervisor: string(mon),
			annotRootfsMode: RootfsModeOverlayBlock,
		}))
		require.NoError(t, config.validateValues(), mon)
		assert.Equal(t, RootfsModeOverlayBlock, config.Map()[annotRootfsMode], "the mode must reach the state")
	}

	config := getConfigFromSpec(containerBootSpec(map[string]string{
		annotHypervisor: string(hypervisors.FirecrackerVmm),
		annotRootfsMode: RootfsModeOverlayBlock,
	}))
	assert.ErrorContains(t, config.validateValues(), "rootfsMode")

	config = getConfigFromSpec(containerBootSpec(map[string]string{annotRootfsMode: "overlay"}))
	assert.ErrorContains(t, config.validateValues(), "rootfsMode")

	config = getConfigFromSpec(&specs.Spec{Annotations: map[string]string{
		annotType:       unikernels.LinuxUnikernel,
		annotHypervisor: string(hypervisors.QemuVmm),
		annotBinary:     "/kernel",
		annotRootfsMode: RootfsModeOverlayBlock,
	}})
	assert.ErrorContains(t, config.validateValues(), "generic container boot")
}

// mount(2) takes one page of options, the terminating NUL included. A list of
// layers that does not fit is refused, never cut short.
func TestLegacyOverlayOptions(t *testing.T) {
	t.Parallel()
	opts, err := legacyOverlayOptions(overlayLayout{lowers: []string{"/l/2", "/l/1"}, userxattr: true}, 4096)
	require.NoError(t, err)
	assert.Equal(t, "lowerdir=/l/2:/l/1,userxattr", opts)

	// lowerdir=/a:/b is 14 bytes, which fits a page of 15 and not one of 14.
	l := overlayLayout{lowers: []string{"/a", "/b"}}
	_, err = legacyOverlayOptions(l, 15)
	require.NoError(t, err)
	_, err = legacyOverlayOptions(l, 14)
	require.ErrorContains(t, err, "lowerdir+")

	// 60 layers of containerd's overlayfs snapshotter pass a 4 KiB page.
	var many overlayLayout
	for i := range 60 {
		many.lowers = append(many.lowers, fmt.Sprintf("/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/%d/fs", 1000+i))
	}
	_, err = legacyOverlayOptions(many, 4096)
	require.Error(t, err)
	assert.ErrorContains(t, err, "the 60 image layers take")
}

// More layers than one page of mount(2) options can name are mounted, each
// as a lowerdir+, with the top layer first.
func TestMountLayersManyLayers(t *testing.T) {
	t.Parallel()
	if os.Getuid() != 0 {
		t.Skip("mounting needs root")
	}
	root := t.TempDir()
	var l overlayLayout
	for i := range 80 {
		dir := filepath.Join(root, fmt.Sprintf("snapshots-of-an-image-with-many-layers-%03d", i), "fs")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("layer-%03d", i)), nil, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "top"), []byte(strconv.Itoa(i)), 0o600))
		l.lowers = append(l.lowers, dir)
	}
	_, err := legacyOverlayOptions(l, unix.Getpagesize())
	require.Error(t, err, "the layers fit in mount(2) options")

	target := filepath.Join(root, "mnt")
	require.NoError(t, os.Mkdir(target, 0o700))
	if err := mountLayersFsconfig(target, l); err != nil {
		t.Skipf("the kernel takes no lowerdir+: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })
	for i := range 80 {
		assert.FileExists(t, filepath.Join(target, fmt.Sprintf("layer-%03d", i)))
	}
	top, err := os.ReadFile(filepath.Join(target, "top"))
	require.NoError(t, err)
	assert.Equal(t, "0", string(top))
	assert.Error(t, os.WriteFile(filepath.Join(target, "new"), nil, 0o600), "the overlay is writable")
}
