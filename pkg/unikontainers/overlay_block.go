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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"
	"github.com/moby/sys/mountinfo"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

const (
	// The disks and the exports of an overlay-block root inside the
	// monitor rootfs.
	overlayBlockLowerPath = "/urunc-disks/rootfs-lower.ext4"
	overlayBlockUpperPath = "/urunc-disks/rootfs-upper.ext4"
	overlayBlockShareDir  = "/urunc-shares"
	// overlayBlockUpperName is the upper disk, kept in the container's
	// snapshot directory so that it lives as long as the container: it
	// survives a stop and goes when containerd removes the snapshot. It sits
	// next to the snapshot's fs directory, the overlay upperdir, since a file
	// there would show in the container's rootfs and in a commit of it. The
	// snapshotter's usage of the writable layer measures fs alone, so the
	// guest's writes are not in a pod's ephemeral-storage accounting.
	overlayBlockUpperName = "urunc-rootfs-upper.ext4"
	// overlayBlockUpperSize is the apparent size of the upper disk. The file
	// is sparse, so it costs only what the guest writes, and it caps what
	// one container can add on top of its image.
	overlayBlockUpperSize = "16G"
	// overlayBlockCacheName is the default directory of the lower images,
	// next to the overlayfs snapshotter's snapshots.
	overlayBlockCacheName = "urunc-rootfs-cache"
	// The guest finds the disks by these serials. The lower is the first
	// disk and the upper the second, on every monitor.
	overlayBlockLowerSerial = "disk0"
	overlayBlockUpperSerial = "disk1"
	ext4BlockSize           = 4096
)

// overlayBlockRootfs boots a generic container from two disks: a read-only
// ext4 image of the container image, built once per image and cached, and a
// writable ext4 upper per container. The guest's /init mounts them as an
// overlay, as the /urunc-rootfs-lower and /urunc-rootfs-upper files of its
// initrd say. The directory volumes go to the guest as virtio-fs exports,
// one virtiofsd each, and /etc/resolv.conf, /etc/hosts and /etc/hostname
// as files of the initrd.
type overlayBlockRootfs struct {
	mounts []specs.Mount
	// mountedPath is the container rootfs, an overlayfs snapshot. Its
	// lowerdirs are the image layers the lower is built from.
	mountedPath string
	cacheDir    string
	mke2fs      string
	vfsdConfig  types.ExtraBinConfig
	memory      uint64
	// bootKernelHost and bootInitrdHost are the host kernel and boot initrd
	// of the generic container boot.
	bootKernelHost string
	bootInitrdHost string
	containerUID   uint32
	containerGID   uint32
	// monitorUID and monitorGID are the identity the monitor runs as (see
	// monitorUser).
	monitorUID uint32
	monitorGID uint32

	// Set by preSetup.
	lower   string
	upper   string
	exports []overlayBlockExport
	files   []types.InitrdFile
	// rootless says that a volume owned by 0 is mapped onto (see
	// virtiofsIDTranslations).
	rootless bool
}

// overlayBlockExport is one directory volume, served by its own virtiofsd.
type overlayBlockExport struct {
	tag    string
	source string // the host directory
	share  string // where it is bind-mounted in the monitor rootfs
	dest   string // the mount point in the guest
	ro     bool
	owner  bindMountOwner
}

// overlayLayout is what the container rootfs mount says about the snapshot.
type overlayLayout struct {
	lowers    []string // top layer first
	upper     string
	userxattr bool
}

func (o *overlayBlockRootfs) preSetup() error {
	for key, path := range map[string]string{annotBootKernel: o.bootKernelHost, annotBootInitrd: o.bootInitrdHost} {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file, got %s", key, path)
		}
	}

	all, err := mountinfo.GetMounts(nil)
	if err != nil {
		return fmt.Errorf("failed to read mountinfo: %w", err)
	}
	layout, err := findOverlayLayout(all, o.mountedPath)
	if err != nil {
		return err
	}
	snapshotDir, cacheDir, err := overlayBlockDirs(layout.upper, o.cacheDir)
	if err != nil {
		return err
	}

	o.lower, err = ensureLowerImage(o.mke2fs, cacheDir, layout)
	if err != nil {
		return err
	}
	o.upper, err = ensureUpperImage(o.mke2fs, snapshotDir, o.monitorUID, o.monitorGID)
	if err != nil {
		return err
	}

	o.exports, o.files, err = overlayBlockVolumes(o.mountedPath, o.mounts)
	if err != nil {
		return err
	}
	o.rootless = rootlessNS()
	if len(o.exports) > 0 && !fileExists(o.vfsdConfig.Path) {
		return fmt.Errorf("%s=%s needs virtiofsd for its directory volumes, and %q is missing",
			annotRootfsMode, RootfsModeOverlayBlock, o.vfsdConfig.Path)
	}
	return nil
}

func (o *overlayBlockRootfs) postSetup() error {
	return nil
}

func (o *overlayBlockRootfs) getMounts() ([]specs.Mount, []StagedMount, error) {
	mounts := []specs.Mount{
		// The vhost-user sockets go in /tmp, and qemu keeps the guest memory
		// there for virtiofsd to map.
		tmpfsMount("/tmp", chooseTmpfsSize("virtiofs", o.memory)),
		bindMount(o.bootKernelHost, constants.ContainerBootKernelPath, true, true, "nodev", "nosuid", "noexec"),
		bindMount(o.bootInitrdHost, constants.ContainerBootInitrdPath, true, true, "nodev", "nosuid", "noexec"),
		bindMount(o.lower, overlayBlockLowerPath, true, true, "nodev", "nosuid", "noexec"),
		bindMount(o.upper, overlayBlockUpperPath, true, false, "nodev", "nosuid", "noexec"),
	}
	if len(o.exports) > 0 {
		mounts = append(mounts, bindMount(o.vfsdConfig.Path, o.vfsdConfig.Path, true, true))
	}
	// A read-only volume is read-only in the monitor rootfs, so virtiofsd
	// cannot write it whatever the guest asks.
	for _, e := range o.exports {
		mounts = append(mounts, bindMount(e.source, e.share, true, e.ro))
	}
	return mounts, nil, nil
}

func (o *overlayBlockRootfs) getBlockDevs() ([]types.BlockDevParams, error) {
	return []types.BlockDevParams{
		{ID: overlayBlockLowerSerial, Source: overlayBlockLowerPath, ReadOnly: true},
		{ID: overlayBlockUpperSerial, Source: overlayBlockUpperPath},
	}, nil
}

func (o *overlayBlockRootfs) getSharedDirs() (types.SharedfsParams, error) {
	return types.SharedfsParams{}, nil
}

func (o *overlayBlockRootfs) preStartCmd() []string {
	return nil
}

// virtiofsExports returns the exports of the directory volumes and the
// virtiofsd command line that serves each one.
func (o *overlayBlockRootfs) virtiofsExports() ([]types.VirtiofsExport, [][]string) {
	var exports []types.VirtiofsExport
	var cmds [][]string
	for _, e := range o.exports {
		sock := "/tmp/vfs-" + e.tag + ".sock"
		exports = append(exports, types.VirtiofsExport{Tag: e.tag, Socket: sock})
		argv := []string{o.vfsdConfig.Path, "--socket-path=" + sock, "--shared-dir", e.share}
		if o.vfsdConfig.Options != "" {
			argv = append(argv, strings.Fields(o.vfsdConfig.Options)...)
		}
		argv = append(argv, supportedIDTranslations(o.vfsdConfig.Path, virtiofsIDTranslations([]bindMountOwner{e.owner}, o.containerUID, o.containerGID, o.rootless))...)
		cmds = append(cmds, argv)
	}
	return exports, cmds
}

// initrdFiles returns the files the guest's initrd gets: the two layers, the
// volume mounts and the network files.
func (o *overlayBlockRootfs) initrdFiles() []types.InitrdFile {
	files := []types.InitrdFile{
		{Name: "/urunc-rootfs-lower", Data: "block:" + overlayBlockLowerSerial + ":ext4\n"},
		{Name: "/urunc-rootfs-upper", Data: "block:" + overlayBlockUpperSerial + "\n"},
	}
	if len(o.exports) > 0 {
		var b strings.Builder
		for _, e := range o.exports {
			mode := "rw"
			if e.ro {
				mode = "ro"
			}
			b.WriteString(e.tag + "\t" + e.dest + "\t" + mode + "\n")
		}
		files = append(files, types.InitrdFile{Name: "/urunc-mounts", Data: b.String()})
	}
	return append(files, o.files...)
}

// findOverlayLayout returns the layers of the overlayfs mounted at path.
func findOverlayLayout(all []*mountinfo.Info, path string) (overlayLayout, error) {
	var m *mountinfo.Info
	for _, i := range all {
		if i.Mountpoint == path {
			m = i
		}
	}
	if m == nil {
		return overlayLayout{}, fmt.Errorf("%s=%s: the container rootfs %s is not a mount point",
			annotRootfsMode, RootfsModeOverlayBlock, path)
	}
	if m.FSType != "overlay" {
		return overlayLayout{}, fmt.Errorf("%s=%s needs the overlayfs snapshotter, but the container rootfs is %s",
			annotRootfsMode, RootfsModeOverlayBlock, m.FSType)
	}
	return parseOverlayOptions(m.VFSOptions)
}

// parseOverlayOptions reads the layers out of overlayfs super options, in
// either the lowerdir=a:b form or the lowerdir+= form of the new mount API.
func parseOverlayOptions(opts string) (overlayLayout, error) {
	var l overlayLayout
	for _, o := range strings.Split(opts, ",") {
		key, val, _ := strings.Cut(o, "=")
		switch key {
		case "lowerdir":
			l.lowers = append(l.lowers, strings.Split(val, ":")...)
		case "lowerdir+":
			l.lowers = append(l.lowers, val)
		case "upperdir":
			l.upper = val
		case "userxattr":
			l.userxattr = true
		}
	}
	if len(l.lowers) == 0 || l.upper == "" {
		return overlayLayout{}, fmt.Errorf("%s=%s: the container rootfs has no lowerdir or upperdir (%q)",
			annotRootfsMode, RootfsModeOverlayBlock, opts)
	}
	// containerd passes relative layers when the list would not fit in a
	// page, and overlayfs escapes a comma or colon with a backslash. Neither
	// can be mounted again from here.
	for _, p := range append([]string{l.upper}, l.lowers...) {
		if !filepath.IsAbs(p) || strings.ContainsRune(p, '\\') {
			return overlayLayout{}, fmt.Errorf("%s=%s: cannot use the snapshot layer %q",
				annotRootfsMode, RootfsModeOverlayBlock, p)
		}
	}
	return l, nil
}

// overlayBlockDirs returns the container's snapshot directory, where its
// upper disk goes, and the cache of lower images. Both follow the layout of
// containerd's overlayfs snapshotter, <root>/snapshots/<id>/fs, and anything
// else is refused rather than written into.
func overlayBlockDirs(upperdir, cacheDir string) (string, string, error) {
	snapshotDir := filepath.Dir(upperdir)
	snapshots := filepath.Dir(snapshotDir)
	if filepath.Base(upperdir) != "fs" || filepath.Base(snapshots) != "snapshots" {
		return "", "", fmt.Errorf("%s=%s: %s is not an overlayfs snapshot (<root>/snapshots/<id>/fs)",
			annotRootfsMode, RootfsModeOverlayBlock, upperdir)
	}
	if cacheDir == "" {
		cacheDir = filepath.Join(filepath.Dir(snapshots), overlayBlockCacheName)
	}
	return snapshotDir, cacheDir, nil
}

// overlayBlockVolumes sorts the bind mounts of the spec. A directory becomes a
// virtio-fs export, mounted at its destination resolved in the container
// rootfs at root (see overlayBlockGuestDest). /etc/resolv.conf, /etc/hosts and
// /etc/hostname become the initrd files the guest init copies into the root.
// Any other file is left out with a warning: the guest root is a disk, and
// there is nothing to bind it onto.
func overlayBlockVolumes(root string, mounts []specs.Mount) ([]overlayBlockExport, []types.InitrdFile, error) {
	netFiles := map[string]string{
		"/etc/resolv.conf": "/urunc-resolv.conf",
		"/etc/hosts":       "/urunc-hosts",
		"/etc/hostname":    "/urunc-hostname",
	}
	var exports []overlayBlockExport
	var files []types.InitrdFile
	for _, m := range mounts {
		if !isBindMount(m) {
			continue
		}
		dest := filepath.Clean(m.Destination)
		if !filepath.IsAbs(dest) || dest == "/" || strings.ContainsAny(dest, "\t\n\x00") {
			return nil, nil, fmt.Errorf("%s=%s: cannot mount a volume at %q", annotRootfsMode, RootfsModeOverlayBlock, m.Destination)
		}
		var st unix.Stat_t
		if err := unix.Stat(m.Source, &st); err != nil {
			return nil, nil, fmt.Errorf("volume %s: %w", m.Source, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			guestDest, err := overlayBlockGuestDest(root, dest)
			if err != nil {
				return nil, nil, err
			}
			n := len(exports)
			exports = append(exports, overlayBlockExport{
				tag:    "share" + strconv.Itoa(n),
				source: m.Source,
				share:  overlayBlockShareDir + "/" + strconv.Itoa(n),
				dest:   guestDest,
				ro:     hasOption(m.Options, "ro"),
				owner:  bindMountOwner{uid: st.Uid, gid: st.Gid},
			})
		case unix.S_IFREG:
			name, ok := netFiles[dest]
			if !ok {
				uniklog.Warnf("%s=%s: the file volume %s at %s is left out", annotRootfsMode, RootfsModeOverlayBlock, m.Source, dest)
				continue
			}
			data, err := os.ReadFile(m.Source)
			if err != nil {
				return nil, nil, fmt.Errorf("volume %s: %w", m.Source, err)
			}
			files = append(files, types.InitrdFile{Name: name, Data: string(data)})
		default:
			uniklog.Warnf("%s=%s: the volume %s at %s is neither a directory nor a file and is left out",
				annotRootfsMode, RootfsModeOverlayBlock, m.Source, dest)
		}
	}
	return exports, files, nil
}

// overlayBlockGuestDest returns the mount point in the guest of a directory
// volume at dest: dest with the symlinks of the container rootfs at root
// resolved inside it, as runc resolves a mount destination. The guest init
// mounts the volume under the new root before it switches to it, so an
// absolute symlink of the image, e.g. /var/run -> /run, would resolve against
// the initrd and the volume would be missing in the container. The resolved
// path may not be the root itself, and it is checked again for the characters
// /urunc-mounts can not carry, since a symlink of the image can bring them.
func overlayBlockGuestDest(root, dest string) (string, error) {
	resolved, err := securejoin.SecureJoin(root, dest)
	if err != nil {
		return "", fmt.Errorf("%s=%s: cannot resolve the volume mount point %q: %w", annotRootfsMode, RootfsModeOverlayBlock, dest, err)
	}
	rel, err := filepath.Rel(filepath.Clean(root), resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("%s=%s: the volume mount point %q escapes the container rootfs",
			annotRootfsMode, RootfsModeOverlayBlock, dest)
	}
	guestDest := filepath.Join("/", rel)
	if guestDest == "/" || strings.ContainsAny(guestDest, "\t\n\x00") {
		return "", fmt.Errorf("%s=%s: cannot mount a volume at %q, which resolves to %q in the container rootfs",
			annotRootfsMode, RootfsModeOverlayBlock, dest, guestDest)
	}
	return guestDest, nil
}

func hasOption(opts []string, want string) bool {
	for _, o := range opts {
		if o == want {
			return true
		}
	}
	return false
}

// ensureLowerImage returns the read-only ext4 image of the snapshot's image
// layers, building it on first use.
//
// The cache key is the list of layers, each with the identity of its
// directory (see layerIdentity): committed snapshots do not change, so the
// same layers are the same image, and a snapshot directory that containerd
// made again under the same path, as after its state was reset, is another
// key. The image is built under an flock into a temporary file renamed into
// place, so concurrent containers of one image build it once. A build that
// is killed takes its mke2fs with it (see mke2fsCommand), and the next build
// clears what it left (see clearStaleBuild). The image has no journal and is
// read-only on the host too. A record of the layers sits next to it, and
// building an image first removes the cached images whose layers containerd
// has removed or replaced since.
//
// An image holds the whole container image, and its name follows from the
// layer paths, so the cache directory is root's alone (see ensureCacheDir).
// The image itself is readable by all: the monitor, which may run as the
// container user, opens it through a bind mount of the file into the monitor
// rootfs, which does not pass through the cache directory.
func ensureLowerImage(mke2fs, cacheDir string, l overlayLayout) (string, error) {
	key, layers, err := lowerImageKey(l.lowers)
	if err != nil {
		return "", err
	}
	disk := filepath.Join(cacheDir, key+".ext4")
	if err := ensureCacheDir(cacheDir); err != nil {
		return "", err
	}
	if isRegularFile(disk) {
		return disk, nil
	}
	pruneLowerImages(cacheDir, key)
	unlock, err := lockPath(disk + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()
	if isRegularFile(disk) {
		return disk, nil
	}
	if err := clearStaleBuild(disk); err != nil {
		return "", err
	}

	src := l.lowers[0]
	if len(l.lowers) > 1 {
		// Two or more layers with no upper make a read-only overlay. A single
		// layer is a plain directory already.
		src = disk + ".mnt"
		if err := os.MkdirAll(src, 0o700); err != nil {
			return "", fmt.Errorf("create %s: %w", src, err)
		}
		if err := mountLayers(src, l); err != nil {
			return "", fmt.Errorf("mount the image layers at %s: %w", src, err)
		}
		defer func() {
			_ = unix.Unmount(src, unix.MNT_DETACH)
			_ = os.Remove(src)
		}()
	}

	sizeMB, inodes, err := lowerImageGeometry(src)
	if err != nil {
		return "", err
	}
	staging := disk + ".tmp"
	started := time.Now()
	out, err := runMke2fs(mke2fs, "-q", "-t", "ext4", "-d", src, "-L", "rootfs", "-m", "0",
		"-O", "^has_journal", "-N", strconv.FormatInt(inodes, 10), "-E", "root_owner=0:0",
		staging, strconv.Itoa(sizeMB)+"M")
	if err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("build the rootfs image %s: %s: %w", disk, strings.TrimSpace(string(out)), err)
	}
	if err := os.Chmod(staging, 0o444); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("make %s read-only: %w", staging, err)
	}
	// The record goes first: a record without its image is pruned like any
	// other, while an image without its record would stay forever.
	record := filepath.Join(cacheDir, key+lowerLayersExt)
	if err := os.WriteFile(record, []byte(layers), 0o600); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("record the layers of %s: %w", disk, err)
	}
	if err := os.Rename(staging, disk); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("install the rootfs image %s: %w", disk, err)
	}
	uniklog.Debugf("built the rootfs image %s (%d MiB apparent) in %s", disk, sizeMB, time.Since(started).Round(time.Millisecond))
	return disk, nil
}

// mountLayers mounts the layers of l, top first, as a read-only overlay at
// target.
//
// It passes the layers one at a time as lowerdir+ through the new mount API
// (Linux 6.8 and newer), which takes as many as overlayfs stacks. Where that
// fails, on an older kernel among others, it falls back to mount(2) with one
// lowerdir= string, which the kernel copies only up to one page: a longer
// string would be cut, so legacyOverlayOptions refuses it instead.
func mountLayers(target string, l overlayLayout) error {
	err := mountLayersFsconfig(target, l)
	if err == nil {
		return nil
	}
	opts, optsErr := legacyOverlayOptions(l, unix.Getpagesize())
	if optsErr != nil {
		return fmt.Errorf("%w (the new mount API failed: %w)", optsErr, err)
	}
	if mountErr := unix.Mount("overlay", target, "overlay", unix.MS_RDONLY, opts); mountErr != nil {
		return fmt.Errorf("%w (the new mount API failed: %w)", mountErr, err)
	}
	uniklog.WithError(err).Debugf("mounted the %d image layers at %s with mount(2)", len(l.lowers), target)
	return nil
}

// mountLayersFsconfig mounts the overlay of mountLayers with fsopen, fsconfig
// and fsmount, giving each layer as a lowerdir+ of its own.
func mountLayersFsconfig(target string, l overlayLayout) error {
	fsfd, err := unix.Fsopen("overlay", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("fsopen overlay: %w", err)
	}
	defer unix.Close(fsfd)
	for _, dir := range l.lowers {
		if err := unix.FsconfigSetString(fsfd, "lowerdir+", dir); err != nil {
			return fmt.Errorf("fsconfig lowerdir+ %s: %w", dir, err)
		}
	}
	if l.userxattr {
		if err := unix.FsconfigSetFlag(fsfd, "userxattr"); err != nil {
			return fmt.Errorf("fsconfig userxattr: %w", err)
		}
	}
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return fmt.Errorf("create the overlay: %w", err)
	}
	mfd, err := unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_RDONLY)
	if err != nil {
		return fmt.Errorf("fsmount the overlay: %w", err)
	}
	defer unix.Close(mfd)
	if err := unix.MoveMount(mfd, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move the overlay to %s: %w", target, err)
	}
	return nil
}

// legacyOverlayOptions returns the mount(2) options of the overlay of l's
// layers. mount(2) copies at most pageSize bytes of options, the last one
// the terminating NUL, and cuts a longer string short, which can leave out
// the bottom layers and still mount. A string that does not fit is refused.
func legacyOverlayOptions(l overlayLayout, pageSize int) (string, error) {
	opts := "lowerdir=" + strings.Join(l.lowers, ":")
	if l.userxattr {
		opts += ",userxattr"
	}
	if len(opts) >= pageSize {
		return "", fmt.Errorf("the %d image layers take %d bytes of mount options, more than the %d mount(2) takes; mounting this many needs lowerdir+ (Linux 6.8 or newer)",
			len(l.lowers), len(opts), pageSize-1)
	}
	return opts, nil
}

// maxStaleMounts bounds how many overlays of killed builds clearStaleBuild
// unmounts from one mountpoint.
const maxStaleMounts = 64

// clearStaleBuild removes what a killed build of the lower image disk left
// behind: the overlay of its layers at disk+".mnt", mounted once per killed
// build, the directory itself and the half-written disk+".tmp". The caller
// holds the lock of disk, so no build of it is running.
func clearStaleBuild(disk string) error {
	mnt := disk + ".mnt"
	if _, err := os.Lstat(mnt); err == nil {
		for i := 0; ; i++ {
			mounted, err := mountinfo.Mounted(mnt)
			if err != nil {
				return fmt.Errorf("inspect %s: %w", mnt, err)
			}
			if !mounted {
				break
			}
			if i == maxStaleMounts {
				return fmt.Errorf("%s is still mounted after %d unmounts", mnt, maxStaleMounts)
			}
			if err := unix.Unmount(mnt, unix.MNT_DETACH); err != nil {
				return fmt.Errorf("unmount the stale %s: %w", mnt, err)
			}
		}
		if err := os.Remove(mnt); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove the stale %s: %w", mnt, err)
		}
	}
	if err := os.Remove(disk + ".tmp"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the stale %s.tmp: %w", disk, err)
	}
	return nil
}

// mke2fsCommand returns the command that runs mke2fs with args. urunc create
// builds an image in the time its caller gives it, and the caller kills it at
// the deadline, so mke2fs gets SIGKILL when urunc dies rather than writing on
// for no one.
func mke2fsCommand(mke2fs string, args ...string) *exec.Cmd {
	cmd := exec.Command(mke2fs, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

// runMke2fs runs mke2fs with args and returns its output. The kernel sends the
// parent-death signal when the thread that started the child exits, so the
// goroutine keeps its thread until mke2fs is done.
func runMke2fs(mke2fs string, args ...string) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return mke2fsCommand(mke2fs, args...).CombinedOutput()
}

// lowerImageKey returns the cache key of the image of the layer directories
// lowers, and the record of the layers that is kept next to the image: one
// line per layer with its path, a tab and its identity.
func lowerImageKey(lowers []string) (string, string, error) {
	var record strings.Builder
	for _, dir := range lowers {
		id, err := layerIdentity(dir)
		if err != nil {
			return "", "", fmt.Errorf("inspect the image layer %s: %w", dir, err)
		}
		record.WriteString(dir + "\t" + id + "\n")
	}
	sum := sha256.Sum256([]byte(record.String()))
	return hex.EncodeToString(sum[:16]), record.String(), nil
}

// layerIdentity identifies the directory of a layer: its inode number and its
// change time. A committed snapshot's directory keeps both. A directory made
// again under the same path, as containerd does with the snapshot ids after
// its state is removed, gets a later change time.
func layerIdentity(dir string) (string, error) {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d.%09d", st.Ino, st.Ctim.Sec, st.Ctim.Nsec), nil
}

// ensureCacheDir creates the cache of lower images, mode 0700, and sets the
// mode of an existing one to 0700, so no other user can reach the images in
// it, wherever runtime.rootfs_cache puts it.
func ensureCacheDir(cacheDir string) error {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return fmt.Errorf("create the rootfs cache %s: %w", cacheDir, err)
	}
	info, err := os.Lstat(cacheDir)
	if err != nil {
		return fmt.Errorf("inspect the rootfs cache %s: %w", cacheDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("the rootfs cache %s is not a directory", cacheDir)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(cacheDir, 0o700); err != nil {
			return fmt.Errorf("restrict the rootfs cache %s: %w", cacheDir, err)
		}
	}
	return nil
}

// lowerLayersExt names the record, next to a lower image, of the layer
// directories it was built from.
const lowerLayersExt = ".layers"

// pruneLowerImages removes from cacheDir the lower images whose layers are
// gone or replaced, with their records. containerd removes an image's layers
// only once no snapshot needs them, so no container can boot from such an
// image again. The
// image keep is left alone, and so is an image without a record, whose layers
// are unknown. Each removal holds the image's lock, so an image being built is
// never removed. A failure is logged: the cache only costs disk space.
func pruneLowerImages(cacheDir, keep string) {
	records, err := filepath.Glob(filepath.Join(cacheDir, "*"+lowerLayersExt))
	if err != nil {
		return
	}
	for _, record := range records {
		key := strings.TrimSuffix(filepath.Base(record), lowerLayersExt)
		if key == keep || !lowerLayersStale(record) {
			continue
		}
		disk := filepath.Join(cacheDir, key+".ext4")
		unlock, err := lockPath(disk + ".lock")
		if err != nil {
			uniklog.Warnf("keeping the rootfs image %s: %v", disk, err)
			continue
		}
		if lowerLayersStale(record) {
			for _, p := range []string{disk, record} {
				if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
					uniklog.Warnf("remove the stale rootfs image file %s: %v", p, err)
				}
			}
			uniklog.Debugf("removed the rootfs image %s: its image layers are gone", disk)
		}
		unlock()
	}
}

// lowerLayersStale reports whether a layer directory named in record no
// longer exists, or has another identity than the one recorded. A line with
// no identity only needs its directory to exist. A record that cannot be
// read, or that names anything but clean absolute paths (urunc writes no
// other kind), counts as current, and so does a directory that cannot be
// inspected for another reason.
func lowerLayersStale(record string) bool {
	data, err := os.ReadFile(record)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		dir, id, hasID := strings.Cut(line, "\t")
		clean := filepath.Clean(dir)
		if clean != dir || !filepath.IsAbs(clean) {
			return false
		}
		cur, err := layerIdentity(clean)
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		if err == nil && hasID && cur != id {
			return true
		}
	}
	return false
}

// lowerImageGeometry sizes the read-only image from the tree it holds: every
// file's size rounded up to a block, one block per other entry, plus 20% and
// 64 MiB for the filesystem's own metadata. The file is sparse, so the slack
// costs no host space. The inode count is the entry count plus 20% and 4096.
func lowerImageGeometry(root string) (int, int64, error) {
	var bytes, entries int64
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		entries++
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			bytes += (info.Size() + ext4BlockSize - 1) / ext4BlockSize * ext4BlockSize
		} else {
			bytes += ext4BlockSize
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("size the image layers at %s: %w", root, err)
	}
	total := bytes + bytes/5 + 64<<20
	return int((total + 1<<20 - 1) >> 20), entries + entries/5 + 4096, nil
}

// ensureUpperImage returns the container's writable upper disk, creating an
// empty sparse ext4 on first use and reusing it after. uid and gid are the
// monitor's, which has to open it read-write. A disk that belongs to another
// user is handed over: a urunc that ran the monitor of a rootless containerd
// as the container user left its disks to that user.
func ensureUpperImage(mke2fs, snapshotDir string, uid, gid uint32) (string, error) {
	disk := filepath.Join(snapshotDir, overlayBlockUpperName)
	if info, err := os.Lstat(disk); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if ok && st.Uid == uid && st.Gid == gid {
			return disk, nil
		}
		if err := os.Lchown(disk, int(uid), int(gid)); err != nil {
			return "", fmt.Errorf("give the upper disk to %d:%d: %w", uid, gid, err)
		}
		return disk, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect the upper disk %s: %w", disk, err)
	}
	staging := disk + ".tmp"
	_ = os.Remove(staging)
	out, err := runMke2fs(mke2fs, "-q", "-F", "-t", "ext4", "-m", "0", "-L", "upper",
		"-E", "root_owner=0:0", staging, overlayBlockUpperSize)
	if err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("create the upper disk %s: %s: %w", disk, strings.TrimSpace(string(out)), err)
	}
	if err := os.Chown(staging, int(uid), int(gid)); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("give the upper disk to %d:%d: %w", uid, gid, err)
	}
	if err := os.Chmod(staging, 0o600); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("restrict the upper disk: %w", err)
	}
	if err := os.Rename(staging, disk); err != nil {
		_ = os.Remove(staging)
		return "", fmt.Errorf("install the upper disk %s: %w", disk, err)
	}
	return disk, nil
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// lockPath takes an exclusive flock on path, creating it if needed, and
// returns the function that releases it.
func lockPath(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}
