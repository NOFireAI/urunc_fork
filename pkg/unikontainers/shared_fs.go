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
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"
	pathrs "github.com/cyphar/filepath-securejoin/pathrs-lite"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

// TODO: Find and set the correct size for the tmpfs in the host
const tmpfsSizeFor9pfsRootfs = "65536k"

type sharedfsRootfs struct {
	mounts      []specs.Mount
	vfsdConfig  types.ExtraBinConfig
	sharedPath  string
	mountedPath string
	sfsType     string
	memory      uint64
	// bootKernelHost and bootInitrdHost are the host kernel and boot initrd of
	// a generic container boot (the bootKernel/bootInitrd annotations). When
	// set, they are mounted read-only into the monitor rootfs so that the
	// monitor boots them in place of a kernel from the image.
	bootKernelHost string
	bootInitrdHost string
	// containerUID and containerGID are the identity the guest runs the
	// container process as (Spec.Process.User). virtiofsd runs as this
	// identity for a non-root container (see preStartCredential).
	containerUID uint32
	containerGID uint32
}

// guestInitStageDir is where the guest's init of a container boot, urunit,
// copies its own binary and urunit.conf in the container rootfs before it
// switches into it (URUNIT_STAGED_BIN in urunit).
const guestInitStageDir = "/run/urunc"

// guestInitMountpoints are the directories of the container rootfs that the
// guest's init of a container boot mounts on: /dev, /proc and /sys move into
// the new root, and /tmp gets a tmpfs.
var guestInitMountpoints = []string{"/dev", "/proc", "/sys", "/tmp"}

func (s sharedfsRootfs) hasContainerBoot() bool {
	return s.bootKernelHost != "" && s.bootInitrdHost != ""
}

func (s sharedfsRootfs) preSetup() error {
	if !s.hasContainerBoot() {
		return nil
	}

	// The annotations were validated as clean absolute paths; make sure they
	// name real files now, so a typo fails at create with a clear message
	// instead of as a failed mount when the container starts.
	for key, path := range map[string]string{annotBootKernel: s.bootKernelHost, annotBootInitrd: s.bootInitrdHost} {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file, got %s", key, path)
		}
	}

	return nil
}

func (s sharedfsRootfs) postSetup() error {
	if !s.hasContainerBoot() || s.containerUID == 0 {
		return nil
	}
	// The guest's file server of a non-root container runs as a non-root
	// identity, which cannot create directories in the root-owned rootfs on
	// behalf of the guest's init. Create them here.
	cred := preStartCredential(s.preStartCmd(), specs.User{UID: s.containerUID, GID: s.containerGID})
	return prepareGuestInitDirs(s.mountedPath, cred.Uid, cred.Gid)
}

// prepareGuestInitDirs creates, in the container rootfs at rootPath, the
// directories that the guest's init of a container boot needs before the
// container process starts. The mount points stay owned by root, as runc
// creates the mount points of a container. The staging directory is handed to
// uid:gid, the identity of the guest's file server, so urunit can copy itself
// there. Every lookup stays inside rootPath, so a symlink of the image cannot
// point any of them at the host.
func prepareGuestInitDirs(rootPath string, uid, gid uint32) error {
	root, err := os.OpenFile(rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("could not open the container rootfs %s: %w", rootPath, err)
	}
	defer root.Close()

	for _, dir := range guestInitMountpoints {
		f, err := openMountpoint(root, dir, true)
		if err != nil {
			return fmt.Errorf("could not create %s in the container rootfs: %w", dir, err)
		}
		f.Close()
	}

	stage, err := pathrs.MkdirAllHandle(root, guestInitStageDir, 0o755)
	if err != nil {
		return fmt.Errorf("could not create %s in the container rootfs: %w", guestInitStageDir, err)
	}
	defer stage.Close()
	if err := unix.Fchownat(int(stage.Fd()), "", int(uid), int(gid), unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("could not give %s in the container rootfs to %d:%d: %w", guestInitStageDir, uid, gid, err)
	}
	return nil
}

func (s sharedfsRootfs) getMounts() ([]specs.Mount, []StagedMount, error) {
	// Get the virtiofsd binary from host in monRootfs first, so that the rest
	// of the mounts hide it if they overlap. Then mount the container's rootfs
	// inside the monitor rootfs and the container's volumes on top of it.
	var mounts []specs.Mount
	if s.sfsType == "virtiofs" {
		mounts = append(mounts, bindMount(s.vfsdConfig.Path, s.vfsdConfig.Path, true, true))
	}
	mounts = append(mounts, bindMount(s.mountedPath, containerRootfsMountPath, true, false, "nodev", "nosuid", "noexec"))

	if s.hasContainerBoot() {
		// Generic container boot: the host kernel and boot initrd are mounted
		// read-only into the monitor rootfs, next to (not inside) the container
		// rootfs, which is shared with the guest. The guest boots a private copy
		// of the initrd (see unikernels.Linux), so the host file is never written.
		mounts = append(mounts,
			bindMount(s.bootKernelHost, constants.ContainerBootKernelPath, true, true, "nodev", "nosuid", "noexec"),
			bindMount(s.bootInitrdHost, constants.ContainerBootInitrdPath, true, true, "nodev", "nosuid", "noexec"),
		)
	}

	tmpfsSize := chooseTmpfsSize(s.sfsType, s.memory)
	mounts = append(mounts, tmpfsMount("/tmp", tmpfsSize))

	bindMounts, nested, err := rebaseBindMounts(s.mountedPath, s.mounts)
	if err != nil {
		return nil, nil, err
	}
	// With nesting, the bind mounts are staged first. placeStagedMounts
	// moves the staged mounts to their destinations.
	var staged []StagedMount
	if nested {
		bindMounts, staged = stageBindMounts(bindMounts)
	}
	mounts = append(mounts, bindMounts...)

	return mounts, staged, nil
}

func (s sharedfsRootfs) getBlockDevs() ([]types.BlockDevParams, error) {
	return nil, nil
}

func (s sharedfsRootfs) getSharedDirs() (types.SharedfsParams, error) {
	return types.SharedfsParams{
		Path: containerRootfsMountPath,
		Type: s.sfsType,
	}, nil
}

func (s sharedfsRootfs) preStartCmd() []string {
	if s.sfsType == "9pfs" {
		return nil
	}
	// The virtiofsd argv, with the binary itself as the first element so it can be
	// both stored in the monitor spec and spawned later by spawnProcess.
	argv := []string{
		s.vfsdConfig.Path,
		"--socket-path=/tmp/vhostqemu",
		"--shared-dir",
		s.sharedPath,
	}

	if s.vfsdConfig.Options != "" {
		argv = append(argv, strings.Fields(s.vfsdConfig.Options)...)
	}

	// No --translate-uid/--translate-gid here: one virtiofsd serves the image
	// files and the volumes, which can belong to different host users, and a
	// map onto one of them would run virtiofsd as that user on all of them
	// (see preStartCredential). virtiofsd runs as the container user, and the
	// volumes keep their host owners, as with runc. The overlay-block mode,
	// which serves each volume on its own, maps the container user onto the
	// volume's owner (see virtiofsIDTranslations).

	return argv
}

// bindMountOwner is the host uid/gid owning the source of a bind mount that is
// shared into the guest.
type bindMountOwner struct {
	uid uint32
	gid uint32
}

// virtiofsIDTranslations builds the virtiofsd --translate-uid/--translate-gid
// options that map the container's user (gUID/gGID, the identity the guest runs
// the container process as) onto the host owner of the shared files.
//
// A translation applies to the whole share, so it is only used for a share
// that holds one volume (the overlay-block mode), never for a share with
// image files, which keep the owners of the image. We pick the first non-root
// owner among owners. The 1:1 bidirectional map is spelled
// "map:<guest>:<host>:1" in virtiofsd 1.13+, and virtiofsd then runs as the
// host owner (see preStartCredential), so it reads and writes the volume as
// its owner.
//
// The uid and gid are chosen independently, since a source may be owned by
// root:group or user:root. A translation is emitted only when both ends are
// non-root and they actually differ:
//   - the container's own id must be non-root: the virtiofsd of a root
//     container runs as root, which reaches the volume with no map;
//   - the host owner must be non-root: a root-owned source needs no shift, and
//     with no non-root owner among the volumes there is nothing to map to.
//
// root is the exception to the second rule. Under a rootless containerd urunc
// runs in a user namespace whose root is the unprivileged user who started it,
// so that user's own directories are owned by uid 0 there. When root says that
// id 0 is such a user, a volume owned by 0 is mapped onto like any other, and
// virtiofsd runs as 0 with every capability dropped (virtiofsdNoCaps): it then
// has that user's rights on the volume and nothing more, as virtiofsd running
// as any other owner has.
func virtiofsIDTranslations(owners []bindMountOwner, gUID, gGID uint32, root nsRoot) []string {
	var args []string
	if gUID != 0 {
		for _, o := range owners {
			if o.uid == 0 && !root.uid {
				continue
			}
			if o.uid != gUID {
				args = append(args, "--translate-uid", fmt.Sprintf("map:%d:%d:1", gUID, o.uid))
				if o.uid == 0 {
					args = append(args, virtiofsdNoCaps)
				}
			}
			break
		}
	}
	if gGID != 0 {
		for _, o := range owners {
			if o.gid == 0 && !root.gid {
				continue
			}
			if o.gid != gGID {
				args = append(args, "--translate-gid", fmt.Sprintf("map:%d:%d:1", gGID, o.gid))
			}
			break
		}
	}
	return args
}

// virtiofsdNoCaps drops every capability virtiofsd keeps when it runs as uid
// 0: the list of drop_capabilities in virtiofsd 1.13, and DAC_READ_SEARCH,
// which it adds for --inode-file-handles. virtiofsd that runs as root's uid
// and keeps them would override the permissions of every file of the volume,
// and could make files of any owner. Without them it is an ordinary process
// whose uid owns the volume. virtiofsd refuses to start when the options turn
// file handles on and DAC_READ_SEARCH is dropped, so urunc does not map onto
// the namespace's root then (see overlayBlockRootfs.virtiofsExports). Without
// CAP_SETPCAP virtiofsd
// cannot clear its bounding set, but it still drops the rest, and the bounding
// set matters only to an execve, which virtiofsd never makes.
const virtiofsdNoCaps = "--modcaps=-chown:-dac_override:-fowner:-fsetid:-setgid:-setuid:-mknod:-setfcap:-dac_read_search"

// virtiofsdFileHandles tells whether the virtiofsd options opts turn
// --inode-file-handles on, with a value other than never, in either the
// "--opt=value" or the "--opt value" form.
func virtiofsdFileHandles(opts string) bool {
	f := strings.Fields(opts)
	for i, a := range f {
		val, ok := strings.CutPrefix(a, "--inode-file-handles=")
		if !ok {
			if a != "--inode-file-handles" || i+1 >= len(f) {
				continue
			}
			val = f[i+1]
		}
		if val != "never" {
			return true
		}
	}
	return false
}

// nsRoot says, for uids and gids each, whether id 0 of urunc's user namespace
// is the one id of an unprivileged user, as it is under rootlesskit.
type nsRoot struct {
	uid bool
	gid bool
}

// currentNSRoot reports nsRoot for urunc's own user namespace.
func currentNSRoot() nsRoot {
	return nsRoot{
		uid: idZeroUnprivileged("/proc/self/uid_map"),
		gid: idZeroUnprivileged("/proc/self/gid_map"),
	}
}

// idZeroUnprivileged tells whether the id map at path, a /proc/<pid>/uid_map or
// gid_map, maps id 0 alone onto an id other than 0 of the parent namespace, as
// rootlesskit maps the user who started it. The initial namespace maps 0 onto
// 0, and so does a namespace whose root is the root of its parent. A namespace
// that maps a range from 0 onto other ids, as an unprivileged LXC or Incus
// container or a Docker userns-remap does, has a root of its own: a rootful
// containerd in it owns its system files as 0, and a volume of those is not
// handed to a container user. A map that cannot be read or parsed is taken to
// be none of these. Only the parent namespace is seen: a parent that is itself
// not the initial namespace, and maps the id it gives us onto its own root, is
// not.
func idZeroUnprivileged(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		inside, err1 := strconv.ParseUint(f[0], 10, 32)
		outside, err2 := strconv.ParseUint(f[1], 10, 32)
		count, err3 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			return false
		}
		if inside == 0 {
			return count == 1 && outside != 0
		}
	}
	return false
}

// virtiofsdTranslateSupport caches, per virtiofsd binary, whether it has the
// --translate-uid/--translate-gid options.
var virtiofsdTranslateSupport sync.Map

// virtiofsdProbeTimeout bounds how long virtiofsd --help may take.
const virtiofsdProbeTimeout = 2 * time.Second

// supportedIDTranslations returns args, the --translate-uid/--translate-gid
// options of virtiofsIDTranslations, when the virtiofsd at path has them. They
// came in virtiofsd 1.13, and an older virtiofsd exits on them, which would
// fail the container with no word on why. Without them, the options are left
// out with a warning: virtiofsd runs as the container user (see
// preStartCredential), and the container sees its volumes with their host
// owners, as with runc.
func supportedIDTranslations(path string, args []string) []string {
	if len(args) == 0 || virtiofsdTranslates(path) {
		return args
	}
	uniklog.Warnf("virtiofs id-map: %s has no --translate-uid/--translate-gid (virtiofsd 1.13 or newer has), so the container user is not mapped onto the owner of its volumes", path)
	return nil
}

// virtiofsdTranslates tells whether the virtiofsd at path lists the
// --translate-uid option in its --help. The answer is cached per path, size
// and modification time, so a replaced binary is asked again.
func virtiofsdTranslates(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	key := virtiofsdProbeKey(path, info)
	if v, ok := virtiofsdTranslateSupport.Load(key); ok {
		return v.(bool)
	}
	ctx, cancel := context.WithTimeout(context.Background(), virtiofsdProbeTimeout)
	defer cancel()
	// path is the virtiofsd of urunc's configuration, not untrusted input.
	out, err := exec.CommandContext(ctx, path, "--help").CombinedOutput() //nolint:gosec
	if err != nil {
		uniklog.Warnf("virtiofs id-map: could not run %s --help: %v", path, err)
		return false
	}
	ok := strings.Contains(string(out), "--translate-uid")
	virtiofsdTranslateSupport.Store(key, ok)
	return ok
}

// virtiofsdProbeKey is the key of virtiofsdTranslateSupport for the binary at
// path.
func virtiofsdProbeKey(path string, info os.FileInfo) string {
	return fmt.Sprintf("%s\x00%d\x00%d", path, info.Size(), info.ModTime().UnixNano())
}

func chooseTmpfsSize(sfsType string, mem uint64) string {
	if sfsType == "9pfs" {
		return tmpfsSizeFor9pfsRootfs
	}

	// For virtiofs, Qemu and virtiofsd are using a host file
	// to share the VM's RAM and hence the size of this file
	// should be the same as guest's memory. This file will
	// be placed under /tmp and we need to mount /tmp with enough
	// memory for this.
	// However, since /tmp might be used from the monitors for other
	// things too, we add one more MB extra.
	tmpMountMem := mem + (1024 * 1024)
	tmpMountMemStr := hypervisors.BytesToStringMB(tmpMountMem) + "m"

	return tmpMountMemStr
}

// rebaseBindMounts adjusts the Destination path of the bind mounts passed to the
// guest to the mountpoint of the container's rootfs inside the monitor rootfs.
// Each destination is first resolved inside the container's rootfs, so the
// symlinks of the image stay inside the rootfs.
//
// Arguments:
//   - containerRootfs: the path of the container's rootfs on the host.
//   - mounts: the bind mounts, as onlyBindMounts selects them.
//
// Returns:
//   - the bind mounts with their new destinations, in order.
//   - whether a bind mount lies on or under an earlier one.
//   - an error when a destination can not be resolved or covers the whole
//     container rootfs.
func rebaseBindMounts(containerRootfs string, mounts []specs.Mount) ([]specs.Mount, bool, error) {
	var result []specs.Mount
	nested := false
	for _, m := range mounts {
		// Resolve the destination against the real container rootfs,
		// and then re-root the resolved path under the container
		// rootfs mount inside the monitor rootfs, where the mount is
		// actually applied.
		resolved, err := securejoin.SecureJoin(containerRootfs, m.Destination)
		if err != nil {
			return nil, false, err
		}
		rel, err := filepath.Rel(containerRootfs, resolved)
		if err != nil {
			return nil, false, err
		}
		if rel == "." {
			return nil, false, fmt.Errorf("the mount of %s can not cover the container's rootfs", m.Source)
		}
		dest := filepath.Join(containerRootfsMountPath, rel)
		for i := 0; i < len(result) && !nested; i++ {
			nested = hasPathPrefix(dest, result[i].Destination)
		}
		result = append(result, specs.Mount{
			Type:        "bind",
			Source:      m.Source,
			Destination: dest,
			Options:     m.Options,
		})
	}

	return result, nested, nil
}
