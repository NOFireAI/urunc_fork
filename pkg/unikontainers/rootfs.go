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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
)

// rootfsOverlayBlock is the rootfs type of an overlay root on two disks, a
// read-only lower built from the image and a writable upper.
const rootfsOverlayBlock = "overlay-block"

// TODO: Find and set the correct size for the tmpfs in the host
const tmpfsSizeForNoRootfs = "65536k"

type rootfsBuilder interface {
	preSetup() error
	postSetup() error
	getMounts() ([]specs.Mount, []StagedMount, error)
	getBlockDevs() ([]types.BlockDevParams, error)
	getSharedDirs() (types.SharedfsParams, error)
	preStartCmd() []string
}

// guestExtras is a rootfsBuilder that gives the guest more virtio-fs exports
// than the rootfs one, and files in its initrd: the overlay-block root.
type guestExtras interface {
	virtiofsExports() ([]types.VirtiofsExport, [][]string)
	initrdFiles() []types.InitrdFile
}

// tmpfsMount creates a mount for a tmpfs in the form of "/tmp" at target
func tmpfsMount(target string, size string) specs.Mount {
	return specs.Mount{
		Type:        "tmpfs",
		Source:      "tmpfs",
		Destination: target,
		Options: []string{
			"nosuid",
			"noexec",
			"strictatime",
			"mode=1777",
			"size=" + size,
			"private",
		},
	}
}

// bindMount builds a non-recursive, and private if argument is set, bind mount
// of source at target. Any extraOptions (e.g. nodev, nosuid, noexec) are
// appended to the mount options as-is.
func bindMount(source string, target string, private bool, ro bool, extraOptions ...string) specs.Mount {
	m := specs.Mount{
		Type:        "bind",
		Source:      source,
		Destination: target,
		Options:     []string{"bind"},
	}

	if private {
		m.Options = append(m.Options, "private")
	}

	if ro {
		m.Options = append(m.Options, "ro")
	}

	m.Options = append(m.Options, extraOptions...)

	return m
}

// devPermBits are the permission bits added to every device node the monitor
// gets. Widening to others lets a monitor running as a non-root user open the
// node, without urunc having to resolve the kvm/disk group of the host.
const devPermBits os.FileMode = 0o006

// monitorDeviceMode returns the permission bits to give the monitor's copy of a
// host device node, widened so any user can read/write it.
func monitorDeviceMode(hostMode os.FileMode) os.FileMode {
	return (hostMode & 0o777) | devPermBits
}

// deviceFromHost finds a device in the host from the path and returns its info
// in the form of specs.LinuxDevice. It also widens the FileMode of the device
// so non-root users can access the devices.
func deviceFromHost(path string) (specs.LinuxDevice, error) {
	var devStat unix.Stat_t
	err := unix.Stat(path, &devStat)
	if err != nil {
		return specs.LinuxDevice{}, err
	}

	var devType string
	switch devStat.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		devType = "c"
	case unix.S_IFBLK:
		devType = "b"
	default:
		return specs.LinuxDevice{}, fmt.Errorf("%s is not a device node", path)
	}

	// TODO: We should make this a configuration option so users can choose if it
	// the permission bits should widen.
	mode := monitorDeviceMode(os.FileMode(devStat.Mode))
	uid := devStat.Uid
	gid := devStat.Gid

	return specs.LinuxDevice{
		Path:     path,
		Type:     devType,
		Major:    int64(unix.Major(uint64(devStat.Rdev))),
		Minor:    int64(unix.Minor(uint64(devStat.Rdev))),
		FileMode: &mode,
		UID:      &uid,
		GID:      &gid,
	}, nil
}

// rootfsSelector encapsulates the context for rootfs selection
type rootfsSelector struct {
	bundle     string
	cntrRootfs string
	annot      map[string]string
	unikernel  types.Unikernel
	vmm        types.VMM
	vfsdPath   string
}

type noRootfs struct {
	containerRootfsPath  string
	annotBlockPath       string
	annotBlockMountPoint string
}

func (n noRootfs) preSetup() error {
	return nil
}

func (n noRootfs) postSetup() error {
	return nil
}

func (n noRootfs) getMounts() ([]specs.Mount, []StagedMount, error) {
	// The monitor needs write access to the container rootfs only when it
	// attaches a block image that lives inside it to the guest.
	readOnly := n.annotBlockPath == "" || n.annotBlockMountPoint == ""

	return []specs.Mount{
		bindMount(n.containerRootfsPath, containerRootfsMountPath, true, readOnly, "nodev", "nosuid", "noexec"),
		tmpfsMount("/tmp", tmpfsSizeForNoRootfs),
	}, nil, nil
}

func (n noRootfs) getBlockDevs() ([]types.BlockDevParams, error) {
	blkImgs := []types.BlockDevParams{}
	blockFromAnnot, err := handleExplicitBlockImage(n.annotBlockPath,
		n.annotBlockMountPoint)
	if err != nil {
		return nil, err
	}

	if blockFromAnnot.Source != "" && blockFromAnnot.MountPoint != "/" {
		// TODO: Add proper support for multiple block Images from the container's
		// image. This requires adding more annotations too.
		blockFromAnnot.ID = "annot_vol"
		blkImgs = append(blkImgs, blockFromAnnot)
	}

	return blkImgs, nil
}

// TODO: Return an array instead of a single struct
func (n noRootfs) getSharedDirs() (types.SharedfsParams, error) {
	return types.SharedfsParams{}, nil
}

func (n noRootfs) preStartCmd() []string {
	return nil
}

// newRootfsResult creates a RootfsParams with common defaults.
func newRootfsResult(rootfsType string, path string, mountedPath string) types.RootfsParams {
	return types.RootfsParams{
		Type:        rootfsType,
		Path:        path,
		MountedPath: mountedPath,
	}
}

// chooseRootfs determines the best rootfs configuration based on available options
// Priority order:
//  1. Initrd (if specified)
//  2. Explicit block device annotation (if mounted at /)
//  3. Container rootfs as block device (if MountRootfs=true and supported)
//  4. Container rootfs as shared-fs: virtiofs > 9pfs (if MountRootfs=true and supported)
//  5. No rootfs
func ChooseRootfs(bundle, specRoot string, annot map[string]string, cfg *UruncConfig) (types.RootfsParams, error) {
	bundleDir := filepath.Clean(bundle)
	rootfsDir := filepath.Clean(specRoot)
	rootfsDir, err := resolveAgainstBase(bundleDir, rootfsDir)
	if err != nil {
		uniklog.Errorf("could not resolve rootfs directory %s: %v", rootfsDir, err)
		return types.RootfsParams{}, err
	}

	if cfg == nil {
		return types.RootfsParams{}, fmt.Errorf("urunc config is required for guest rootfs selection")
	}

	unikernelType := annot[annotType]
	unikernel, err := unikernels.New(unikernelType)
	if err != nil {
		return types.RootfsParams{}, err
	}

	vmmType := annot[annotHypervisor]
	vmm, err := hypervisors.NewVMM(hypervisors.VmmType(vmmType), cfg.Monitors)
	if err != nil {
		return types.RootfsParams{}, err
	}

	virtiofsdConfig := cfg.ExtraBins["virtiofsd"]

	selector := &rootfsSelector{
		bundle:     bundleDir,
		cntrRootfs: rootfsDir,
		annot:      annot,
		unikernel:  unikernel,
		vmm:        vmm,
		vfsdPath:   virtiofsdConfig.Path,
	}

	// Priority 1: Initrd
	result, ok := selector.tryInitrd()
	if ok {
		return switchMonRootfs(result, bundleDir), nil
	}

	// Priority 2: Explicit block annotation
	result, ok = selector.tryExplicitBlock()
	if ok {
		return switchMonRootfs(result, bundleDir), nil
	}

	// An overlay-block root is asked for by name, so it is used or the
	// container fails, with no fallback to another rootfs.
	if annot[annotRootfsMode] == RootfsModeOverlayBlock {
		result, err = selector.overlayBlock()
		if err != nil {
			return types.RootfsParams{}, err
		}
		return switchMonRootfs(result, bundleDir), nil
	}

	// Priority 3 & 4: Container rootfs (block or shared-fs)
	result, ok = selector.tryContainerRootfs()
	if ok {
		return switchMonRootfs(result, bundleDir), nil
	}

	if selector.shouldMountContainerRootfs() {
		return types.RootfsParams{}, fmt.Errorf("can not use the container rootfs as the sandbox's guest rootfs through block or shared-fs")
	}

	uniklog.Info("no rootfs configured for guest")

	result = newRootfsResult("", "", selector.cntrRootfs)
	return switchMonRootfs(result, bundleDir), nil
}

// tryInitrd checks for initrd-based rootfs based on annotation values
func (rs *rootfsSelector) tryInitrd() (types.RootfsParams, bool) {
	initrdPath := rs.annot[annotInitrd]
	if initrdPath == "" {
		return types.RootfsParams{}, false
	}

	return newRootfsResult("initrd", initrdPath, rs.cntrRootfs), true
}

// tryExplicitBlock checks for explicit block device annotation with
// a mountpoint at "/"
func (rs *rootfsSelector) tryExplicitBlock() (types.RootfsParams, bool) {
	blockPath := rs.annot[annotBlock]
	blockMntPoint := rs.annot[annotBlockMntPoint]

	// Only use explicit block if it's meant to be root (mounted at /)
	if blockPath == "" || blockMntPoint != "/" || !rs.unikernel.SupportsBlock() {
		return types.RootfsParams{}, false
	}

	return newRootfsResult("block", blockPath, ""), true
}

// shouldMountContainerRootfs checks if container rootfs should be mounted
// based on the respective annotation
func (rs *rootfsSelector) shouldMountContainerRootfs() bool {
	annotValue := rs.annot[annotMountRootfs]
	if annotValue == "" {
		return false
	}

	shouldMount, err := strconv.ParseBool(annotValue)
	if err != nil {
		uniklog.Warnf("Invalid value in MountRootfs annotation: %s. Urunc will not mount any rootfs to the guest.", annotValue)
		return false
	}

	return shouldMount
}

// tryContainerBlockRootfs checks if container rootfs can be used as a block device
// for guest's rootfs
func (rs *rootfsSelector) tryContainerBlockRootfs() (types.RootfsParams, bool) {
	if !rs.unikernel.SupportsBlock() {
		return types.RootfsParams{}, false
	}

	rootFsDevice, err := getMountInfo(rs.cntrRootfs)
	if err != nil {
		uniklog.Errorf("failed to get container's rootfs mount info: %v", err)
		return types.RootfsParams{}, false
	}

	if !rs.unikernel.SupportsFS(rootFsDevice.FsType) {
		return types.RootfsParams{}, false
	}

	result := newRootfsResult("block", rootFsDevice.Source, rs.cntrRootfs)
	// Carry the filesystem so a generic container boot can put rootfstype= on the
	// kernel command line for the boot initrd to mount /dev/vda.
	result.FsType = rootFsDevice.FsType
	return result, true
}

// overlayBlock selects the overlay-block root of a generic container boot.
// Its disks are built from the container rootfs, the overlayfs snapshot
// mounted at cntrRootfs, by the rootfs builder.
func (rs *rootfsSelector) overlayBlock() (types.RootfsParams, error) {
	if !rs.hasContainerBoot() || !rs.shouldMountContainerRootfs() {
		return types.RootfsParams{}, fmt.Errorf("%s=%s needs a generic container boot that mounts the container rootfs",
			annotRootfsMode, RootfsModeOverlayBlock)
	}
	if !rs.unikernel.SupportsBlock() || !rs.unikernel.SupportsFS("ext4") {
		return types.RootfsParams{}, fmt.Errorf("%s=%s needs a guest that mounts an ext4 disk",
			annotRootfsMode, RootfsModeOverlayBlock)
	}
	// The guest writes the upper disk, which outlives the boot.
	if err := hypervisors.CheckRawDiskType(rs.vmm); err != nil {
		return types.RootfsParams{}, fmt.Errorf("%s=%s: %w", annotRootfsMode, RootfsModeOverlayBlock, err)
	}
	result := newRootfsResult(rootfsOverlayBlock, "", rs.cntrRootfs)
	result.FsType = "ext4"
	return result, nil
}

// tryVirtiofs checks if virtiofs can be used
func (rs *rootfsSelector) tryVirtiofs() (types.RootfsParams, bool) {
	if !rs.unikernel.SupportsFS("virtiofs") {
		return types.RootfsParams{}, false
	}

	if !rs.vmm.SupportsSharedfs("virtio") {
		return types.RootfsParams{}, false
	}

	if !fileExists(rs.vfsdPath) {
		return types.RootfsParams{}, false
	}

	return newRootfsResult("virtiofs", rs.cntrRootfs, rs.cntrRootfs), true
}

// try9pfs checks if 9pfs can be used
func (rs *rootfsSelector) try9pfs() (types.RootfsParams, bool) {
	if !rs.unikernel.SupportsFS("9pfs") {
		return types.RootfsParams{}, false
	}

	if !rs.vmm.SupportsSharedfs("9p") {
		return types.RootfsParams{}, false
	}

	return newRootfsResult("9pfs", rs.cntrRootfs, rs.cntrRootfs), true
}

// tryContainerSharedFS tries shared filesystem options (virtiofs, then 9pfs)
func (rs *rootfsSelector) tryContainerSharedFS() (types.RootfsParams, bool) {
	// Try virtiofs first (preferred)
	result, ok := rs.tryVirtiofs()
	if ok {
		return result, true
	}

	// Fallback to 9pfs
	result, ok = rs.try9pfs()
	if ok {
		return result, true
	}

	return types.RootfsParams{}, false
}

// hasContainerBoot reports whether the guest is a generic container boot, i.e.
// an unmodified image booted with a host kernel and boot initrd.
func (rs *rootfsSelector) hasContainerBoot() bool {
	return rs.annot[annotBootKernel] != "" && rs.annot[annotBootInitrd] != ""
}

// tryContainerRootfs tries to use container rootfs as a rootfs for the guest
// trying first using it as block device and if not possible as a shared-fs
func (rs *rootfsSelector) tryContainerRootfs() (types.RootfsParams, bool) {
	if !rs.shouldMountContainerRootfs() {
		return types.RootfsParams{}, false
	}

	if rs.hasContainerBoot() {
		// A generic container boot shares the image rootfs into the guest. It
		// prefers a shared filesystem, where the boot initrd mounts the share by
		// the tag the kernel command line names and switch_roots into it. When the
		// monitor has no shared-fs (firecracker), it falls back to the container
		// rootfs as a block device, which requires it to be a real block device
		// (e.g. the devmapper snapshotter, not overlayfs).
		if result, ok := rs.tryContainerSharedFS(); ok {
			return result, true
		}
		if result, ok := rs.tryContainerBlockRootfs(); ok {
			return result, true
		}
		uniklog.Error("can not use the container rootfs as the guest rootfs through shared-fs or block")
		return types.RootfsParams{}, false
	}

	// Try block-based rootfs first.
	result, ok := rs.tryContainerBlockRootfs()
	if ok {
		return result, true
	}

	// Fallback to shared fs
	result, ok = rs.tryContainerSharedFS()
	if ok {
		return result, true
	}

	uniklog.Error("can not use the container rootfs as the sandbox's guest rootfs through block or shared-fs")
	return types.RootfsParams{}, false
}

// switchMonRootfs points RootfsParams at the dedicated monitor rootfs, separate
// from the container's image rootfs.
func switchMonRootfs(res types.RootfsParams, bundle string) types.RootfsParams {
	res.MonRootfs = filepath.Join(filepath.Clean(bundle), monitorRootfsDirName)

	return res
}

// pivotRootfs changes rootfs with pivot
// It should be called with CWD being the new rootfs
func pivotRootfs(newRoot string) error {
	// Set up directory of previous rootfs
	oldRoot := filepath.Join(newRoot, "/old_root")
	err := os.MkdirAll(oldRoot, 0755)
	if err != nil {
		return fmt.Errorf("failed to create directory %s: %w", oldRoot, err)
	}

	err = unix.PivotRoot(".", "old_root")
	if err != nil {
		return fmt.Errorf("failed to pivot root: %w", err)
	}

	// Make sure we are in the new rootfs
	err = os.Chdir("/")
	if err != nil {
		return fmt.Errorf("failed to set CWD as /: %w", err)
	}

	// Make oldroot rslave to make sure our unmounts don't propagate to the
	// host (and thus bork the machine). We don't use rprivate because this is
	// known to cause issues due to races where we still have a reference to a
	// mount while a process in the host namespace is trying to operate on
	// something they think has no mounts (devicemapper in particular).
	err = unix.Mount("", "old_root", "", unix.MS_SLAVE|unix.MS_REC, "")
	if err != nil {
		return fmt.Errorf("failed to make old_root rslave: %w", err)
	}

	// Perform the unmount. MNT_DETACH allows us to unmount /proc/self/cwd.
	err = unix.Unmount("old_root", unix.MNT_DETACH)
	if err != nil {
		return fmt.Errorf("failed to unmount old_root: %w", err)
	}

	// We no longer need the old rootfs
	err = os.RemoveAll("old_root")
	if err != nil {
		return fmt.Errorf("failed to remove old_root: %w", err)
	}

	return nil
}

// changeRoot changes the rootfs to rootfsDir. If pivot is true, then we will
// use pivot (requires mount namespaces), otherwise we will use chroot
func changeRoot(rootfsDir string, pivot bool) error {
	// Set CWD the rootfs of the container
	err := os.Chdir(rootfsDir)
	if err != nil {
		return err
	}

	if pivot {
		err = pivotRootfs(rootfsDir)
		if err != nil {
			return err
		}
	} else {
		err = unix.Chroot(".")
		if err != nil {
			return err
		}
	}

	// Set CWD the rootfs of the container to ensure we are in the new rootfs
	err = os.Chdir("/")
	if err != nil {
		return err
	}

	return nil
}

// getMonitorDevices returns the devices which are needed for the execution of
// the monitor process. needsTUN is false for a monitor that never creates a
// tap device.
func getMonitorDevices(needsKVM bool, needsTUN bool) ([]specs.LinuxDevice, error) {
	nullDev, err := deviceFromHost("/dev/null")
	if err != nil {
		return nil, fmt.Errorf("could not get host device /dev/null: %w", err)
	}
	randomDev, err := deviceFromHost("/dev/urandom")
	if err != nil {
		return nil, fmt.Errorf("could not get host device /dev/urandom: %w", err)
	}
	devices := []specs.LinuxDevice{nullDev, randomDev}
	// A monitor that opens the guest's sockets itself never creates a tap, so
	// it gets no tun device. For the others it is always included, because in
	// urunc create we can not know if there will be a virtual ethernet device
	// or not, since the CNI hooks have not executed yet. Therefore, the
	// decision about whether it is actually created in the monitor rootfs is
	// decided in Exec, which checks the network configuration. However, if the
	// host does not have the "/dev/net/tun" device then simply skip it and fail
	// later if the container requires network
	if needsTUN {
		tunDev, err := deviceFromHost("/dev/net/tun")
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				uniklog.Warnf("could not find /dev/net/tun in host, skipping it")
			} else {
				return nil, fmt.Errorf("could not get host device /dev/net/tun: %w", err)
			}
		} else {
			devices = append(devices, tunDev)
		}
	}

	if needsKVM {
		kvmDev, err := deviceFromHost("/dev/kvm")
		if err != nil {
			return nil, fmt.Errorf("could not get host device /dev/kvm: %w", err)
		}
		devices = append(devices, kvmDev)
	}

	return devices, nil
}

// setupConsole setups a /dev/console file for the monitor's execution environment
func setupConsole(monRootfs string) error {
	// Create /dev/ptmx as a symlink to /dev/pts/ptmx
	// This is the standard way to provide the PTY master device
	ptmxPath := filepath.Join(monRootfs, "/dev/ptmx")
	err := os.Symlink("pts/ptmx", ptmxPath)
	if err != nil && !os.IsExist(err) {
		return fmt.Errorf("failed to create /dev/ptmx symlink: %w", err)
	}

	// Create /dev/console file
	consolePath := filepath.Join(monRootfs, "/dev/console")
	consoleFile, err := os.OpenFile(consolePath, os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return fmt.Errorf("failed to create /dev/console: %w", err)
	}
	defer consoleFile.Close()

	// Ensure correct permissions
	if err := consoleFile.Chmod(0o666); err != nil {
		return fmt.Errorf("failed to chmod /dev/console: %w", err)
	}

	return nil
}

// mountsForMonitor returns the mounts of the monitor rootfs: the special
// filesystems, the monitor binary, Qemu's data files and the host libraries.
// The libraries can not overlap these mounts, otherMounts or the control
// socket. They are mounted first, so a later mount hides them if they still
// overlap. All the paths must be absolute and clean.
func mountsForMonitor(vmmType hypervisors.VmmType, monitorPath string, monCfg types.MonitorConfig, otherMounts []specs.Mount) ([]specs.Mount, error) {
	procMount := specs.Mount{
		Type:        "proc",
		Source:      "proc",
		Destination: "/proc",
	}
	devMount := specs.Mount{
		Type:        "tmpfs",
		Source:      "tmpfs",
		Destination: "/dev",
		Options:     []string{"nosuid", "strictatime", "mode=755", "size=65536k", "private"},
	}
	devPtsMount := specs.Mount{
		Type:        "devpts",
		Source:      "devpts",
		Destination: "/dev/pts",
		Options:     []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"},
	}

	mounts := []specs.Mount{bindMount(monitorPath, monitorPath, true, true), procMount, devMount, devPtsMount}

	// Decide by the monitor's type, since its binary can have any name.
	if vmmType == hypervisors.QemuVmm {
		dataMounts, err := qemuDataMounts(monCfg.DataFiles)
		if err != nil {
			return nil, err
		}
		mounts = append(mounts, dataMounts...)
	}

	// Without host libraries, the default, there is nothing to check.
	if len(monCfg.HostLibs) == 0 {
		return mounts, nil
	}

	// The host libraries can not overlap anything else that urunc adds in the
	// monitor rootfs.
	reservedPaths := make([]string, 0, len(otherMounts)+len(mounts)+3)
	for _, m := range otherMounts {
		reservedPaths = append(reservedPaths, m.Destination)
	}
	for _, m := range mounts {
		reservedPaths = append(reservedPaths, m.Destination)
	}
	// urunc writes the boot files of a block rootfs and the monitor spec of
	// libcontainer before the mounts. A library mounted there would hide
	// them, so reserve them too.
	reservedPaths = append(reservedPaths, containerRootfsMountPath, "/"+monitorSpecFilename)
	// Reserve the socket itself, not its directory, which might be / (e.g.
	// for /api.sock). A library that contains the socket would make its
	// directory read-only, so neither urunc nor the monitor could create it.
	if monCfg.SocketPath != "" {
		reservedPaths = append(reservedPaths, monCfg.SocketPath)
	}
	libMounts, err := hostLibMounts(monCfg.HostLibs, reservedPaths)
	if err != nil {
		return nil, err
	}

	return append(libMounts, mounts...), nil
}

// hostLibMounts returns a read-only, nodev and nosuid bind mount for each path
// in libs, at the same path in the monitor rootfs. Each path must exist and be
// a regular file or a directory. It can not overlap reservedPaths or another
// path in libs. A path listed twice, e.g. by the monitor and virtiofsd, is
// mounted once. All the paths must be absolute and clean.
func hostLibMounts(libs []string, reservedPaths []string) ([]specs.Mount, error) {
	var valid []string
	var mounts []specs.Mount
	for _, lib := range libs {
		// Any other path in libs that overlaps lib would also overlap a
		// duplicate of lib, so if lib is a duplicate, it is found first.
		path, found := overlappingPath(lib, valid)
		if found {
			if path == lib {
				continue
			}
			return nil, fmt.Errorf("host library path %s overlaps the host library path %s", lib, path)
		}
		path, found = overlappingPath(lib, reservedPaths)
		if found {
			return nil, fmt.Errorf("host library path %s overlaps %s, which urunc adds itself", lib, path)
		}

		info, err := os.Stat(lib)
		if err != nil {
			return nil, fmt.Errorf("failed to get info of host library path %s: %w", lib, err)
		}
		if !info.Mode().IsRegular() && !info.IsDir() {
			return nil, fmt.Errorf("host library path %s is neither a regular file nor a directory", lib)
		}
		valid = append(valid, lib)
		mounts = append(mounts, bindMount(lib, lib, true, true, "nodev", "nosuid"))
	}

	return mounts, nil
}

// qemuDataMounts returns the mounts of Qemu's data files, which come only from
// the data_files of its configuration: either a single directory, mounted as a
// whole at hypervisors.QemuDataDir, or files, each mounted there under its own
// name. Every path must be absolute and clean, as LoadUruncConfig checks, and
// exist on the host. Two files can not have the same name, so a file listed
// twice is an error too. Since a bind mount follows the symlinks of its source,
// a file that is a link (e.g. to ../seabios/bios-256k.bin) brings its target
// along.
func qemuDataMounts(dataFiles []string) ([]specs.Mount, error) {
	var mounts []specs.Mount
	names := make(map[string]string)
	for _, path := range dataFiles {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("failed to get info of qemu data file %s: %w", path, err)
		}
		if info.IsDir() {
			if len(dataFiles) > 1 {
				return nil, fmt.Errorf("qemu data directory %s must be the only entry of data_files", path)
			}
			return []specs.Mount{bindMount(path, hypervisors.QemuDataDir, true, true, "nodev", "nosuid", "noexec")}, nil
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("qemu data file %s is neither a regular file nor a directory", path)
		}
		name := filepath.Base(path)
		other, found := names[name]
		if found {
			return nil, fmt.Errorf("qemu data files %s and %s have the same name", other, path)
		}
		names[name] = path
		mounts = append(mounts, bindMount(path, filepath.Join(hypervisors.QemuDataDir, name), true, true, "nodev", "nosuid", "noexec"))
	}

	return mounts, nil
}

// overlappingPath returns the first of paths that overlaps path, i.e. that:
//   - is the same path, e.g. /proc
//   - contains it, e.g. /dev, which contains /dev/shm
//   - is inside it, e.g. Qemu's /usr/share/qemu inside /usr/share
//
// Either way, a mount at one of the two would hide the other. All the paths
// must be clean and absolute.
func overlappingPath(path string, paths []string) (string, bool) {
	for _, p := range paths {
		if hasPathPrefix(path, p) || hasPathPrefix(p, path) {
			return p, true
		}
	}
	return "", false
}

// hasPathPrefix reports whether path is prefix itself or a path under it.
// Unlike strings.HasPrefix, it compares whole path elements: /usr/lib has the
// path prefix /usr, but /usr2 does not. Both paths must be clean and absolute.
func hasPathPrefix(path string, prefix string) bool {
	if prefix == "/" {
		return true
	}
	return strings.HasPrefix(path, prefix) && (len(path) == len(prefix) || path[len(prefix)] == '/')
}
