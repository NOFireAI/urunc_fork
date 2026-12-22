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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	securejoin "github.com/cyphar/filepath-securejoin"
	pathrs "github.com/cyphar/filepath-securejoin/pathrs-lite"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/internal/confinedfd"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
)

const (
	configFilename    = "config.json"
	stateFilename     = "state.json"
	monitorFilename   = "monitor.json"
	initPidFilename   = "init.pid"
	uruncJSONFilename = "urunc.json"
	rootfsDirName     = "rootfs"
	// netOwnerFilename marks a container whose setup made the tap of its
	// network namespace.
	netOwnerFilename = "net-owner"
)

// maxResolvConfSize bounds how much of the file mounted at /etc/resolv.conf
// is read. A resolv.conf holds a few lines, so 64 KiB leaves plenty of room.
const maxResolvConfSize = 64 << 10

// monitorResources holds the chosen guest rootfs params, the mounts and devices
// that must be replicated inside the monitor's rootfs, whether the monitor gets
// a tap device, and the block parameters the guest needs.
type monitorResources struct {
	Rootfs      types.RootfsParams     `json:"rootfs"`
	Mounts      []specs.Mount          `json:"mounts"`
	Devices     []specs.LinuxDevice    `json:"devices"`
	TUNTAP      bool                   `json:"tuntap"`
	BlockArgs   []types.BlockDevParams `json:"blockArgs"`
	Sharedfs    types.SharedfsParams   `json:"sharedfs"`
	PreStartCmd []string               `json:"preStartCmd,omitempty"`
	// StagedMounts holds the destination and the propagation options of
	// each staged mount, in order.
	StagedMounts []StagedMount `json:"stagedMounts,omitempty"`
	// PreStartCmds are more daemons to start before the monitor, one per
	// entry in VirtiofsExports.
	PreStartCmds    [][]string             `json:"preStartCmds,omitempty"`
	VirtiofsExports []types.VirtiofsExport `json:"virtiofsExports,omitempty"`
	InitrdFiles     []types.InitrdFile     `json:"initrdFiles,omitempty"`
	// GatewayNet is the network of a guest on a user-mode network gateway,
	// nil for any other. Its socket is one of HostFiles.
	GatewayNet *types.NetDevParams `json:"gatewayNet,omitempty"`
	// HostFiles are the host files the monitor gets at a path a less
	// trusted user may control, which are mounted through no symlink, and
	// so not with Mounts (see mountHostFile).
	HostFiles []hostFileMount `json:"hostFiles,omitempty"`
}

// saveMonitorResources stores the monitorResources passed as an argument in a JSON
// file under the container's base
// directory, so that the reexec's Exec can read it back.
func saveMonitorResources(baseDir string, res monitorResources) error {
	data, err := json.Marshal(res)
	if err != nil {
		return err
	}

	path := filepath.Join(baseDir, monitorFilename)

	// monitor.json is internal runtime state, written and read back only by the
	// urunc runtime. Keep it owner-only.
	return os.WriteFile(path, data, 0o600)
}

// loadMonitorResources reads the monitor resources file stored by InitialSetup.
func loadMonitorResources(baseDir string) (monitorResources, error) {
	var res monitorResources

	path := filepath.Join(baseDir, monitorFilename)
	data, err := os.ReadFile(path)
	if err != nil {
		return res, err
	}

	err = json.Unmarshal(data, &res)

	return res, err
}

// copyFile copies the content of source to a new file.
//
// Arguments:
//   - source: the content to copy.
//   - targetPath: the path of the copy. Missing parent directories are
//     created. copyFile follows symlinks, so targetPath must lie in a
//     directory that urunc controls, never in the image.
//
// Returns:
//   - an error when targetPath or a parent directory can not be created, or
//     when the copy fails.
func copyFile(source io.Reader, targetPath string) error {
	targetDir := filepath.Dir(targetPath)
	err := os.MkdirAll(targetDir, 0755)
	if err != nil {
		return err
	}

	target, err := os.Create(targetPath)
	if err != nil {
		return err
	}
	defer target.Close()

	_, err = io.Copy(target, source)
	if err != nil {
		return err
	}

	return nil
}

// moveFile moves a regular file out of the container rootfs, and removes the
// original file afterwards.
//
// Arguments:
//   - rootfs: the container rootfs.
//   - path: the file inside rootfs. The file must be a regular file. A
//     symlink resolves inside rootfs, and the file behind the symlink moves.
//   - targetPath: the path of the moved file, in a directory that urunc
//     controls. Missing parent directories are created.
//
// Returns:
//   - an error when path can not be opened or is not a regular file, when the
//     copy fails, or when the original file can not be removed.
func moveFile(rootfs string, path string, targetPath string) error {
	resolved, err := resolveInRootfs(rootfs, path)
	if err != nil {
		return err
	}
	root, err := confinedfd.OpenRoot(rootfs)
	if err != nil {
		return err
	}
	defer root.Close()

	// The copy and the removal act on the same entry of one open parent
	// directory, so no path is resolved again between the two. OpenAt takes
	// parent as its root. resolveInRootfs leaves no symlink in resolved, so
	// name is the file itself.
	parent, err := pathrs.OpenatInRoot(root, filepath.Dir(resolved))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(resolved)
	source, err := confinedfd.OpenAt(parent, name, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer source.Close()

	err = copyFile(source, targetPath)
	if err != nil {
		return err
	}

	err = unix.Unlinkat(int(parent.Fd()), name, 0)
	if err != nil {
		return fmt.Errorf("failed to remove %s: %w", path, err)
	}

	return nil
}

// resolveInRootfs resolves a path inside a rootfs with SecureJoin. The result
// holds no symlink when resolveInRootfs returns. The fd-based helpers then act
// on the file itself, not on a symlink to the file. A dangling symlink, such
// as /etc/resolv.conf in many images, resolves to its missing target, which
// pathrs can then create.
//
// Arguments:
//   - rootfs: the path of the rootfs.
//   - path: the path inside rootfs. Symlinks resolve inside rootfs.
//
// Returns:
//   - the resolved path inside rootfs, absolute and clean. The rootfs itself
//     is "/".
//   - an error when SecureJoin fails.
func resolveInRootfs(rootfs string, path string) (string, error) {
	resolved, err := securejoin.SecureJoin(rootfs, path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(rootfs, resolved)
	if err != nil {
		return "", err
	}

	return filepath.Join("/", rel), nil
}

// loadSpec returns the Spec found in the given bundle directory
func loadSpec(bundleDir string) (*specs.Spec, error) {
	var spec specs.Spec

	absBundleDir, err := filepath.Abs(bundleDir)
	if err != nil {
		return nil, fmt.Errorf("failed to find absolute path of bundle: %w", err)
	}

	configFile := filepath.Join(absBundleDir, configFilename)
	specData, err := os.ReadFile(configFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read specification file: %w", err)
	}

	if err := json.Unmarshal(specData, &spec); err != nil {
		return nil, fmt.Errorf("failed to parse specification json: %w", err)
	}

	return &spec, nil
}

// writePidFile writes the content of pid to the file defined by path
func writePidFile(path string, pid int) error {
	var (
		tmpDir  = filepath.Dir(path)
		tmpName = filepath.Join(tmpDir, "."+filepath.Base(path))
	)
	f, err := os.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_SYNC, 0o666)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.Itoa(pid))
	f.Close()
	if err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// handleQueueProxy adds a hardcoded IP to the process's environment.
// Then, the container is identified as a non-bima container
// and is spawned using runc.
func handleQueueProxy(spec specs.Spec, configFile string) error {
	var readinessProbeEnv string
	for i, envVar := range spec.Process.Env {
		if strings.HasPrefix(envVar, "SERVING_READINESS_PROBE") {
			spec.Process.Env = remove(spec.Process.Env, i)
			re := regexp.MustCompile(`"host"\s*:\s*"[^"]+"`)
			readinessProbeEnv = re.ReplaceAllString(envVar, `"host":"`+constants.QueueProxyRedirectIP+`"`)
			break
		}
	}

	redirectIPEnv := fmt.Sprintf("REDIRECT_IP=%s", constants.QueueProxyRedirectIP)
	envs := []string{readinessProbeEnv, redirectIPEnv}
	spec.Process.Env = append(spec.Process.Env, envs...)

	// Get permissions of specification file
	fileInfo, err := os.Stat(configFile)
	if err != nil {
		return fmt.Errorf("error getting file info: %v", err)
	}
	permissions := fileInfo.Mode()

	// Write the modified struct back to the JSON file
	updatedData, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("error marshalling JSON: %v", err)
	}

	err = os.WriteFile(configFile, updatedData, permissions)
	if err != nil {
		return fmt.Errorf("error writing to file: %v", err)
	}

	// Exec runc to handle the Queue Proxy container
	return nil
}

func remove(s []string, i int) []string {
	return append(s[:i], s[i+1:]...)
}

func checkValidNsPath(path string) error {
	// only set to join this namespace if it exists
	if _, err := os.Lstat(path); err != nil {
		return ErrNotExistingNS
	}
	// do not allow namespace path with comma as we use it to separate
	// the namespace paths
	if strings.ContainsRune(path, ',') {
		return fmt.Errorf("invalid namespace path %s", path)
	}

	return nil
}

func convertUint32ToIntSlice(valSlice []uint32, size int) []int {
	retSlice := make([]int, size)
	for i, val := range valSlice {
		retSlice[i] = int(val)
	}

	return retSlice
}

// TODO: Use it when we enable user namespaces
// func encodeIDMapping(idMap []specs.LinuxIDMapping) ([]byte, error) {
// 	data := bytes.NewBuffer(nil)
// 	for _, im := range idMap {
// 		line := fmt.Sprintf("%d %d %d\n", im.ContainerID, im.HostID, im.Size)
// 		if _, err := data.WriteString(line); err != nil {
// 			return nil, err
// 		}
// 	}
// 	return data.Bytes(), nil
// }

// vhostSocketPath returns the --socket-path argument of a virtiofsd PreStartCmd,
// or "" when the command creates no such socket (e.g. 9pfs, block, no rootfs).
func vhostSocketPath(argv []string) string {
	for _, a := range argv {
		if sock, ok := strings.CutPrefix(a, "--socket-path="); ok {
			return sock
		}
	}
	return ""
}

// waitAndChmodSocket waits for a unix socket to be created, then sets its mode.
// virtiofsd is spawned before the monitor drops to the container user, and its
// vhost-user socket belongs to the user virtiofsd runs as (see
// preStartCredential), which is not always the user of the monitor. So while
// still root we wait for the socket and relax its mode, so the monitor can
// connect. Waiting also absorbs virtiofsd's startup race, where the socket does
// not yet exist when spawnProcess returns. The socket lives in the pivoted
// monitor rootfs, so widening its mode does not expose it beyond this
// container's namespace.
func waitAndChmodSocket(path string, mode os.FileMode, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("could not chmod vhost-user socket %s: %w", path, err)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("vhost-user socket %s did not appear within %s", path, timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// preStartCredential returns the identity a PreStartCmd (virtiofsd) runs as,
// for a container whose process runs as user. A nil credential keeps the
// caller's, root.
//
// virtiofsd performs the guest's file operations on the shared rootfs and
// volumes with its own host identity. For a root container that is root, as
// the container itself. For a non-root container it is the container user, so
// the guest gets no more on the host files than the container user has, as with
// runc. When virtiofsd maps the container user onto the host owner of a volume
// (the map:<guest>:<host>:<count> form of --translate-uid/--translate-gid, see
// virtiofsIDTranslations), it runs as that host owner instead: the guest user
// then reads and writes the volume as its owner, and its new files land under
// that owner. The supplementary groups are the container's, such as a fsGroup.
func preStartCredential(argv []string, user specs.User) *syscall.Credential {
	if user.UID == 0 {
		return nil
	}
	cred := &syscall.Credential{
		Uid:    user.UID,
		Gid:    user.GID,
		Groups: append([]uint32(nil), user.AdditionalGids...),
	}
	if host, ok := translatedHostID(argv, "--translate-uid", user.UID); ok {
		cred.Uid = host
	}
	if host, ok := translatedHostID(argv, "--translate-gid", user.GID); ok {
		cred.Gid = host
	}
	return cred
}

// translatedHostID returns the host id that a "map:<guest>:<host>:<count>"
// value of the virtiofsd option opt maps the guest id onto, and whether argv
// has such a value. Both the "opt value" and the "opt=value" forms are read.
func translatedHostID(argv []string, opt string, guest uint32) (uint32, bool) {
	for i, a := range argv {
		val, ok := strings.CutPrefix(a, opt+"=")
		if !ok {
			if a != opt || i+1 >= len(argv) {
				continue
			}
			val = argv[i+1]
		}
		f := strings.Split(val, ":")
		if len(f) != 4 || f[0] != "map" {
			continue
		}
		g, err1 := strconv.ParseUint(f[1], 10, 32)
		h, err2 := strconv.ParseUint(f[2], 10, 32)
		n, err3 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if uint64(guest) < g || uint64(guest) >= g+n {
			continue
		}
		// A range that runs past the last 32-bit id maps nothing there.
		host := h + (uint64(guest) - g)
		if host > math.MaxUint32 {
			continue
		}
		return uint32(host), true
	}
	return 0, false
}

// spawnProcess starts the process described by argv, whose first element is the
// binary, as cred, or as the caller when cred is nil, and returns it. An empty
// argv is a no-op and returns no process.
func spawnProcess(argv []string, cred *syscall.Credential) (*os.Process, error) {
	if len(argv) == 0 {
		return nil, nil
	}

	// argv is built by urunc, based on its config, not untrusted input
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}

	err := cmd.Start()
	if err != nil {
		return nil, hintHostLibs(fmt.Errorf("failed to start %s: %w", argv[0], err))
	}

	return cmd.Process, nil
}

// startPreStartCmds starts the PreStartCmds of the monitor (virtiofsd), each as
// the identity preStartCredential picks for it for a container whose process
// runs as user. It waits up to sockTimeout for the vhost-user socket of each
// and relaxes its mode (see waitAndChmodSocket). It returns the processes it
// started, also when it fails, so that the caller stops them (see
// stopProcesses) if the monitor does not start.
func startPreStartCmds(cmds [][]string, user specs.User, sockTimeout time.Duration) ([]*os.Process, error) {
	var procs []*os.Process
	for _, cmd := range cmds {
		p, err := spawnProcess(cmd, preStartCredential(cmd, user))
		if err != nil {
			return procs, err
		}
		if p != nil {
			procs = append(procs, p)
		}
		if sock := vhostSocketPath(cmd); sock != "" {
			if err = waitAndChmodSocket(sock, 0o666, sockTimeout); err != nil {
				return procs, err
			}
		}
	}
	return procs, nil
}

// stopProcesses kills and reaps procs, the PreStartCmds of a monitor that does
// not start, so that no virtiofsd keeps serving the container's files. After
// the drop to the monitor's user (see monitorUser), a process that runs as
// another user (see preStartCredential) can not be signalled any more. It is
// left running, with a warning.
func stopProcesses(procs []*os.Process) {
	for _, p := range procs {
		if err := p.Kill(); err != nil {
			if !errors.Is(err, os.ErrProcessDone) {
				uniklog.WithError(err).Warnf("could not stop process %d", p.Pid)
			}
			continue
		}
		_, _ = p.Wait()
	}
}

// hintHostLibs adds a hint about host_libs to an error of executing a binary
// in the monitor rootfs. urunc mounts the binary there before executing it.
// An ENOENT of execve then means that an interpreter of the binary is
// missing, e.g. the dynamic loader of a dynamically linked binary without its
// libraries in host_libs.
//
// Arguments:
//   - err: the error of the execution.
//
// Returns:
//   - err with the hint, when err is ENOENT.
//   - err as it is, otherwise.
func hintHostLibs(err error) error {
	if !errors.Is(err, unix.ENOENT) {
		return err
	}
	return fmt.Errorf("%w (an interpreter of the binary is missing, e.g. the dynamic loader of a dynamically linked binary, which needs its libraries in host_libs)", err)
}

// resolveAgainstBase returns path unchanged when it is absolute, otherwise it
// resolves path relative to base (making base absolute first if needed).
func resolveAgainstBase(base string, path string) (string, error) {
	resolvedPath := path

	if !filepath.IsAbs(path) {
		baseAbs := base
		var err error

		if !filepath.IsAbs(base) {
			baseAbs, err = filepath.Abs(base)
			if err != nil {
				return "", fmt.Errorf("could not get absolute path of %s: %w", base, err)
			}
		}
		resolvedPath = filepath.Join(baseAbs, path)
	}

	return resolvedPath, nil
}

// fileExists reports whether fpath can be stat'd.
func fileExists(fpath string) bool {
	var fileInfo unix.Stat_t

	err := unix.Stat(fpath, &fileInfo)
	if err != nil {
		uniklog.Infof("Stat %s failed with: %v", fpath, err)
		return false
	}

	return true
}

// containsNS checks if the container's configuration contains a specific namespace
func findNS(namespaces []specs.LinuxNamespace, nsType specs.LinuxNamespaceType) (string, error) {
	for _, ns := range namespaces {
		if ns.Type == nsType {
			err := checkValidNsPath(ns.Path)
			if err != nil {
				return "", err
			}
			return ns.Path, nil
		}
	}

	return "", fmt.Errorf("namespace %s was not found", string(nsType))
}

func executeHook(hook specs.Hook, state []byte) error {
	var stdout, stderr bytes.Buffer
	var cancel context.CancelFunc
	ctx := context.Background()

	// Apply hook-specific timeout if set, otherwise use global config timeout
	if hook.Timeout != nil && *hook.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(*hook.Timeout)*time.Second)
	}
	if cancel != nil {
		defer cancel()
	}

	// Skip the first argument (the binary name) because CommandContext() adds
	// the binary path as the first arg automatically.
	args := hook.Args
	if len(args) > 0 {
		args = args[1:]
	}
	// Hook path and args come from OCI runtime spec configuration.
	// We are expected to execute whatever is there.
	cmd := exec.CommandContext(ctx, hook.Path, args...) // nolint:gosec
	cmd.Env = hook.Env
	cmd.Stdin = bytes.NewReader(state)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("failed hook: %s stdout: %s stderr %s error: %w", hook.Path, stdout.String(), stderr.String(), err)
	}

	return nil
}

// resolvConfMount returns the mount of the container's /etc/resolv.conf,
// or false when there is none. Mounts apply in order, so the last one is the
// file the container sees.
func resolvConfMount(mounts []specs.Mount) (specs.Mount, bool) {
	for i := len(mounts) - 1; i >= 0; i-- {
		if filepath.Clean(mounts[i].Destination) == "/etc/resolv.conf" {
			return mounts[i], true
		}
	}
	return specs.Mount{}, false
}

// readHostFile reads the start of a regular file of the host, such as the
// source of a bind mount.
//
// Arguments:
//   - path: the file on the host. Symlinks resolve as in os.Open.
//   - limit: the most bytes to read. A larger file is cut at limit.
//
// Returns:
//   - at most limit bytes from the start of the file.
//   - an error when path can not be opened or read, or when path is not a
//     regular file. In the last case the error wraps confinedfd.ErrNotRegular.
func readHostFile(path string, limit int64) ([]byte, error) {
	// The type check comes before the open, since opening a FIFO blocks and
	// opening a device node runs its driver.
	f, _, err := confinedfd.OpenHostWithStat(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return io.ReadAll(io.LimitReader(f, limit))
}

func getDNSServer(mounts []specs.Mount) string {
	m, ok := resolvConfMount(mounts)
	if !ok {
		return ""
	}
	resolvConf := m.Source

	data, err := readHostFile(resolvConf, maxResolvConfSize)
	if err != nil {
		uniklog.Warnf("Failed to read %s: %v", resolvConf, err)
		return ""
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr := net.ParseIP(fields[1])
		if addr != nil && addr.To4() != nil && !addr.IsLoopback() {
			return addr.String()
		}
	}

	uniklog.Warnf("no usable IPv4 nameserver found in %s; the guest will use the default DNS server", resolvConf)
	return ""
}

// markNetOwner records in baseDir that the container's setup made the tap of
// its network namespace, for Delete to remove it.
func markNetOwner(baseDir string) error {
	return os.WriteFile(filepath.Join(baseDir, netOwnerFilename), nil, 0o600)
}

// ownsNet reports whether markNetOwner recorded the container in baseDir as
// the one that made the tap of its network namespace.
func ownsNet(baseDir string) bool {
	_, err := os.Lstat(filepath.Join(baseDir, netOwnerFilename))
	return err == nil
}
