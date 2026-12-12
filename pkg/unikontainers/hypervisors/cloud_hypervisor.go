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

package hypervisors

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

const (
	CloudHypervisorVmm    VmmType = "cloud-hypervisor"
	CloudHypervisorBinary string  = "cloud-hypervisor"

	chPowerButtonURL = "http://localhost/api/v1/vm.power-button"
	chAPITimeout     = 2 * time.Second
)

type CloudHypervisor struct {
	binaryPath string
	binary     string
}

// Signal turns SIGTERM and SIGINT into a press of the guest's power button,
// so the guest can shut down on its own, and leaves the monitor running: a
// SIGKILL follows if the guest does not exit in time. The caller passes the
// control socket only for a guest that acts on the button. Without a control
// socket, or if the API fails, the monitor gets the signal.
func (ch *CloudHypervisor) Signal(pid int, signal unix.Signal, ctrlSock string) error {
	if ctrlSock != "" && (signal == unix.SIGTERM || signal == unix.SIGINT) {
		err := ch.pressPowerButton(ctrlSock)
		if err == nil {
			return nil
		}
		vmmLog.Warnf("signalling the monitor instead: %v", err)
	}
	return signalProcess(pid, signal)
}

// pressPowerButton presses the guest's power button through the REST API on
// socketPath. The guest sees an ACPI power button on x86 and a GPIO power key
// on arm64, and its init decides what to do with it.
func (ch *CloudHypervisor) pressPowerButton(socketPath string) error {
	client := http.Client{
		Timeout: chAPITimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, chPowerButtonURL, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cloud-hypervisor power button: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("cloud-hypervisor power button: %s", resp.Status)
	}
	return nil
}

func (ch *CloudHypervisor) Stop(pid int) error {
	return killProcess(pid)
}

func (ch *CloudHypervisor) Ok() error {
	return nil
}

// UsesKVM returns true as Cloud Hypervisor is a KVM-based VMM
func (ch *CloudHypervisor) UsesKVM() bool {
	return true
}

// UsesTUNTAP reports that the guest gets its network through a tap device.
func (ch *CloudHypervisor) UsesTUNTAP() bool {
	return true
}

// SupportsControlSocket reports that Cloud Hypervisor exposes a control socket
// (its REST API socket).
func (ch *CloudHypervisor) SupportsControlSocket() bool {
	return true
}

// SupportsSharedfs returns true as Cloud Hypervisor supports virtiofs
func (ch *CloudHypervisor) SupportsSharedfs(fsType string) bool {
	switch fsType {
	case "virtio":
		return true
	default:
		return false
	}
}

func (ch *CloudHypervisor) Path() string {
	return ch.binaryPath
}

// BuildExecCmd builds and validates the Cloud Hypervisor command arguments without executing.
func (ch *CloudHypervisor) BuildExecCmd(args types.ExecArgs, ukernel types.Unikernel) ([]string, error) {
	chMem := BytesToStringMB(args.MemSizeB)

	// Start building the command
	exArgs := []string{ch.binaryPath}

	// Expose the REST API socket only when socket_path is set, so the runtime
	// can talk to Cloud Hypervisor after boot.
	if args.SocketPath != "" {
		exArgs = append(exArgs, "--api-socket", "path="+args.SocketPath)
	}

	// Memory configuration. A vhost-user daemon maps the guest memory, so
	// any virtio-fs export needs it shared.
	if args.Sharedfs.Type == "virtiofs" || len(args.VirtiofsExports) > 0 {
		memArg := "size=" + chMem + "M,shared=on"
		exArgs = append(exArgs, "--memory", memArg)
	} else {
		memArg := "size=" + chMem + "M"
		exArgs = append(exArgs, "--memory", memArg)
	}

	// CPU configuration
	if args.VCPUs > 0 {
		cpuArg := "boot=" + strconv.FormatUint(uint64(args.VCPUs), 10)
		exArgs = append(exArgs, "--cpus", cpuArg)
	}

	// Kernel path
	exArgs = append(exArgs, "--kernel", args.UnikernelPath)

	// A guest asking for hvc0 gets a virtio console and no serial port, as
	// with qemu. Any other guest keeps the serial port on the tty.
	if wantsVirtioConsole(args.Command) {
		exArgs = append(exArgs, "--console", "tty", "--serial", "off")
	} else {
		exArgs = append(exArgs, "--console", "off", "--serial", "tty")
	}

	// Seccomp configuration
	if args.Seccomp {
		exArgs = append(exArgs, "--seccomp", "true")
	} else {
		exArgs = append(exArgs, "--seccomp", "false")
	}

	// Network configuration
	if args.Net.TapDev != "" {
		netCli := ukernel.MonitorNetCli(args.Net.TapDev, args.Net.MAC)
		if len(netCli) == 0 {
			// No mtu= here. urunc sets the tap's MTU when it creates the
			// device, from the interface it redirects, so naming it again
			// only makes the monitor repeat the work. It cannot: the monitor
			// runs as the container's user and SIOCSIFMTU needs CAP_NET_ADMIN,
			// so an image running as anyone but root fails to boot here.
			netArg := fmt.Sprintf("tap=%s,mac=%s", args.Net.TapDev, args.Net.MAC)
			exArgs = append(exArgs, "--net", netArg)
		} else {
			exArgs = append(exArgs, netCli...)
		}
	}

	// Block device configuration
	blockArgs := ukernel.MonitorBlockCli()
	namesImageType := true
	if len(blockArgs) > 0 {
		namesImageType = ch.namesImageType()
	}
	for _, blockArg := range blockArgs {
		if len(blockArg.ExactArgs) > 0 {
			exArgs = append(exArgs, blockArg.ExactArgs...)
		} else if blockArg.Path != "" {
			// The option string is split on commas, with no escape.
			if strings.ContainsRune(blockArg.Path, ',') {
				return nil, fmt.Errorf("cloud-hypervisor: block device %q: a comma cannot be passed in --disk", blockArg.Path)
			}
			diskArg := "path=" + blockArg.Path
			if blockArg.ID != "" {
				diskArg += ",id=" + blockArg.ID
			}
			if blockArg.ReadOnly {
				diskArg += ",readonly=on"
			}
			if blockArg.Serial != "" {
				diskArg += ",serial=" + blockArg.Serial
			}
			// cloud-hypervisor v54.0 removed image type autodetection and
			// refuses a --disk that does not name one. What urunc hands it
			// is a block device or a raw file, never a qcow2, so say so,
			// the way the qemu path says format=raw, and a guest that writes
			// a qcow2 header to its disk does not change how it is opened.
			// The parameter exists since v51.0. An older cloud-hypervisor
			// rejects it and gets the disk without it, as it detects the
			// type; urunc refuses the overlay-block root on it (see
			// CheckRawDiskType).
			if namesImageType {
				diskArg += ",image_type=raw"
			}
			exArgs = append(exArgs, "--disk", diskArg)
		}
	}

	// Initrd configuration
	if args.InitrdPath != "" {
		exArgs = append(exArgs, "--initramfs", args.InitrdPath)
	}

	// Check for extra initrd from unikernel monitor args
	extraMonArgs := ukernel.MonitorCli()
	if extraMonArgs.ExtraInitrd != "" {
		exArgs = append(exArgs, "--initramfs", extraMonArgs.ExtraInitrd)
	}

	switch args.Sharedfs.Type {
	case "virtiofs":
		exArgs = append(exArgs, "--fs", "tag=fs0,socket=/tmp/vhostqemu")
	default:
		// No shared filesystem
	}
	for _, e := range args.VirtiofsExports {
		spec, err := virtiofsExportSpec("cloud-hypervisor", e)
		if err != nil {
			return nil, err
		}
		exArgs = append(exArgs, "--fs", spec)
	}

	// Cloud Hypervisor allows a single vsock device, a host unix socket that
	// multiplexes guest ports. vAccel (guest-initiated) and the exec agent
	// (host-initiated) share it; both get the guest CID urunc drew for the
	// container.
	switch {
	case args.VAccelType == "vsock":
		vsockArg := fmt.Sprintf("cid=%d,socket=%s/vaccel.sock", args.VSockDevID, args.VSockDevPath)
		exArgs = append(exArgs, "--vsock", vsockArg)
	case args.AgentVsockCID != 0:
		// Container boot: expose the vsock so urunc exec can reach the in-guest
		// agent by connecting to this socket and asking for the agent port.
		vsockArg := fmt.Sprintf("cid=%d,socket=%s", args.AgentVsockCID, args.AgentVsockUDS)
		exArgs = append(exArgs, "--vsock", vsockArg)
	}

	if len(extraMonArgs.OtherArgs) > 0 {
		exArgs = append(exArgs, extraMonArgs.OtherArgs...)
	}

	// Add the command line arguments for the kernel
	exArgs = append(exArgs, "--cmdline", args.Command)

	vmmLog.WithField("cloud-hypervisor command", exArgs).Debug("Ready to execve cloud-hypervisor")

	return exArgs, nil
}

// PreExec performs pre-execution setup. Cloud Hypervisor has no special pre-exec requirements.
func (ch *CloudHypervisor) PreExec(_ types.ExecArgs) error {
	return nil
}

// chImageTypeMajor is the first major version of cloud-hypervisor whose --disk
// takes image_type.
const chImageTypeMajor = 51

// chVersionProbeTimeout bounds how long cloud-hypervisor --version may take.
const chVersionProbeTimeout = 2 * time.Second

// chVersionRe finds the version in the output of cloud-hypervisor --version,
// such as "cloud-hypervisor v52.0.0".
var chVersionRe = regexp.MustCompile(`(?:^|\s)v?(\d+)\.(\d+)`)

// chVersion is a cloud-hypervisor version, as far as urunc needs it.
type chVersion struct {
	major, minor int
}

// chVersions caches, per cloud-hypervisor binary, the version it reports.
var chVersions sync.Map

// cloudHypervisorVersion returns the version that the cloud-hypervisor at path
// reports with --version, and false when it cannot tell. The answer is cached
// per path, size and modification time, so a replaced binary is asked again.
func cloudHypervisorVersion(path string) (chVersion, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return chVersion{}, false
	}
	key := chVersionKey(path, info)
	if v, ok := chVersions.Load(key); ok {
		return v.(chVersion), true
	}
	ctx, cancel := context.WithTimeout(context.Background(), chVersionProbeTimeout)
	defer cancel()
	// path is the cloud-hypervisor of urunc's configuration, not untrusted input.
	out, err := exec.CommandContext(ctx, path, "--version").Output() //nolint:gosec
	if err != nil {
		vmmLog.Warnf("could not run %s --version: %v", path, err)
		return chVersion{}, false
	}
	m := chVersionRe.FindStringSubmatch(string(out))
	if m == nil {
		vmmLog.Warnf("no version in the output of %s --version: %q", path, strings.TrimSpace(string(out)))
		return chVersion{}, false
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return chVersion{}, false
	}
	v := chVersion{major: major, minor: minor}
	chVersions.Store(key, v)
	return v, true
}

// chVersionKey is the key of chVersions for the binary at path.
func chVersionKey(path string, info os.FileInfo) string {
	return fmt.Sprintf("%s\x00%d\x00%d", path, info.Size(), info.ModTime().UnixNano())
}

// namesImageType reports whether the --disk of this cloud-hypervisor takes
// image_type. One whose version urunc cannot tell is taken to take it, so an
// older one refuses the disk rather than detecting its type.
func (ch *CloudHypervisor) namesImageType() bool {
	v, ok := cloudHypervisorVersion(ch.binaryPath)
	if !ok || v.major >= chImageTypeMajor {
		return true
	}
	vmmLog.Warnf("cloud-hypervisor %s is v%d.%d, older than v%d.0, and gets its disks without image_type=raw: it detects their type", ch.binaryPath, v.major, v.minor, chImageTypeMajor)
	return false
}

// CheckRawDiskType returns an error when vmm cannot be told that a disk is raw.
// A guest that writes a qcow2 header to such a disk makes the monitor open it
// as a qcow2 image on the next boot, so a disk that the guest writes and that
// outlives the boot, such as the upper of an overlay-block root, needs it.
// Only a cloud-hypervisor older than v51.0 cannot be told. One whose version
// urunc cannot tell passes, since it gets image_type=raw and refuses it if it
// is older.
func CheckRawDiskType(vmm types.VMM) error {
	ch, ok := vmm.(*CloudHypervisor)
	if !ok {
		return nil
	}
	v, ok := cloudHypervisorVersion(ch.binaryPath)
	if !ok || v.major >= chImageTypeMajor {
		return nil
	}
	return fmt.Errorf("cloud-hypervisor %s is v%d.%d: a disk that the guest writes needs v%d.0 or newer, which can be told that the disk is raw (image_type=raw)",
		ch.binaryPath, v.major, v.minor, chImageTypeMajor)
}
