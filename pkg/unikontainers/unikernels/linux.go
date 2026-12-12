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
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/initrd"
	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
)

const (
	LinuxUnikernel   string = "linux"
	urunitConfPath   string = "/urunit.conf"
	retainInitrdPath string = "/sys/firmware/initrd"
	// containerBootInit is the init of a generic container boot: /init in the
	// boot initrd. It is the init mode of the urunit binary, which mounts the
	// shared container rootfs, switches to it and becomes the supervisor of
	// the container's command. The exec agent runs inside that supervisor.
	containerBootInit string = "/init"
	defaultHostname   string = "urunc"
	envStartMarker    string = "UES"
	envEndMarker      string = "UEE"
	lpcStartMarker    string = "UCS" // Linux process config start marker
	lpcEndMarker      string = "UCE" // Linux process config end marker
	blkStartMarker    string = "UBS" // Block-based mounts start marker
	blkEndMarker      string = "UBE" // Block-based mounts end marker
	padMarker         string = "PAD" // Ends the configuration; padding follows
)

type Linux struct {
	App        string
	Command    string
	Args       []string // application command, verbatim, for urunit
	Monitor    string
	Hostname   string
	Env        []string
	Net        LinuxNet
	Blk        []types.BlockDevParams
	RootFsType string
	// RootFsFsType is the filesystem of a block rootfs (e.g. ext2). A generic
	// container boot uses it to spell rootfstype= on the kernel command line so
	// the boot initrd's /init can mount /dev/vda.
	RootFsFsType string
	// Verbose mirrors urunc's log verbosity: when false the guest kernel boots
	// quietly (see CommandString).
	Verbose    bool
	InitrdConf bool
	ProcConfig types.ProcessConfig
	// ContainerBoot marks a generic container boot (see types.UnikernelParams).
	// The guest then boots BootInitrd, the host boot initrd mounted into the
	// monitor rootfs, through a private copy carrying the urunit configuration.
	ContainerBoot bool
	BootInitrd    string
	// InitrdFiles go into that private copy too, next to /urunit.conf.
	InitrdFiles []types.InitrdFile
}

type LinuxNet struct {
	Address string
	Gateway string
	Mask    string
}

func IsIPInSubnet(ln LinuxNet) bool {
	ip := net.ParseIP(ln.Address)
	gw := net.ParseIP(ln.Gateway)
	mask := net.IPMask(net.ParseIP(ln.Mask).To4())
	subnet := gw.Mask(mask)

	return ip.Mask(mask).Equal(subnet)
}

// hostnameRe matches a host name the kernel's ip= can carry: one label of at
// most 64 bytes, the size of the kernel's node name. A '.' ends the host name
// in ip=, a ':' ends the field, and the kernel splits its command line on
// blanks, '\v', '\f', '\r' and 0xA0.
var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// ValidHostname reports whether name can be the host name in the kernel's ip=.
func ValidHostname(name string) bool {
	return hostnameRe.MatchString(name)
}

// kernelHostname returns the host name for the kernel's ip= argument: the
// container's, or urunc when it is unset or invalid.
func kernelHostname(name string) string {
	if !ValidHostname(name) {
		return defaultHostname
	}
	return name
}

// initEntry is the init the kernel starts: the application, or for a
// container boot the boot initrd's /init, on every host and under every root.
func (l *Linux) initEntry() string {
	if !l.ContainerBoot || (l.App != "" && l.App != containerBootInit) {
		return l.App
	}
	return containerBootInit
}

func (l *Linux) CommandString() (string, error) {
	rdinit := ""
	bootParams := "panic=-1"

	// TODO: Check if this check causes any performance drop
	// or explore alternative implementations
	// Mirror urunc's log verbosity onto the guest kernel console. When urunc is
	// not in a debug level, boot quietly (quiet lowers the console log level so
	// only warnings and worse are printed); a debug level leaves the kernel's
	// default verbose console output in place.
	if !l.Verbose {
		bootParams += " quiet"
	}

	consoleStr := ""
	switch {
	case l.ContainerBoot && (l.Monitor == "qemu" || l.Monitor == "cloud-hypervisor"):
		// The boot kernel of a container boot must have
		// CONFIG_VIRTIO_CONSOLE=y (docs/package/index.md, bootKernel). QEMU
		// and Cloud Hypervisor provide a virtio console (hvc0). Prefer it over
		// the emulated UART, where every output byte costs a VM exit, and
		// a guest writing a burst to stdout blocks until the UART drains.
		// With no UART in use, also skip the 8250 driver probing at boot.
		//
		// On arm64, Cloud Hypervisor's UART is a PL011, ttyAMA0, with no
		// ttyS0, and enabling it appends earlycon= to the command line
		// after the "--" that starts the app's arguments.
		//
		// Firecracker has no virtio console, so it keeps ttyS0 on both
		// amd64 and arm64.
		consoleStr = "console=hvc0 8250.nr_uarts=0"
	case l.Monitor == "hvi" && runtime.GOARCH == "arm64":
		// hvi has no virtio console. Its arm64 UART is a PL011.
		consoleStr = "console=ttyAMA0"
	case l.Monitor == "qemu" && runtime.GOARCH == "arm64":
		// Any other Linux guest brings its own kernel, which may lack a
		// virtio console, and keeps the UART. QEMU's arm64 UART is a
		// PL011.
		consoleStr = "console=ttyAMA0"
	default:
		consoleStr = "console=ttyS0"
	}
	bootParams += " " + consoleStr

	switch l.RootFsType {
	case "block":
		rootParams := "root=/dev/vda rw"
		// A generic container boot hands mounting to the boot initrd's /init,
		// which needs the filesystem to mount /dev/vda. A urunit guest mounts the
		// rootfs itself and does not need it on the command line.
		if l.ContainerBoot && l.RootFsFsType != "" {
			rootParams += " rootfstype=" + l.RootFsFsType
		}
		bootParams += " " + rootParams
	case "initrd":
		rootParams := "root=/dev/ram0 rw"
		rdinit = "rd"
		bootParams += " " + rootParams
	case "9pfs":
		rootParams := "root=fs0 rw rootfstype=9p rootflags="
		rootParams += "trans=virtio,version=9p2000.L,msize=5000000,cache=mmap,posixacl"
		bootParams += " " + rootParams
	case "virtiofs":
		rootParams := "root=fs0 rw rootfstype=virtiofs"
		bootParams += " " + rootParams
	case "overlay-block":
		// The initrd's /urunc-rootfs-lower and /urunc-rootfs-upper name the
		// root, and /init refuses a root= next to them.
	}
	if l.Net.Address != "" {
		netParams := fmt.Sprintf("ip=%s::%s:%s:%s:eth0:off",
			l.Net.Address,
			l.Net.Gateway,
			l.Net.Mask,
			kernelHostname(l.Hostname))
		bootParams += " " + netParams
	}
	switch {
	case !l.InitrdConf:
		for _, eVar := range l.Env {
			bootParams += " " + eVar
		}
	case l.ContainerBoot:
		// The environment travels in the urunit configuration appended to the
		// boot initrd. Its /init copies that file into the new root and points
		// urunit at it with URUNIT_CONFIG, so nothing is needed here. The root
		// parameters above stay: /init mounts the rootfs they describe itself,
		// since with an initramfs the kernel leaves that to early userspace.
		rdinit = "rd"
	case l.RootFsType == "initrd":
		bootParams += " URUNIT_CONFIG="
		bootParams += urunitConfPath
	default:
		bootParams += " retain_initrd URUNIT_CONFIG="
		bootParams += retainInitrdPath
	}
	if !IsIPInSubnet(l.Net) {
		bootParams += " URUNIT_DEFROUTE=1"
	}
	// Cloud Hypervisor restarts the VM on a guest reset instead of exiting (it
	// has no -no-reboot), which would loop a block boot forever and fail a
	// shared-fs one on the gone virtiofsd. Tell urunit to power the guest off
	// instead, which Cloud Hypervisor turns into a clean exit. qemu (-no-reboot)
	// and firecracker already exit on a reset, so they keep urunit's default.
	if l.ContainerBoot && l.Monitor == "cloud-hypervisor" {
		bootParams += " URUNIT_POWEROFF=1"
	}
	if app := l.initEntry(); app != "" {
		initParams := rdinit + "init=" + app
		// The kernel command line cannot carry an arbitrary argument list: it
		// drops quotes and empty arguments, a "--" in the command cuts it off,
		// and it is truncated at 2048 bytes. urunit reads the command from its
		// configuration instead, one record per argument.
		if len(l.urunitArgs()) == 0 {
			initParams += " -- " + l.Command
		}
		bootParams += " " + initParams
	}

	return bootParams, nil
}

func (l *Linux) SupportsBlock() bool {
	return true
}

func (l *Linux) SupportsFS(fsType string) bool {
	switch fsType {
	case "ext2":
		return true
	case "ext3":
		return true
	case "ext4":
		return true
	case "9pfs":
		return true
	case "virtiofs":
		return true
	default:
		return false
	}
}

func (l *Linux) MonitorNetCli(_ string, _ string) []string {
	return nil
}

func (l *Linux) MonitorBlockCli() []types.MonitorBlockArgs {
	if len(l.Blk) == 0 {
		return nil
	}
	blkArgs := make([]types.MonitorBlockArgs, 0, len(l.Blk))
	switch l.Monitor {
	case "qemu":
		for _, aBlock := range l.Blk {
			drive := fmt.Sprintf("format=raw,if=none,id=%s,file=%s", aBlock.ID, aBlock.Source)
			if aBlock.ReadOnly {
				drive += ",readonly=on"
			}
			blkArgs = append(blkArgs, types.MonitorBlockArgs{
				ExactArgs: []string{
					"-device", fmt.Sprintf("virtio-blk-pci,serial=%s,drive=%s", aBlock.ID, aBlock.ID),
					"-drive", drive,
				},
			})
		}
	case "firecracker":
		for _, aBlock := range l.Blk {
			id := aBlock.ID
			if l.Monitor == "firecracker" {
				id = "FC" + aBlock.ID
			}
			blkArgs = append(blkArgs, types.MonitorBlockArgs{
				ID:   id,
				Path: aBlock.Source,
			})
		}
	case "cloud-hypervisor", "hvi":
		// urunit finds a block volume by the serial its ID names, as on
		// qemu. The rootfs disk is /dev/vda and needs none.
		for _, aBlock := range l.Blk {
			serial := aBlock.ID
			if serial == "rootfs" {
				serial = ""
			}
			blkArgs = append(blkArgs, types.MonitorBlockArgs{
				ID:       aBlock.ID,
				Path:     aBlock.Source,
				Serial:   serial,
				ReadOnly: aBlock.ReadOnly,
			})
		}
	default:
		return nil
	}

	return blkArgs
}

// MonitorSharedfsCli exposes the 9p shared rootfs over QEMU's PCI transport.
func (l *Linux) MonitorSharedfsCli(fsType string, path string) []string {
	if l.Monitor != "qemu" || fsType != "9pfs" {
		return nil
	}
	return []string{
		"-fsdev", "local,id=rootfs9p,security_model=none,multidevs=remap,path=" + path,
		"-device", "virtio-9p-pci,fsdev=rootfs9p,mount_tag=fs0",
	}
}

func (l *Linux) MonitorCli() types.MonitorCliArgs {
	switch l.Monitor {
	case "qemu":
		extraCliArgs := types.MonitorCliArgs{
			OtherArgs: []string{"-no-reboot", "-nodefaults"},
		}
		if l.urunitConfAsInitrd() {
			extraCliArgs.ExtraInitrd = urunitConfPath
		}
		return extraCliArgs
	case "firecracker", "cloud-hypervisor", "hvi":
		if l.urunitConfAsInitrd() {
			return types.MonitorCliArgs{
				ExtraInitrd: urunitConfPath,
			}
		}
		return types.MonitorCliArgs{}
	default:
		return types.MonitorCliArgs{}
	}
}

// urunitConfAsInitrd reports whether the urunit configuration is handed to the
// guest as the initrd itself (read back through /sys/firmware/initrd). That is
// the case for a urunit guest with a non-initrd rootfs, except for a generic
// container boot, which has a real boot initrd and appends the configuration
// to it.
func (l *Linux) urunitConfAsInitrd() bool {
	return l.InitrdConf && l.RootFsType != "initrd" && !l.ContainerBoot
}

func (l *Linux) Init(data types.UnikernelParams) error {
	err := l.configure(data)
	if err != nil {
		return err
	}
	if l.InitrdConf {
		err := l.setupUrunitConfig(data.Rootfs)
		if err != nil {
			return err
		}
	}

	return nil
}

// configure sets up l from data without writing anything.
func (l *Linux) configure(data types.UnikernelParams) error {
	l.ContainerBoot = data.ContainerBoot
	l.BootInitrd = data.InitrdPath
	l.InitrdFiles = data.InitrdFiles

	var err error
	if l.ContainerBoot {
		err = l.parseContainerBootCmdLine(data.CmdLine)
	} else {
		err = l.parseCmdLine(data.CmdLine)
	}
	if err != nil {
		return err
	}

	l.configureNetwork(data.Net)
	l.Blk = data.Block
	l.RootFsType = data.Rootfs.Type
	l.RootFsFsType = data.Rootfs.FsType
	l.Verbose = data.Verbose
	l.Env = data.EnvVars
	l.Monitor = data.Monitor
	l.Hostname = data.Hostname
	l.ProcConfig = data.ProcConf

	// if the application contains urunit, then we assume
	// that the init process is based on our urunit
	// and hence it can handle the information we pass to
	// it through initrd. A generic container boot always hands over to the
	// urunit shipped in its boot initrd.
	l.InitrdConf = l.ContainerBoot || strings.Contains(l.App, "urunit")

	return nil
}

// parseCmdLine extracts the application and command from command line arguments.
func (l *Linux) parseCmdLine(cmdLine []string) error {
	if len(cmdLine) == 0 {
		return fmt.Errorf("no init was specified")
	}

	l.App = cmdLine[0]
	l.Args = cmdLine[1:]
	l.Command = strings.Join(cmdLine[1:], " ")

	return nil
}

// parseContainerBootCmdLine sets up the command line of a generic container
// boot: the boot initrd's /init is the guest init and the whole container
// command (entrypoint and arguments) is passed to it, to be handed over to
// urunit after the switch_root.
func (l *Linux) parseContainerBootCmdLine(cmdLine []string) error {
	if len(cmdLine) == 0 {
		return fmt.Errorf("no command was specified for the container")
	}

	l.App = containerBootInit
	l.Args = cmdLine
	l.Command = strings.Join(normalizeArgs(cmdLine), " ")

	return nil
}

// normalizeArgs trims the arguments and wraps multi-word ones in single quotes
// for urunit compatibility.
func normalizeArgs(cmdLine []string) []string {
	normalizedArgs := make([]string, len(cmdLine))
	for i, arg := range cmdLine {
		arg = strings.TrimSpace(arg)
		if strings.Contains(arg, " ") {
			normalizedArgs[i] = "'" + arg + "'"
		} else {
			normalizedArgs[i] = arg
		}
	}

	return normalizedArgs
}

// configureNetwork sets up network parameters.
func (l *Linux) configureNetwork(net types.NetDevParams) {
	l.Net.Address = net.IP
	l.Net.Gateway = net.Gateway
	l.Net.Mask = net.Mask
}

// setupUrunitConfig creates the urunit configuration file with environment variables.
func (l *Linux) setupUrunitConfig(rfs types.RootfsParams) error {
	urunitConfig, err := l.buildUrunitConfig()
	if err != nil {
		return fmt.Errorf("failed to setup urunit config: %w", err)
	}

	switch {
	case l.ContainerBoot:
		err = l.setupContainerBootInitrd(urunitConfig)
	case l.RootFsType == "initrd":
		err = initrd.AddFileToInitrd(constants.ContainerRootfsMountPath, rfs.Path, urunitConfig, urunitConfPath)
	default:
		err = createFile(urunitConfPath, urunitConfig)
	}

	if err != nil {
		return fmt.Errorf("failed to setup urunit config: %w", err)
	}

	return nil
}

// setupContainerBootInitrd writes the initrd a generic container boot guest
// actually boots: a private copy of the host boot initrd, which is mounted
// read-only into the monitor rootfs and shared by every container booting
// from it, with only the urunit configuration of this container appended as
// /urunit.conf. The initrd's /init copies that file into the new root and
// points urunit at it. Everything else the guest needs (the command line, the
// environment and the network files) reaches it through the kernel command
// line, this configuration and the bind mounts of the shared rootfs.
// guestInitrdName is constants.ContainerBootGuestInitrdPath inside
// constants.ContainerBootDir, the root initrd.AddFileToInitrd confines it to.
var guestInitrdName = filepath.Base(constants.ContainerBootGuestInitrdPath)

func (l *Linux) setupContainerBootInitrd(urunitConfig string) error {
	if l.BootInitrd == "" {
		return fmt.Errorf("container boot requires the path of the boot initrd")
	}

	err := copyFile(l.BootInitrd, constants.ContainerBootGuestInitrdPath)
	if err != nil {
		return fmt.Errorf("could not copy the boot initrd: %w", err)
	}

	err = initrd.AddFileToInitrd(constants.ContainerBootDir, guestInitrdName, urunitConfig, urunitConfPath)
	if err != nil {
		return err
	}
	for _, f := range l.InitrdFiles {
		if !initrdFileNameOK(f.Name) {
			return fmt.Errorf("refusing to add %q to the initrd", f.Name)
		}
		err = initrd.AddFileToInitrd(constants.ContainerBootDir, guestInitrdName, f.Data, f.Name)
		if err != nil {
			return err
		}
	}
	return nil
}

// initrdFileNameOK reports whether name may be added to the guest initrd. The
// guest init reads only /urunc-* files at the top of the initrd, so nothing
// else, and in particular no /init, may be written there.
func initrdFileNameOK(name string) bool {
	rest, ok := strings.CutPrefix(name, "/urunc-")
	return ok && rest != "" && !strings.ContainsAny(rest, "/\x00")
}

// buildUrunitConfig creates the configuration content for urunit from the
// guest's environment, process identity and block mounts.
func (l *Linux) buildUrunitConfig() (string, error) {
	return renderUrunitConfig(l.urunitRecordEnd(), l.Env, l.ProcConfig, l.urunitArgs(), l.Blk, l.Monitor)
}

// urunitRecordEnd returns the byte that ends every record of the guest's urunit
// configuration. A container boot runs the urunit of the boot initrd, built at
// packaging/container-initrd/urunit.pin, which reads NUL-terminated records.
// Any other urunit guest brings its own urunit, and urunit v0.1.0 and main
// read only new line terminated records, so it gets those.
func (l *Linux) urunitRecordEnd() byte {
	if l.ContainerBoot {
		return urunitNULRecords
	}
	return urunitLineRecords
}

// urunitArgs returns the application command for urunit's configuration, one
// entry per argument. Only urunit reads it from its configuration, so any
// other init gets none and takes the command from the kernel command line.
func (l *Linux) urunitArgs() []string {
	if !l.InitrdConf {
		return nil
	}
	return l.Args
}

// renderUrunitConfig renders a urunit configuration from the container's
// environment, process identity, command and auxiliary block mounts (the
// UES/UEE environment, UCS/UCE process config and UBS/UBE block mounts), with
// every record ended by end. monitor is the monitor family: firecracker names
// its block devices with an FC prefix. It fails for a value that can not be
// written as a single record (see urunitConfig.value).
func renderUrunitConfig(end byte, env []string, proc types.ProcessConfig, args []string, blk []types.BlockDevParams, monitor string) (string, error) {
	c := newUrunitConfig(end)
	c.envs(env)
	c.record(lpcStartMarker)
	c.record("UID:", strconv.FormatUint(uint64(proc.UID), 10))
	c.record("GID:", strconv.FormatUint(uint64(proc.GID), 10))
	c.value("the working directory", "WD:", proc.WorkDir)
	if len(args) > 0 {
		c.record("ARC:", strconv.Itoa(len(args)))
		for _, a := range args {
			c.value("an argument", "ARV:", a)
		}
	}
	c.record(lpcEndMarker)
	c.blocks(blk, monitor)
	return c.String(), c.err
}

// CheckUrunitConfig returns an error if the guest of unikernelType started
// with data reads a urunit configuration and one of its values can not be
// written there (see urunitConfig.value). It writes nothing, so create can
// refuse such a container before the guest is set up.
func CheckUrunitConfig(unikernelType string, data types.UnikernelParams) error {
	switch unikernelType {
	case LinuxUnikernel:
		l := newLinux()
		if err := l.configure(data); err != nil {
			// Init refuses the command when the guest starts.
			return nil
		}
		if !l.InitrdConf {
			return nil
		}
		_, err := l.buildUrunitConfig()
		return err
	case FreeBSDUnikernel:
		f := newFreeBSD()
		f.configure(data)
		if !f.WithUrunit {
			return nil
		}
		_, err := f.buildUrunitConfig()
		return err
	}
	return nil
}

const (
	// urunitNULRecords ends every record, section markers included, with a
	// NUL character. A value is written verbatim, even if it contains new
	// lines, and refused if it contains a NUL. This is the format of
	// urunc-dev/urunc#1111 and nubificus/urunit#17. urunit reads it from
	// de324cf on; earlier commits that read NUL records want a URUNIT1 record
	// first.
	urunitNULRecords byte = 0
	// urunitLineRecords ends every record with a new line, the format every
	// urunit reads. A value that contains a new line or a NUL is refused.
	urunitLineRecords byte = '\n'
)

// urunitConfig builds a urunit configuration, with every record ended by end.
// err is the first value that can not be written (see value).
type urunitConfig struct {
	sb  strings.Builder
	end byte
	err error
}

func newUrunitConfig(end byte) *urunitConfig {
	return &urunitConfig{end: end}
}

// record writes the concatenation of parts as a single record.
func (c *urunitConfig) record(parts ...string) {
	for _, p := range parts {
		c.sb.WriteString(p)
	}
	c.sb.WriteByte(c.end)
}

// value writes the record key followed by v, a value urunc does not choose
// (e.g. an argument of the container). urunit splits the configuration at
// every NUL, and the legacy format at every new line too, so a value with one
// of them would end its record early and add records of its own, e.g. a UID:
// that overrides the user of the process. The first such value is kept in
// c.err, named by what. The value itself is not part of the error, since
// it might be a secret.
func (c *urunitConfig) value(what string, key string, v string) {
	if c.err == nil {
		switch {
		case strings.IndexByte(v, 0) >= 0:
			c.err = fmt.Errorf("%s contains a NUL character, which the guest's urunit configuration can not carry", what)
		case strings.IndexByte(v, c.end) >= 0:
			c.err = fmt.Errorf("%s contains a new line, which the guest's urunit configuration can not carry", what)
		}
	}
	c.record(key, v)
}

// envs writes the environment variable list.
func (c *urunitConfig) envs(env []string) {
	c.record(envStartMarker)
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		c.value(fmt.Sprintf("environment variable %q", name), "", e)
	}
	c.record(envEndMarker)
}

// blocks writes the block-based mounts, except the rootfs.
func (c *urunitConfig) blocks(blk []types.BlockDevParams, monitor string) {
	c.record(blkStartMarker)
	for _, b := range blk {
		// The rootfs disk, and the disks of an overlay-block root, are
		// mounted by the guest init, not by urunit.
		if b.ID == "rootfs" || b.MountPoint == "" {
			continue
		}
		id := b.ID
		if monitor == "firecracker" {
			id = "FC" + id
		}
		c.value("a block device id", "ID:", id)
		c.value("the mount point of a block device", "MP:", b.MountPoint)
	}
	c.record(blkEndMarker)
}

// padTo ends the configuration with a PAD record and pads it with new lines
// to a multiple of size bytes. urunit ignores everything after PAD.
func (c *urunitConfig) padTo(size int) {
	c.record(padMarker)
	for c.sb.Len()%size != 0 {
		c.sb.WriteByte('\n')
	}
}

func (c *urunitConfig) String() string {
	return c.sb.String()
}

func newLinux() *Linux {
	linuxStruct := new(Linux)
	return linuxStruct
}
