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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urunc-dev/urunc/pkg/unikontainers/internal/confinedfd"
	"golang.org/x/sys/unix"
)

// Only ENOENT gets the hint, which keeps the error for errors.Is.
func TestHintHostLibs(t *testing.T) {
	t.Parallel()

	err := hintHostLibs(fmt.Errorf("failed to execute /usr/bin/qemu-system-x86_64: %w", unix.ENOENT))
	assert.ErrorIs(t, err, unix.ENOENT)
	assert.ErrorContains(t, err, "needs its libraries in host_libs")

	err = hintHostLibs(fmt.Errorf("failed to execute /usr/bin/qemu-system-x86_64: %w", unix.EACCES))
	assert.EqualError(t, err, "failed to execute /usr/bin/qemu-system-x86_64: permission denied")
}

// The binary exists, but its interpreter does not, as for a dynamically linked
// binary without its libraries. The test is not parallel, since a fork of
// another test could keep the binary open for writing and make the exec fail
// with ETXTBSY.
func TestSpawnProcessMissingInterpreter(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "virtiofsd")
	err := os.WriteFile(bin, []byte("#!/nonexistent/ld.so\n"), 0o600)
	require.NoError(t, err)
	err = os.Chmod(bin, 0o700)
	require.NoError(t, err)

	_, err = spawnProcess([]string{bin}, nil)
	assert.ErrorIs(t, err, unix.ENOENT)
	assert.ErrorContains(t, err, "needs its libraries in host_libs")
}

// A PreStartCmd whose vhost-user socket does not appear fails the start, and
// the processes started up to then, it included, are returned so that the
// failed start stops them.
func TestStartPreStartCmdsStoppedOnFailure(t *testing.T) {
	t.Parallel()

	sock := filepath.Join(t.TempDir(), "vfsd.sock")
	cmds := [][]string{
		nil,
		{"/bin/sleep", "60"},
		{"/bin/sh", "-c", "exec sleep 60", "--socket-path=" + sock},
	}
	procs, err := startPreStartCmds(cmds, specs.User{}, 100*time.Millisecond)
	require.ErrorContains(t, err, "did not appear")
	require.Len(t, procs, 2)
	for _, p := range procs {
		require.NoError(t, p.Signal(syscall.Signal(0)), "process %d is not running", p.Pid)
	}

	stopProcesses(procs)
	for _, p := range procs {
		assert.ErrorIs(t, p.Signal(syscall.Signal(0)), os.ErrProcessDone, "process %d was not stopped", p.Pid)
	}
	// Stopping them again is harmless.
	stopProcesses(procs)
}

// virtiofsd runs as root only for a root container. For a non-root one it runs
// as the container user, or as the host owner the container user is mapped
// onto.
func TestPreStartCredential(t *testing.T) {
	t.Parallel()

	vfsd := []string{"/usr/libexec/virtiofsd", "--socket-path=/tmp/vhostqemu", "--shared-dir", "/rootfs"}
	user := specs.User{UID: 1000, GID: 1001, AdditionalGids: []uint32{2000}}
	tests := []struct {
		name string
		argv []string
		user specs.User
		want *syscall.Credential
	}{
		{
			name: "root container",
			argv: append(vfsd, "--translate-gid", "map:0:5000:1"),
			user: specs.User{UID: 0, GID: 1001},
			want: nil,
		},
		{
			name: "container user",
			argv: vfsd,
			user: user,
			want: &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{2000}},
		},
		{
			name: "mapped onto the volume owner",
			argv: append(vfsd, "--translate-uid", "map:1000:3000:1", "--translate-gid", "map:1001:3001:1"),
			user: user,
			want: &syscall.Credential{Uid: 3000, Gid: 3001, Groups: []uint32{2000}},
		},
		{
			name: "uid mapped, gid kept",
			argv: append(vfsd, "--translate-uid=map:1000:3000:1"),
			user: user,
			want: &syscall.Credential{Uid: 3000, Gid: 1001, Groups: []uint32{2000}},
		},
		{
			name: "mapped onto the root of a rootless namespace",
			argv: append(vfsd, "--translate-uid", "map:1000:0:1", virtiofsdNoFileHandles, virtiofsdNoCaps, "--translate-gid", "map:1001:0:1"),
			user: user,
			want: &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{2000}},
		},
		{
			name: "map of a range",
			argv: append(vfsd, "--translate-uid", "map:900:9000:200"),
			user: user,
			want: &syscall.Credential{Uid: 9100, Gid: 1001, Groups: []uint32{2000}},
		},
		{
			name: "a range past the last id maps nothing there",
			argv: append(vfsd, "--translate-uid", "map:900:4294967200:200"),
			user: user,
			want: &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{2000}},
		},
		{
			name: "other translations and other ids are not the identity",
			argv: append(vfsd, "--translate-uid", "squash-guest:0:3000:65536", "--translate-uid", "map:5:6:1", "--translate-gid", "map:bad"),
			user: user,
			want: &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{2000}},
		},
		{
			name: "no command",
			argv: nil,
			user: specs.User{UID: 1000, GID: 1000},
			want: &syscall.Credential{Uid: 1000, Gid: 1000, Groups: []uint32{}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := preStartCredential(tc.argv, tc.user)
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.want.Uid, got.Uid)
			assert.Equal(t, tc.want.Gid, got.Gid)
			assert.ElementsMatch(t, tc.want.Groups, got.Groups)
		})
	}
}

// spawnProcess runs the command as the credential it gets, and not as root.
// The test needs root to switch identities.
func TestSpawnProcessCredential(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to switch identities")
	}
	// t.TempDir is under a directory only root can search.
	dir, err := os.MkdirTemp("", "spawn-credential")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	require.NoError(t, os.Chmod(dir, 0o777))
	out := filepath.Join(dir, "id")
	cred := preStartCredential(nil, specs.User{UID: 4321, GID: 4322, AdditionalGids: []uint32{4323}})

	_, err = spawnProcess([]string{"/bin/sh", "-c", "echo $(id -u) $(id -g) $(id -G) > " + out + ".tmp && mv " + out + ".tmp " + out}, cred)
	require.NoError(t, err)

	var data []byte
	require.Eventually(t, func() bool {
		data, err = os.ReadFile(out)
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, "4321 4322 4322 4323", strings.TrimSpace(string(data)))
	var st unix.Stat_t
	require.NoError(t, unix.Stat(out, &st))
	assert.Equal(t, uint32(4321), st.Uid, "the file is not root's")
}

func TestWritePidFile(t *testing.T) {
	tmpDir := t.TempDir() // Create a temporary directory for the test
	pidFilePath := filepath.Join(tmpDir, "test.pid")
	pid := 12345

	// Call the function
	err := writePidFile(pidFilePath, pid)
	assert.NoError(t, err, "Expected no error in writing PID file")

	// Check if the PID file exists
	_, err = os.Stat(pidFilePath)
	assert.NoError(t, err, "Expected PID file to exist")

	// Check if the content of the PID file is correct
	content, err := os.ReadFile(pidFilePath)
	assert.NoError(t, err, "Expected no error in reading PID file")
	assert.Equal(t, strconv.Itoa(pid), string(content), "Expected PID file content to be %d", pid)

	// Clean up
	os.Remove(pidFilePath)
}

// skipAsRoot skips a test that expects a permission error. Root passes every
// permission check, so the error never comes. make unittest_nonroot runs the
// test.
func skipAsRoot(t *testing.T) {
	t.Helper()

	if os.Geteuid() == 0 {
		t.Skip("expects a permission error, see make unittest_nonroot")
	}
}

func TestCopyFile(t *testing.T) {
	t.Run("copy file success", func(t *testing.T) {
		t.Parallel()
		content := "Hello, world!"
		copiedFilePath := filepath.Join(t.TempDir(), "dir", "copy.txt")

		err := copyFile(strings.NewReader(content), copiedFilePath)
		assert.NoError(t, err, "Expected no error in copying file")

		copiedContent, err := os.ReadFile(copiedFilePath)
		assert.NoError(t, err, "Expected no error in reading copied file")
		assert.Equal(t, content, string(copiedContent), "Expected copied content to match original")
	})

	t.Run("copy file target dir creation failed", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		// Use a target path whose parent directory cannot be created
		targetPath := filepath.Join(string(filepath.Separator), "invalid", "path", "file.txt")

		err := copyFile(strings.NewReader("Hello, world!"), targetPath)
		assert.Error(t, err, "Expected an error for invalid target directory path")
	})

	t.Run("copy file target file creation failed", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		// Create a read-only target file
		targetFilePath := filepath.Join(t.TempDir(), "copy.txt")
		targetFile, err := os.OpenFile(targetFilePath, os.O_RDONLY|os.O_CREATE, 0444)
		assert.NoError(t, err)
		targetFile.Close()

		err = copyFile(strings.NewReader("Hello, world!"), targetFilePath)
		assert.Error(t, err, "Expected an error for read-only target file")
	})
}

func TestMoveFile(t *testing.T) {
	// newRootfs returns a rootfs that holds src.txt.
	newRootfs := func(t *testing.T) (string, string) {
		t.Helper()
		rootfs := t.TempDir()
		content := "Hello, world!"
		err := os.WriteFile(filepath.Join(rootfs, "src.txt"), []byte(content), 0o600)
		require.NoError(t, err)
		return rootfs, content
	}

	t.Run("move file success", func(t *testing.T) {
		t.Parallel()
		rootfs, content := newRootfs(t)
		movedFilePath := filepath.Join(t.TempDir(), "src.txt")

		err := moveFile(rootfs, "src.txt", movedFilePath)
		assert.NoError(t, err, "Expected no error in moving file")

		movedContent, err := os.ReadFile(movedFilePath)
		assert.NoError(t, err, "Expected no error in reading moved file")
		assert.Equal(t, content, string(movedContent), "Expected moved content to match original")

		_, err = os.Stat(filepath.Join(rootfs, "src.txt"))
		assert.True(t, os.IsNotExist(err), "Expected source file to be removed")
	})

	t.Run("move file source not found", func(t *testing.T) {
		t.Parallel()
		err := moveFile(t.TempDir(), "nonexistent.txt", filepath.Join(t.TempDir(), "out.txt"))
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	// The image controls the source. A FIFO must fail at once instead of
	// blocking, and the source must stay.
	t.Run("move file source not regular", func(t *testing.T) {
		t.Parallel()
		rootfs := t.TempDir()
		fifo := filepath.Join(rootfs, "fifo")
		require.NoError(t, unix.Mkfifo(fifo, 0o600))
		targetPath := filepath.Join(t.TempDir(), "out")

		err := moveFile(rootfs, "fifo", targetPath)
		assert.ErrorIs(t, err, confinedfd.ErrNotRegular)
		_, err = os.Lstat(fifo)
		assert.NoError(t, err, "Expected the FIFO to stay")
		_, err = os.Lstat(targetPath)
		assert.ErrorIs(t, err, os.ErrNotExist, "Expected no target")
	})

	// A symlink at the source path resolves inside the rootfs.
	t.Run("move file source stays inside rootfs", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		rootfs := filepath.Join(tmp, "rootfs")
		require.NoError(t, os.Mkdir(rootfs, 0o755))
		outside := filepath.Join(tmp, "outside")
		require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o600))
		require.NoError(t, os.Symlink("../outside", filepath.Join(rootfs, "link")))

		err := moveFile(rootfs, "link", filepath.Join(t.TempDir(), "out"))
		assert.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Stat(outside)
		assert.NoError(t, err, "Expected the file outside the rootfs to stay")
	})

	// The copy and the removal act on the same file: the file behind a
	// symlink moves, and the symlink stays.
	t.Run("move file through a symlink", func(t *testing.T) {
		t.Parallel()
		rootfs := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(rootfs, "boot"), 0o755))
		require.NoError(t, os.Mkdir(filepath.Join(rootfs, "unikernel"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(rootfs, "boot/vmlinuz"), []byte("kernel"), 0o600))
		require.NoError(t, os.Symlink("/boot/vmlinuz", filepath.Join(rootfs, "unikernel/kernel")))
		targetPath := filepath.Join(t.TempDir(), "kernel")

		require.NoError(t, moveFile(rootfs, "/unikernel/kernel", targetPath))

		content, err := os.ReadFile(targetPath)
		require.NoError(t, err)
		assert.Equal(t, "kernel", string(content))
		assert.NoFileExists(t, filepath.Join(rootfs, "boot/vmlinuz"))
		_, err = os.Lstat(filepath.Join(rootfs, "unikernel/kernel"))
		assert.NoError(t, err, "Expected the symlink to stay")
	})

	// A path that resolves to the rootfs itself fails before any removal.
	t.Run("move file of the rootfs itself", func(t *testing.T) {
		t.Parallel()
		rootfs, _ := newRootfs(t)

		for _, path := range []string{"/", ".", "../.."} {
			err := moveFile(rootfs, path, filepath.Join(t.TempDir(), "out"))
			assert.ErrorIs(t, err, confinedfd.ErrNotRegular, path)
		}
		assert.FileExists(t, filepath.Join(rootfs, "src.txt"))
	})

	t.Run("move file target dir creation failed", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		rootfs, _ := newRootfs(t)
		// Use a target path whose parent directory cannot be created
		targetPath := filepath.Join(string(filepath.Separator), "invalid", "path", "file.txt")

		err := moveFile(rootfs, "src.txt", targetPath)
		assert.Error(t, err, "Expected an error for invalid target directory path")

		_, err = os.Stat(filepath.Join(rootfs, "src.txt"))
		assert.False(t, os.IsNotExist(err), "Expected source file to still exist")
	})

	t.Run("move file target file creation failed", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		rootfs, _ := newRootfs(t)
		// Create a read-only target file
		targetFilePath := filepath.Join(t.TempDir(), "src.txt")
		targetFile, err := os.OpenFile(targetFilePath, os.O_RDONLY|os.O_CREATE, 0444)
		assert.NoError(t, err)
		targetFile.Close()

		err = moveFile(rootfs, "src.txt", targetFilePath)
		assert.Error(t, err, "Expected an error for read-only target file")

		_, err = os.Stat(filepath.Join(rootfs, "src.txt"))
		assert.False(t, os.IsNotExist(err), "Expected source file to still exist")
	})
}

func TestRemovePreservesOrder(t *testing.T) {
	t.Parallel()
	result := remove([]string{"a", "b", "c", "d"}, 0)
	assert.Equal(t, []string{"b", "c", "d"}, result)
}

// TestFindNS checks that findNS lets callers tell apart a namespace type
// missing from the spec from one that's present but not created yet
// (empty path). Exec() relies on that distinction to decide when it's
// safe to pivot_root.
func TestFindNS(t *testing.T) {
	t.Parallel()

	t.Run("namespace type missing from spec", func(t *testing.T) {
		t.Parallel()
		namespaces := []specs.LinuxNamespace{
			{Type: specs.NetworkNamespace, Path: "/dummy/path"},
		}
		path, err := findNS(namespaces, specs.MountNamespace)
		assert.Empty(t, path)
		assert.Error(t, err)
		assert.False(t, errors.Is(err, ErrNotExistingNS), "a namespace type absent from the spec must not be reported as ErrNotExistingNS")
	})

	t.Run("namespace present without a path yet", func(t *testing.T) {
		t.Parallel()
		namespaces := []specs.LinuxNamespace{
			{Type: specs.MountNamespace, Path: ""},
		}
		path, err := findNS(namespaces, specs.MountNamespace)
		assert.Empty(t, path)
		assert.ErrorIs(t, err, ErrNotExistingNS)
	})

	t.Run("namespace present with an existing path", func(t *testing.T) {
		t.Parallel()
		nsPath := t.TempDir()

		namespaces := []specs.LinuxNamespace{
			{Type: specs.MountNamespace, Path: nsPath},
		}
		path, err := findNS(namespaces, specs.MountNamespace)
		assert.NoError(t, err)
		assert.Equal(t, nsPath, path)
	})
}

func TestLoadSpec(t *testing.T) {
	t.Run("load spec success", func(t *testing.T) {
		t.Parallel()
		// Create a temporary directory
		tempDir := t.TempDir()

		// Create a valid config.json file
		spec := specs.Spec{
			Version: "1.0.0",
		}
		configData, err := json.Marshal(spec)
		assert.NoError(t, err)

		configPath := filepath.Join(tempDir, configFilename)
		err = os.WriteFile(configPath, configData, 0600)
		assert.NoError(t, err)

		// Call the function
		loadedSpec, err := loadSpec(tempDir)
		assert.NoError(t, err, "Expected no error in loading spec")
		assert.Equal(t, spec, *loadedSpec, "Expected loaded spec to match original")
	})

	t.Run("load spec invalid bundle path", func(t *testing.T) {
		t.Parallel()
		// Call the function with an invalid bundle path
		_, err := loadSpec("invalid/path")
		assert.Error(t, err, "Expected an error for invalid bundle path")
		assert.Contains(t, err.Error(), "no such file or directory", "Expected specific error message")
	})

	t.Run("load spec config file not found", func(t *testing.T) {
		t.Parallel()
		// Create a temporary directory
		tempDir := t.TempDir()

		// Call the function with a valid bundle path but without config.json
		_, err := loadSpec(tempDir)
		assert.Error(t, err, "Expected an error for missing "+configFilename+" file")
		assert.Contains(t, err.Error(), "failed to read specification file", "Expected specific error message")
	})

	t.Run("load spec invalid config file", func(t *testing.T) {
		t.Parallel()
		// Create a temporary directory
		tempDir := t.TempDir()

		// Create an invalid config.json file
		configPath := filepath.Join(tempDir, configFilename)
		err := os.WriteFile(configPath, []byte("invalid json"), 0600)
		assert.NoError(t, err)

		// Call the function
		_, err = loadSpec(tempDir)
		assert.Error(t, err, "Expected an error for invalid "+configFilename+" file")
		assert.Contains(t, err.Error(), "failed to parse specification json", "Expected specific error message")
	})
}

func TestGetDNSServer(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected string
	}{
		{
			name:     "single nameserver",
			content:  "nameserver 10.96.0.10\n",
			expected: "10.96.0.10",
		},
		{
			name:     "first nameserver is used",
			content:  "search svc.cluster.local\nnameserver 10.96.0.10\nnameserver 8.8.4.4\noptions ndots:5\n",
			expected: "10.96.0.10",
		},
		{
			name:     "comments are ignored",
			content:  "# nameserver 1.1.1.1\n\n   nameserver\t192.168.1.1  \n",
			expected: "192.168.1.1",
		},
		{
			name:     "loopback nameserver is skipped",
			content:  "nameserver 127.0.0.11\nnameserver 1.1.1.1\n",
			expected: "1.1.1.1",
		},
		{
			name:     "IPv6 nameserver is skipped",
			content:  "nameserver fd00::1\nnameserver 1.1.1.1\n",
			expected: "1.1.1.1",
		},
		{
			name:     "invalid entries are skipped",
			content:  "nameserver\nnameserver not-an-ip\nnameserver 1.1.1.1\n", //nolint:dupword
			expected: "1.1.1.1",
		},
		{
			name:     "no usable nameserver",
			content:  "search svc.cluster.local\nnameserver 127.0.0.53\n",
			expected: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resolvConf := filepath.Join(t.TempDir(), "resolv.conf")
			err := os.WriteFile(resolvConf, []byte(tc.content), 0600)
			assert.NoError(t, err)
			mounts := []specs.Mount{
				{Destination: "/etc/hostname", Source: "/dummy/hostname"},
				{Destination: "/etc/resolv.conf", Source: resolvConf},
			}

			assert.Equal(t, tc.expected, getDNSServer(mounts))
		})
	}

	t.Run("no resolv.conf mount", func(t *testing.T) {
		t.Parallel()
		mounts := []specs.Mount{
			{Destination: "/etc/hostname", Source: "/dummy/hostname"},
		}

		assert.Equal(t, "", getDNSServer(mounts))
	})

	t.Run("missing resolv.conf file", func(t *testing.T) {
		t.Parallel()
		mounts := []specs.Mount{
			{Destination: "/etc/resolv.conf", Source: filepath.Join(t.TempDir(), "resolv.conf")},
		}

		assert.Equal(t, "", getDNSServer(mounts))
	})

	// The spec picks the source of the mount. A FIFO there must not block
	// the open.
	t.Run("FIFO resolv.conf", func(t *testing.T) {
		t.Parallel()
		fifo := filepath.Join(t.TempDir(), "resolv.conf")
		require.NoError(t, unix.Mkfifo(fifo, 0o600))
		mounts := []specs.Mount{{Destination: "/etc/resolv.conf", Source: fifo}}

		assert.Equal(t, "", getDNSServer(mounts))
	})

	t.Run("nameserver past the size limit", func(t *testing.T) {
		t.Parallel()
		resolvConf := filepath.Join(t.TempDir(), "resolv.conf")
		content := strings.Repeat("#", maxResolvConfSize) + "\nnameserver 1.1.1.1\n"
		require.NoError(t, os.WriteFile(resolvConf, []byte(content), 0o600))
		mounts := []specs.Mount{{Destination: "/etc/resolv.conf", Source: resolvConf}}

		assert.Equal(t, "", getDNSServer(mounts))
	})
}

// readHostFile follows a symlink as os.Open does, and cuts the content at the
// limit.
func TestReadHostFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, []byte("nameserver 10.0.0.1\n"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(file, link))

	data, err := readHostFile(link, maxResolvConfSize)
	require.NoError(t, err)
	assert.Equal(t, "nameserver 10.0.0.1\n", string(data))

	data, err = readHostFile(file, int64(len("nameserver")))
	require.NoError(t, err)
	assert.Equal(t, "nameserver", string(data))
}

// A FIFO, a device node or a directory fails before the open, so a FIFO does
// not block. Every host has the device node /dev/null, so the test needs no
// root.
func TestReadHostFileRefusesNonRegularFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, unix.Mkfifo(fifo, 0o600))

	for _, path := range []string{fifo, "/dev/null", dir} {
		_, err := readHostFile(path, maxResolvConfSize)
		assert.ErrorIs(t, err, confinedfd.ErrNotRegular, path)
	}
}

// OCI mounts apply in order, so the last /etc/resolv.conf mount is the file
// the container sees.
func TestResolvConfMount(t *testing.T) {
	t.Parallel()
	mounts := []specs.Mount{
		{Destination: "/etc/resolv.conf", Source: "/engine/resolv.conf"},
		{Destination: "/etc/hosts", Source: "/engine/hosts"},
		{Destination: "/etc/resolv.conf/", Source: "/user/resolv.conf"},
	}
	m, ok := resolvConfMount(mounts)
	assert.True(t, ok)
	assert.Equal(t, "/user/resolv.conf", m.Source)
	_, ok = resolvConfMount(mounts[1:2])
	assert.False(t, ok)
}
