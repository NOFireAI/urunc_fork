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
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
)

// hostPathsLayout is a host with an allowed directory, holding a kernel, an
// initrd and a symlink out of it, and a directory outside it, holding a
// secret.
type hostPathsLayout struct {
	allowed, kernel, initrd, escape string
	outside, secret                 string
}

func newHostPathsLayout(t *testing.T) hostPathsLayout {
	t.Helper()
	// t.TempDir can sit under a symlink (/tmp on some hosts), which the
	// check resolves, so the test works on the resolved names.
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	l := hostPathsLayout{
		allowed: filepath.Join(root, "guest"),
		outside: filepath.Join(root, "secrets"),
	}
	l.kernel = filepath.Join(l.allowed, "bzImage")
	l.initrd = filepath.Join(l.allowed, "container-initrd")
	l.escape = filepath.Join(l.allowed, "escape")
	l.secret = filepath.Join(l.outside, "kubelet-client.pem")
	require.NoError(t, os.Mkdir(l.allowed, 0o755))
	require.NoError(t, os.Mkdir(l.outside, 0o700))
	for _, f := range []string{l.kernel, l.initrd, l.secret} {
		require.NoError(t, os.WriteFile(f, []byte("x"), 0o600))
	}
	require.NoError(t, os.Symlink(l.secret, l.escape))
	return l
}

func TestCheckHostPathsAllowed(t *testing.T) {
	t.Parallel()
	l := newHostPathsLayout(t)

	// A sibling whose name starts with the allowed directory's is not under it.
	sibling := l.allowed + "-evil"
	require.NoError(t, os.Mkdir(sibling, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sibling, "initrd"), []byte("x"), 0o600))
	// An allowed directory may itself be a symlink to where the files are.
	linkedDir := filepath.Join(filepath.Dir(l.allowed), "guest-link")
	require.NoError(t, os.Symlink(l.allowed, linkedDir))
	// A symlink under the allowed directory may point within it.
	innerLink := filepath.Join(l.allowed, "current")
	require.NoError(t, os.Symlink(l.allowed, innerLink))

	cases := []struct {
		name   string
		config UnikernelConfig
		dirs   []string
		want   string
	}{
		{"files under an allowed directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.initrd},
			[]string{l.allowed}, ""},
		{"files under a symlinked allowed directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.initrd},
			[]string{linkedDir}, ""},
		{"files named through a symlink within the directory", UnikernelConfig{
			BootKernel: filepath.Join(innerLink, "bzImage"), BootInitrd: filepath.Join(innerLink, "container-initrd")},
			[]string{l.allowed}, ""},
		{"files named by the resolved path of a symlinked directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.initrd},
			[]string{linkedDir}, ""},
		{"any file when / is allowed", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.secret},
			[]string{"/"}, ""},
		{"a second listed directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.secret},
			[]string{l.allowed, l.outside}, ""},
		{"no host path annotation", UnikernelConfig{}, nil, ""},

		{"an initrd outside every directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.secret},
			[]string{l.allowed}, annotBootInitrd},
		{"a kernel outside every directory", UnikernelConfig{BootKernel: l.secret, BootInitrd: l.initrd},
			[]string{l.allowed}, annotBootKernel},
		{"a symlink that escapes the directory", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.escape},
			[]string{l.allowed}, annotBootInitrd},
		{"a sibling with the directory's name as prefix", UnikernelConfig{
			BootKernel: l.kernel, BootInitrd: filepath.Join(sibling, "initrd")},
			[]string{l.allowed}, annotBootInitrd},
		{"an empty list", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.initrd},
			[]string{}, annotBootKernel},
		{"a directory that does not exist", UnikernelConfig{BootKernel: l.kernel, BootInitrd: l.initrd},
			[]string{filepath.Join(l.outside, "missing")}, annotBootKernel},
		{"a file that does not exist", UnikernelConfig{BootKernel: filepath.Join(l.allowed, "missing"), BootInitrd: l.initrd},
			[]string{l.allowed}, annotBootKernel},
		{"a socket outside every directory", UnikernelConfig{NetSocket: l.secret},
			[]string{l.allowed}, annotNetSocket},
		// The path is checked as given before it is resolved, so a symlink
		// outside the directories does not lead into them.
		{"files named through a symlink outside the directory", UnikernelConfig{
			BootKernel: filepath.Join(linkedDir, "bzImage"), BootInitrd: filepath.Join(linkedDir, "container-initrd")},
			[]string{l.allowed}, annotBootKernel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.config.checkHostPathsAllowed(tc.dirs)
			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// The boot files named through a symlinked directory are replaced with the
// paths that were checked, which hold no symlink, so the mounts at start
// reach the same files (see mountHostFile).
func TestCheckHostPathsAllowedKeepsResolvedBootFiles(t *testing.T) {
	t.Parallel()
	l := newHostPathsLayout(t)
	linkedDir := filepath.Join(l.allowed, "current")
	require.NoError(t, os.Symlink(l.allowed, linkedDir))

	config := UnikernelConfig{
		BootKernel: filepath.Join(linkedDir, "bzImage"),
		BootInitrd: filepath.Join(linkedDir, "container-initrd"),
	}
	require.NoError(t, config.checkHostPathsAllowed([]string{l.allowed}))
	assert.Equal(t, l.kernel, config.BootKernel)
	assert.Equal(t, l.initrd, config.BootInitrd)
}

// Every refusal has one text, whether the path exists, resolves or points out
// of the directories, so a pod author learns nothing of the host from it: no
// error of the lookup, no resolved path and no allowed directory.
func TestCheckHostPathsAllowedRefusesAlike(t *testing.T) {
	t.Parallel()
	l := newHostPathsLayout(t)
	dangling := filepath.Join(l.allowed, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(l.outside, "missing"), dangling))

	const want = annotBootInitrd + " is not a file under a directory of [runtime] annotation_host_dirs of the urunc configuration"
	for name, initrd := range map[string]string{
		"an existing file outside":    l.secret,
		"a missing file outside":      filepath.Join(l.outside, "missing"),
		"a missing directory outside": "/root/.ssh/id_rsa",
		"a symlink escaping out":      l.escape,
		"a dangling symlink":          dangling,
		"a missing file in the dir":   filepath.Join(l.allowed, "missing"),
		"a file under a sibling dir":  l.allowed + "-evil/initrd",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := UnikernelConfig{BootKernel: l.kernel, BootInitrd: initrd}
			err := config.checkHostPathsAllowed([]string{l.allowed})
			require.Error(t, err)
			assert.Equal(t, want, err.Error())
			for _, leak := range []string{l.secret, l.outside, l.allowed, "no such file", "lstat"} {
				assert.NotContains(t, err.Error(), leak)
			}
		})
	}
}

// A socket under an allowed directory is accepted as netSocket.
func TestCheckHostPathsAllowedSocket(t *testing.T) {
	t.Parallel()
	// A unix socket path is limited to 108 bytes, which a t.TempDir can pass.
	dir, err := os.MkdirTemp("", "urunc-gw")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	sock := filepath.Join(dir, "gw.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	config := UnikernelConfig{NetSocket: sock}
	assert.NoError(t, config.checkHostPathsAllowed([]string{dir}))
	assert.ErrorContains(t, config.checkHostPathsAllowed([]string{DefaultAnnotationHostDir}), annotNetSocket)

	// A path through a symlinked directory is replaced with the one that
	// was checked, which holds no symlink.
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(dir, link))
	config = UnikernelConfig{NetSocket: filepath.Join(link, "gw.sock")}
	require.NoError(t, config.checkHostPathsAllowed([]string{dir}))
	assert.Equal(t, sock, config.NetSocket)
}

// The paths reach New from the spec's annotations, as a pod's do in
// Kubernetes. New refuses one outside [runtime] annotation_host_dirs before it
// records anything, and also refuses ".." on the way there.
func TestNewRefusesHostPathsOutsideAllowedDirs(t *testing.T) {
	t.Parallel()
	l := newHostPathsLayout(t)

	bootAnnots := func(kernel, initrd string) map[string]string {
		return map[string]string{
			annotType:        unikernels.LinuxUnikernel,
			annotHypervisor:  string(hypervisors.QemuVmm),
			annotMountRootfs: "true",
			annotBootKernel:  kernel,
			annotBootInitrd:  initrd,
		}
	}
	cfg := defaultUruncConfig()
	cfg.Runtime.AnnotationHostDirs = []string{l.allowed}

	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		u, err := New(writeBundle(t, bootAnnots(l.kernel, l.initrd)), "test-container", t.TempDir(), cfg)
		require.NoError(t, err)
		assert.Equal(t, l.initrd, u.State.Annotations[annotBootInitrd])
	})

	refused := []struct {
		name           string
		kernel, initrd string
		want           string
	}{
		{"an initrd outside", l.kernel, l.secret, "annotation_host_dirs"},
		{"a symlink escaping out", l.kernel, l.escape, "annotation_host_dirs"},
		{"a path through ..", l.kernel, l.allowed + "/../secrets/kubelet-client.pem", "clean path"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(writeBundle(t, bootAnnots(tc.kernel, tc.initrd)), "test-container", t.TempDir(), cfg)
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotUnikernel)
			assert.ErrorContains(t, err, annotBootInitrd)
			assert.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("the default allows only /opt/urunc/share/guest", func(t *testing.T) {
		t.Parallel()
		_, err := New(writeBundle(t, bootAnnots(l.kernel, l.initrd)), "test-container", t.TempDir(), defaultUruncConfig())
		require.Error(t, err)
		assert.ErrorContains(t, err, annotBootKernel)
		assert.ErrorContains(t, err, "annotation_host_dirs")
		assert.NotContains(t, err.Error(), DefaultAnnotationHostDir)
		assert.NotContains(t, err.Error(), l.kernel)
	})
}
