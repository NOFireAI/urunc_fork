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
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/pkg/unikontainers/types"
	"golang.org/x/sys/unix"
)

// The virtiofsd binary is mounted first, so that the rest of the mounts, e.g.
// the container's rootfs, hide it if they overlap.
func TestSharedfsRootfsVirtiofsdMountFirst(t *testing.T) {
	t.Parallel()

	s := sharedfsRootfs{
		mountedPath: t.TempDir(),
		sfsType:     "virtiofs",
		vfsdConfig:  types.ExtraBinConfig{Path: "/usr/libexec/virtiofsd"},
	}
	mounts, _, err := s.getMounts()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(mounts), 2)
	assert.Equal(t, "/usr/libexec/virtiofsd", mounts[0].Destination)
	assert.Equal(t, containerRootfsMountPath, mounts[1].Destination)
}

// specBindMount returns a bind mount of a spec, with the rbind and rw
// options.
func specBindMount(source string, dest string) specs.Mount {
	return specs.Mount{
		Type:        "bind",
		Source:      source,
		Destination: dest,
		Options:     []string{"rbind", "rw"},
	}
}

// rebaseBindMounts resolves each destination in the image. The destination
// then moves under the container's rootfs mount. A destination over the whole
// rootfs fails. Nesting is checked after the symlinks of the image resolve.
func TestRebaseBindMounts(t *testing.T) {
	t.Parallel()

	image := t.TempDir()
	err := os.MkdirAll(filepath.Join(image, "usr", "lib"), 0o755)
	require.NoError(t, err)
	links := map[string]string{
		"lib":      "/usr/lib",
		"datalink": "/data",
		"rootlink": "/",
		"uplink":   "../..",
	}
	for name, target := range links {
		err = os.Symlink(target, filepath.Join(image, name))
		require.NoError(t, err)
	}

	tests := []struct {
		name  string
		dests []string
		// want holds the destinations under the container's rootfs mount.
		want       []string
		wantNested bool
		wantFail   bool
	}{
		{name: "plain path", dests: []string{"/data"}, want: []string{"/data"}},
		{name: "symlink of the image", dests: []string{"/lib/modules"}, want: []string{"/usr/lib/modules"}},
		{name: "dot-dot above the root", dests: []string{"/../../data"}, want: []string{"/data"}},
		{name: "path under a symlink to the root", dests: []string{"/rootlink/data"}, want: []string{"/data"}},
		{name: "root", dests: []string{"/"}, wantFail: true},
		{name: "dot-dot back to the root", dests: []string{"/data/.."}, wantFail: true},
		{name: "symlink to the root", dests: []string{"/rootlink"}, wantFail: true},
		{name: "symlink above the root", dests: []string{"/uplink"}, wantFail: true},
		{name: "root after another bind mount", dests: []string{"/data", "/"}, wantFail: true},
		{name: "siblings", dests: []string{"/data", "/logs"}, want: []string{"/data", "/logs"}},
		{
			name:  "name with another bind mount as prefix",
			dests: []string{"/data", "/database"},
			want:  []string{"/data", "/database"},
		},
		{
			// The parent hides the child, as in runc. Both paths cross
			// only the image.
			name:  "parent after its child",
			dests: []string{"/data/sub", "/data"},
			want:  []string{"/data/sub", "/data"},
		},
		{
			name:       "child after its parent",
			dests:      []string{"/data", "/data/sub"},
			want:       []string{"/data", "/data/sub"},
			wantNested: true,
		},
		{
			// The second bind mount hides the first one, as in runc.
			name:       "same destination twice",
			dests:      []string{"/data", "/data"},
			want:       []string{"/data", "/data"},
			wantNested: true,
		},
		{
			name:       "nesting after other bind mounts",
			dests:      []string{"/logs", "/data", "/cache", "/data/a/b"},
			want:       []string{"/logs", "/data", "/cache", "/data/a/b"},
			wantNested: true,
		},
		{
			// The paths of the spec look unrelated.
			name:       "nesting through a symlink of the image",
			dests:      []string{"/data", "/datalink/sub"},
			want:       []string{"/data", "/data/sub"},
			wantNested: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var mounts []specs.Mount
			for i, d := range tc.dests {
				mounts = append(mounts, specBindMount("/vol/"+strconv.Itoa(i), d))
			}
			got, nested, err := rebaseBindMounts(image, mounts)
			if tc.wantFail {
				assert.ErrorContains(t, err, "can not cover the container's rootfs")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantNested, nested)
			require.Len(t, got, len(tc.want))
			for i, m := range got {
				assert.Equal(t, containerRootfsMountPath+tc.want[i], m.Destination)
				assert.Equal(t, mounts[i].Source, m.Source)
				assert.Equal(t, mounts[i].Options, m.Options)
			}
		})
	}
}

// With nesting, getMounts stages every bind mount on an unbindable tmpfs and
// returns the destinations in order. A staged mount loses its propagation
// options, which getMounts returns with the destination. Without nesting, the
// bind mounts stay at their destinations.
func TestSharedfsRootfsStagesNestedBindMounts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		dests []string
		// wantDests holds the destinations of the mounts after /tmp.
		wantDests  []string
		wantStaged []string
	}{
		{
			name: "no bind mounts",
		},
		{
			name:      "bind mounts without nesting",
			dests:     []string{"/data", "/logs"},
			wantDests: []string{"/cntrRootfs/data", "/cntrRootfs/logs"},
		},
		{
			// Every bind mount is staged. The order holds after the
			// placement.
			name:       "nested bind mounts",
			dests:      []string{"/logs", "/data", "/data/sub"},
			wantDests:  []string{"/.urunc_staged", "/.urunc_staged/0", "/.urunc_staged/1", "/.urunc_staged/2"},
			wantStaged: []string{"/logs", "/data", "/data/sub"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var binds []specs.Mount
			var wantStaged []StagedMount
			for i, d := range tc.dests {
				m := specBindMount("/vol/"+strconv.Itoa(i), d)
				m.Options = []string{"rbind", "rslave", "rw", "unbindable"}
				binds = append(binds, m)
			}
			for _, d := range tc.wantStaged {
				wantStaged = append(wantStaged, StagedMount{Destination: d, Propagation: []string{"rslave", "unbindable"}})
			}
			s := sharedfsRootfs{mountedPath: t.TempDir(), sfsType: "9pfs", mounts: binds}
			mounts, staged, err := s.getMounts()
			require.NoError(t, err)
			assert.Equal(t, wantStaged, staged)

			var dests []string
			for _, m := range mounts {
				dests = append(dests, m.Destination)
			}
			require.Equal(t, append([]string{containerRootfsMountPath, "/tmp"}, tc.wantDests...), dests)
			if tc.wantStaged == nil {
				// Without staging, the bind mounts keep their options.
				for i, b := range binds {
					assert.Equal(t, b.Options, mounts[2+i].Options)
				}
				return
			}

			// move_mount fails to take a mount out of a shared parent,
			// and a recursive bind must not copy the staging tmpfs.
			assert.Equal(t, "tmpfs", mounts[2].Type)
			assert.Contains(t, mounts[2].Options, "unbindable")
			// A staged mount differs from the spec in its destination
			// and in its propagation options. The options of the spec
			// stay as they are.
			for i, b := range binds {
				assert.Equal(t, b.Source, mounts[3+i].Source)
				assert.Equal(t, []string{"rbind", "rw"}, mounts[3+i].Options)
				assert.Equal(t, []string{"rbind", "rslave", "rw", "unbindable"}, b.Options)
			}
		})
	}
}

func TestVirtiofsIDTranslations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		owners     []bindMountOwner
		gUID, gGID uint32
		root       nsRoot
		want       []string
	}{
		{
			name:   "no bind mounts",
			owners: nil,
			gUID:   1000, gGID: 1000,
			want: nil,
		},
		{
			name:   "root-owned volume is left alone",
			owners: []bindMountOwner{{uid: 0, gid: 0}},
			gUID:   1000, gGID: 1000,
			want: nil,
		},
		{
			name:   "non-root owner maps the non-root container user onto it",
			owners: []bindMountOwner{{uid: 1000, gid: 1000}},
			gUID:   500, gGID: 500,
			want: []string{
				"--translate-uid", "map:500:1000:1",
				"--translate-gid", "map:500:1000:1",
			},
		},
		{
			name:   "root container user needs no translation",
			owners: []bindMountOwner{{uid: 1000, gid: 1000}},
			gUID:   0, gGID: 0,
			want: nil,
		},
		{
			name:   "owner equal to the container user needs no shift",
			owners: []bindMountOwner{{uid: 1000, gid: 1000}},
			gUID:   1000, gGID: 1000,
			want: nil,
		},
		{
			name: "first non-root owner wins across volumes",
			owners: []bindMountOwner{
				{uid: 0, gid: 0},
				{uid: 1000, gid: 2000},
				{uid: 3000, gid: 4000},
			},
			gUID: 500, gGID: 600,
			want: []string{
				"--translate-uid", "map:500:1000:1",
				"--translate-gid", "map:600:2000:1",
			},
		},
		{
			name: "uid and gid are chosen independently",
			owners: []bindMountOwner{
				{uid: 0, gid: 2000},
				{uid: 1000, gid: 0},
			},
			gUID: 500, gGID: 600,
			want: []string{
				"--translate-uid", "map:500:1000:1",
				"--translate-gid", "map:600:2000:1",
			},
		},
		{
			name: "a non-root uid still maps when the container gid is root",
			owners: []bindMountOwner{
				{uid: 1000, gid: 2000},
			},
			gUID: 500, gGID: 0,
			want: []string{
				"--translate-uid", "map:500:1000:1",
			},
		},
		{
			name:   "a root-owned volume of a rootless namespace maps onto its root",
			owners: []bindMountOwner{{uid: 0, gid: 0}},
			gUID:   500, gGID: 500,
			root: nsRoot{uid: true, gid: true},
			want: []string{
				"--translate-uid", "map:500:0:1", virtiofsdNoCaps,
				"--translate-gid", "map:500:0:1",
			},
		},
		{
			name:   "only the ids whose 0 is unprivileged map onto 0",
			owners: []bindMountOwner{{uid: 0, gid: 0}},
			gUID:   500, gGID: 500,
			root: nsRoot{gid: true},
			want: []string{
				"--translate-gid", "map:500:0:1",
			},
		},
		{
			name:   "a rootless namespace still maps a non-root owner as before",
			owners: []bindMountOwner{{uid: 1000, gid: 1000}},
			gUID:   500, gGID: 500,
			root: nsRoot{uid: true, gid: true},
			want: []string{
				"--translate-uid", "map:500:1000:1",
				"--translate-gid", "map:500:1000:1",
			},
		},
		{
			name:   "a root container of a rootless namespace gets no map",
			owners: []bindMountOwner{{uid: 0, gid: 0}},
			gUID:   0, gGID: 0,
			root: nsRoot{uid: true, gid: true},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := virtiofsIDTranslations(tt.owners, tt.gUID, tt.gGID, tt.root)
			assert.Equal(t, tt.want, got)
		})
	}
}

// testOwner is a non-root uid:gid that a test may chown to: its own ids when it
// runs unprivileged, else arbitrary non-root ids.
func testOwner() (uint32, uint32) {
	if os.Getuid() != 0 {
		return uint32(os.Getuid()), uint32(os.Getgid()) //nolint:gosec // ids are 32-bit
	}
	return 4321, 4322
}

// The guest's init of a non-root container boot finds its mount points and a
// staging directory owned by the identity of virtiofsd, and an image symlink
// does not take the staging directory out of the rootfs.
func TestSharedfsRootfsPreparesGuestInitDirs(t *testing.T) {
	t.Parallel()

	uid, gid := testOwner()
	rootfs := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(rootfs, "proc"), 0o555))
	require.NoError(t, os.Symlink(outside, filepath.Join(rootfs, "run")))
	require.NoError(t, os.MkdirAll(filepath.Join(rootfs, outside), 0o755))

	s := sharedfsRootfs{
		mountedPath:    rootfs,
		sfsType:        "virtiofs",
		vfsdConfig:     types.ExtraBinConfig{Path: "/usr/libexec/virtiofsd"},
		bootKernelHost: "/kernel",
		bootInitrdHost: "/initrd",
		containerUID:   uid,
		containerGID:   gid,
	}
	require.NoError(t, s.postSetup())

	for _, dir := range guestInitMountpoints {
		fi, err := os.Stat(filepath.Join(rootfs, dir))
		require.NoError(t, err, dir)
		assert.True(t, fi.IsDir(), dir)
	}
	fi, err := os.Stat(filepath.Join(rootfs, "proc"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o555), fi.Mode().Perm(), "an existing mount point is kept")

	// /run points at an absolute path, which resolves inside the rootfs.
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing is created outside the rootfs")
	var st unix.Stat_t
	require.NoError(t, unix.Lstat(filepath.Join(rootfs, outside, "urunc"), &st))
	assert.Equal(t, uid, st.Uid)
	assert.Equal(t, gid, st.Gid)
}

// A root container and a guest that is not a container boot keep the rootfs
// as it is.
func TestSharedfsRootfsGuestInitDirsOnlyForNonRootContainerBoot(t *testing.T) {
	t.Parallel()

	uid, gid := testOwner()
	for name, s := range map[string]sharedfsRootfs{
		"root container":    {bootKernelHost: "/kernel", bootInitrdHost: "/initrd"},
		"no container boot": {containerUID: uid, containerGID: gid},
	} {
		rootfs := t.TempDir()
		s.mountedPath = rootfs
		s.sfsType = "virtiofs"
		require.NoError(t, s.postSetup(), name)
		entries, err := os.ReadDir(rootfs)
		require.NoError(t, err)
		assert.Empty(t, entries, name)
	}
}

// fakeVirtiofsd returns a file that stands for a virtiofsd binary, with the
// answer of its --help probe cached, so a test never runs it.
func fakeVirtiofsd(t *testing.T, translates bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "virtiofsd")
	require.NoError(t, os.WriteFile(path, []byte("not run\n"), 0o600))
	info, err := os.Stat(path)
	require.NoError(t, err)
	virtiofsdTranslateSupport.Store(virtiofsdProbeKey(path, info), translates)
	return path
}

// The --help of a virtiofsd tells whether it has the translate options, and
// one without them gets none. The test is not parallel, since a fork of
// another test could keep the script open for writing and make its exec fail
// with ETXTBSY.
func TestVirtiofsdTranslates(t *testing.T) {
	dir := t.TempDir()
	script := func(name, help string) string {
		p := filepath.Join(dir, name)
		//nolint:gosec // the test runs the script
		require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\necho '"+help+"'\n"), 0o700))
		return p
	}
	newer := script("virtiofsd-1.13", "--translate-uid <TRANSLATE_UID>")
	older := script("virtiofsd-1.10", "--sandbox <SANDBOX>")
	args := []string{"--translate-uid", "map:1000:1001:1"}

	assert.True(t, virtiofsdTranslates(newer))
	assert.Equal(t, args, supportedIDTranslations(newer, args))
	assert.False(t, virtiofsdTranslates(older))
	assert.Nil(t, supportedIDTranslations(older, args))
	assert.False(t, virtiofsdTranslates(filepath.Join(dir, "missing")))
	// Nothing to translate needs no probe.
	assert.Nil(t, supportedIDTranslations(filepath.Join(dir, "missing"), nil))

	// The answer is cached: the script is not run again.
	require.NoError(t, os.Chmod(newer, 0o600))
	assert.True(t, virtiofsdTranslates(newer))
}

// One virtiofsd serves the image files and the volumes of a shared-fs root,
// so a volume of another non-root host user gets no map onto its owner:
// virtiofsd runs as the container user, who keeps the image files it owns.
func TestSharedfsRootfsNoIDTranslation(t *testing.T) {
	t.Parallel()

	vol := t.TempDir()
	if os.Getuid() == 0 {
		require.NoError(t, os.Chown(vol, 1001, 1001))
	}
	var st unix.Stat_t
	require.NoError(t, unix.Stat(vol, &st))
	require.NotZero(t, st.Uid, "the volume must belong to a non-root user")

	const uid, gid = 4242, 4243
	s := sharedfsRootfs{
		sfsType:      "virtiofs",
		sharedPath:   "/run/urunc/container-rootfs",
		vfsdConfig:   types.ExtraBinConfig{Path: fakeVirtiofsd(t, true)},
		mounts:       []specs.Mount{specBindMount(vol, "/data")},
		containerUID: uid,
		containerGID: gid,
	}
	argv := s.preStartCmd()
	assert.NotContains(t, argv, "--translate-uid")
	assert.NotContains(t, argv, "--translate-gid")

	cred := preStartCredential(argv, specs.User{UID: uid, GID: gid})
	require.NotNil(t, cred)
	assert.Equal(t, uint32(uid), cred.Uid)
	assert.Equal(t, uint32(gid), cred.Gid)
}

func TestIDZeroUnprivileged(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data string
		want bool
	}{
		{name: "initial namespace", data: "         0          0 4294967295\n", want: false},
		{name: "rootlesskit", data: "         0       1000          1\n         1     100000      65536\n", want: true},
		{name: "root of the parent", data: "0 0 1\n1 100000 65536\n", want: false},
		{name: "unprivileged LXC container", data: "0 1000000 1000000000\n", want: false},
		{name: "docker userns-remap", data: "0 100000 65536\n", want: false},
		{name: "id 0 on a later line", data: "1 100000 65536\n0 1000 1\n", want: true},
		{name: "no id 0", data: "1 100000 65536\n", want: false},
		{name: "empty", data: "", want: false},
		{name: "garbage", data: "0 x 1\n", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "uid_map")
			require.NoError(t, os.WriteFile(path, []byte(tt.data), 0o600))
			assert.Equal(t, tt.want, idZeroUnprivileged(path))
		})
	}
	assert.False(t, idZeroUnprivileged(filepath.Join(t.TempDir(), "missing")))
}

func TestVirtiofsdFileHandles(t *testing.T) {
	t.Parallel()

	for opts, want := range map[string]bool{
		"":                              false,
		"--cache always --sandbox none": false,
		"--inode-file-handles=never":    false,
		"--inode-file-handles never":    false,
		"--inode-file-handles=prefer":   true,
		"--sandbox none --inode-file-handles mandatory": true,
		"--inode-file-handles":                          false,
	} {
		assert.Equal(t, want, virtiofsdFileHandles(opts), opts)
	}
}
