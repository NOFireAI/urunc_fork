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
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const urunitGoModule = "github.com/NOFireAI/urunit/go"

// goModUrunitRev returns the commit prefix of the urunit Go module's
// pseudo-version in go.mod, the last dash-separated field of
// v0.0.0-yyyymmddhhmmss-abcdefabcdef.
func goModUrunitRev(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 0 && fields[0] == "require" {
			fields = fields[1:]
		}
		if len(fields) < 2 || fields[0] != urunitGoModule {
			continue
		}
		version := fields[1]
		i := strings.LastIndexByte(version, '-')
		require.Positive(t, i, "%s %s is not a pseudo-version", urunitGoModule, version)
		return version[i+1:]
	}
	require.NoError(t, sc.Err())
	t.Fatalf("%s does not require %s", path, urunitGoModule)
	return ""
}

// pinnedUrunitRef returns URUNIT_REF from urunit.pin.
func pinnedUrunitRef(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		if ref, ok := strings.CutPrefix(strings.TrimSpace(line), "URUNIT_REF="); ok {
			return ref
		}
	}
	t.Fatalf("%s has no URUNIT_REF", path)
	return ""
}

// The container boot initrd's urunit (urunit.pin) and the host side of its
// exec protocol (the urunit Go module in go.mod) must come from one commit.
func TestUrunitPinMatchesGoMod(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "..")
	rev := goModUrunitRev(t, filepath.Join(root, "go.mod"))
	ref := pinnedUrunitRef(t, filepath.Join(root, "packaging", "container-initrd", "urunit.pin"))

	require.Len(t, ref, 40, "URUNIT_REF must be a full commit sha")
	require.Len(t, rev, 12, "the pseudo-version must end in a 12-character commit prefix")
	require.True(t, strings.HasPrefix(ref, rev),
		"urunit.pin URUNIT_REF=%s and go.mod %s (commit %s) name different commits", ref, urunitGoModule, rev)
}
