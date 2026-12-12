//go:build linux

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
	"os"
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/urunc-dev/urunc/pkg/unikontainers/hypervisors"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
)

// writeSandboxBundle writes a bundle whose spec carries a container boot plus extra.
func writeSandboxBundle(t *testing.T, extra map[string]string) string {
	t.Helper()
	spec := containerBootSpec(map[string]string{
		annotType:       unikernels.LinuxUnikernel,
		annotHypervisor: string(hypervisors.CloudHypervisorVmm),
	})
	for k, v := range extra {
		spec.Annotations[k] = v
	}
	spec.Version = specs.Version
	spec.Linux = &specs.Linux{}
	spec.Process = &specs.Process{Args: []string{"/pause"}}
	data, err := json.Marshal(spec)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600))
	return dir
}

// containerd copies pod_annotations into the pod's sandbox spec as well as its
// containers', so the pause container can carry a container boot meant for
// the pod. It has to stay with runc.
func TestCRISandboxIsNotAUnikernel(t *testing.T) {
	t.Parallel()

	for name, annot := range map[string]map[string]string{
		"containerd": {annotCRICntrType: criSandboxCntr},
		"cri-o":      {annotCRIOCntrType: criSandboxCntr},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := New(writeSandboxBundle(t, annot), "pause", t.TempDir(), defaultUruncConfig())
			assert.True(t, errors.Is(err, ErrNotUnikernel), "got %v", err)
		})
	}

	t.Run("a pod's container with the same annotations still boots", func(t *testing.T) {
		t.Parallel()
		_, err := New(writeSandboxBundle(t, map[string]string{annotCRICntrType: "container"}),
			"app", t.TempDir(), defaultUruncConfig())
		assert.False(t, errors.Is(err, ErrNotUnikernel), "got %v", err)
	})
}
