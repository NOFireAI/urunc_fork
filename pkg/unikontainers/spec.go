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

// Platform-neutral bundle handling shared by the Linux orchestration engine
// and the darwin runner: OCI spec loading, the bundle filename constants, and
// the package logger. Parsing an OCI bundle is identical on every platform,
// so it lives here rather than being duplicated per platform.

package unikontainers

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"

	"github.com/urunc-dev/urunc/internal/constants"
	"github.com/urunc-dev/urunc/pkg/unikontainers/unikernels"
)

var uniklog = logrus.WithField("subsystem", "unikontainers")

const (
	configFilename    = "config.json"
	stateFilename     = "state.json"
	initPidFilename   = "init.pid"
	uruncJSONFilename = "urunc.json"
	rootfsDirName     = "rootfs"

	// monitorRootfsDirName is the bundle subdirectory where the monitor's
	// execution rootfs is staged. Shared because ChooseRootfs/switchMonRootfs
	// (platform-neutral) reference it.
	monitorRootfsDirName = constants.MonitorRootfsDirName
)

// LoadSpec reads and parses the OCI runtime specification (config.json) from a
// bundle directory. Exported so platform runners outside this package (the
// darwin cmd/urunc path) parse the bundle through the same code as the Linux
// orchestration engine.
func LoadSpec(bundleDir string) (*specs.Spec, error) {
	return loadSpec(bundleDir)
}

// loadSpec reads and parses the OCI runtime specification (config.json) from a
// bundle directory.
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

// hostnameFileMax bounds how much of the file mounted at /etc/hostname is read.
const hostnameFileMax = 256

// guestHostname returns the host name for the guest's kernel: the spec's
// hostname, or else the first line of the file mounted at /etc/hostname.
// containerd sets the spec's hostname for a Kubernetes pause container only,
// so an application container carries its pod's name in that file. A name
// the kernel's ip= cannot carry is logged and dropped, and the guest keeps
// urunc's default.
func guestHostname(spec *specs.Spec) string {
	name := spec.Hostname
	if name == "" {
		name = hostnameFromMount(spec.Mounts)
	}
	if name != "" && !unikernels.ValidHostname(name) {
		uniklog.WithField("hostname", name).Warn("the guest keeps the default host name: ip= takes only letters, digits and '-', up to 64 bytes")
		return ""
	}
	return name
}

// hostnameFromMount returns the first line of the file mounted at
// /etc/hostname, or "" when there is no such mount or it cannot be read.
func hostnameFromMount(mounts []specs.Mount) string {
	for _, m := range mounts {
		if m.Destination != "/etc/hostname" {
			continue
		}
		f, err := os.Open(m.Source)
		if err != nil {
			uniklog.WithError(err).Debug("cannot read the host name file")
			return ""
		}
		defer f.Close()
		buf, err := io.ReadAll(io.LimitReader(f, hostnameFileMax))
		if err != nil {
			uniklog.WithError(err).Debug("cannot read the host name file")
			return ""
		}
		line, _, _ := strings.Cut(string(buf), "\n")
		return strings.TrimSpace(line)
	}
	return ""
}
