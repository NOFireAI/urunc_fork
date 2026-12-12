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

package main

import (
	"context"
	"testing"

	"github.com/NOFireAI/urunit/go/agentproto"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func TestApplyExecUser(t *testing.T) {
	t.Parallel()

	base := specs.User{UID: 1000, GID: 1001, AdditionalGids: []uint32{2000}}
	valid := map[string]specs.User{
		"":                base,
		"0":               {UID: 0, GID: 1001, AdditionalGids: []uint32{2000}},
		"1002":            {UID: 1002, GID: 1001, AdditionalGids: []uint32{2000}},
		"1002:1003":       {UID: 1002, GID: 1003, AdditionalGids: []uint32{2000}},
		"0:5":             {UID: 0, GID: 5, AdditionalGids: []uint32{2000}},
		"4294967295:1000": {UID: 4294967295, GID: 1000, AdditionalGids: []uint32{2000}},
	}
	for in, want := range valid {
		got, err := applyExecUser(base, in)
		require.NoError(t, err, "%q", in)
		assert.Equal(t, want, got, "%q", in)
	}
	for _, in := range []string{"root", "1000:users", ":1000", "1000:", "-1", "1000:-1", "4294967296", "1000:1001:1002", " 1000"} {
		_, err := applyExecUser(base, in)
		assert.ErrorContains(t, err, "invalid --user", "%q", in)
	}
}

// loadExecCLI runs loadExecProcess on the exec command line args, with no
// --process, as a user running urunc exec by hand, for a container whose
// process is base.
func loadExecCLI(t *testing.T, base *specs.Process, args ...string) (*specs.Process, error) {
	t.Helper()
	var p *specs.Process
	cmd := &cli.Command{
		Name:  "exec",
		Flags: execCommand.Flags,
		Action: func(_ context.Context, cmd *cli.Command) error {
			var err error
			p, err = loadExecProcess(cmd, base)
			return err
		},
	}
	err := cmd.Run(context.Background(), append([]string{"exec"}, args...))
	return p, err
}

// Without --process, the process starts from the container's, as with runc:
// its user, environment and working directory, with -u, -e, --cwd and -t on
// top. The test is not parallel: the flags of execCommand keep their values.
func TestExecUserFlag(t *testing.T) {
	base := &specs.Process{
		Args:     []string{"/app"},
		Env:      []string{"PATH=/usr/bin", "HOME=/home/app"},
		Cwd:      "/work",
		Terminal: true,
		User:     specs.User{UID: 1000, GID: 1000, AdditionalGids: []uint32{2000}},
	}

	p, err := loadExecCLI(t, base, "ctr", "id")
	require.NoError(t, err)
	assert.Equal(t, []string{"id"}, p.Args)
	assert.Equal(t, base.User, p.User, "no -u runs as the container user")
	assert.Equal(t, base.Env, p.Env)
	assert.Equal(t, "/work", p.Cwd)
	assert.False(t, p.Terminal, "no -t gets no tty")
	assert.Equal(t, "1000:1000", userSpec(p.User))

	p, err = loadExecCLI(t, base, "-u", "1002:1003", "-e", "FOO=bar", "--cwd", "/tmp", "-t", "ctr", "id")
	require.NoError(t, err)
	assert.Equal(t, specs.User{UID: 1002, GID: 1003, AdditionalGids: []uint32{2000}}, p.User)
	assert.Equal(t, []string{"PATH=/usr/bin", "HOME=/home/app", "FOO=bar"}, p.Env)
	assert.Equal(t, "/tmp", p.Cwd)
	assert.True(t, p.Terminal)
	assert.Equal(t, []string{"PATH=/usr/bin", "HOME=/home/app"}, base.Env, "the container's process is left as it is")

	p, err = loadExecCLI(t, base, "--user", "1002", "ctr", "id")
	require.NoError(t, err)
	assert.Equal(t, "1002:1000", userSpec(p.User), "-u without a gid keeps the container's gid")

	p, err = loadExecCLI(t, nil, "ctr", "id")
	require.NoError(t, err)
	assert.Empty(t, userSpec(p.User), "a container process without a user runs as root")

	_, err = loadExecCLI(t, base, "-u", "nobody", "ctr", "id")
	assert.ErrorContains(t, err, `invalid --user "nobody"`)
}

// The agent takes no additional gids. They are dropped with a warning. The
// test is not parallel, since it hooks the global logger.
func TestOpenRequestWarnsOnAdditionalGids(t *testing.T) {
	hook := new(logtest.Hook)
	old := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))
	logrus.AddHook(hook)
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(old) })

	proc := &specs.Process{
		Args: []string{"id"},
		Env:  []string{"PATH=/usr/bin"},
		Cwd:  "/work",
		User: specs.User{UID: 1000, GID: 1000, AdditionalGids: []uint32{2000}},
	}
	req := openRequest(proc)
	assert.Equal(t, agentproto.OpenRequest{Argv: []string{"id"}, Env: []string{"PATH=/usr/bin"}, Cwd: "/work", User: "1000:1000"}, req)
	require.NotNil(t, hook.LastEntry())
	assert.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
	assert.Equal(t, []uint32{2000}, hook.LastEntry().Data["additionalGids"])

	hook.Reset()
	proc.User.AdditionalGids = nil
	_ = openRequest(proc)
	assert.Nil(t, hook.LastEntry(), "no additional gids, no warning")
}
