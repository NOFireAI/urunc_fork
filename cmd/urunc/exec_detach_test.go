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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"golang.org/x/sys/unix"
)

// execHelperEnv makes the test binary run as urunc with only the exec
// command, so a test can run `urunc exec` as its own process: runcExec
// replaces the process, and the detached path re-execs /proc/self/exe.
const execHelperEnv = "_URUNC_TEST_EXEC_HELPER"

// loadProcessHelperEnv makes the test binary print the number of env entries
// of the process spec loadExecProcess loads, as the detached proxy child does.
const loadProcessHelperEnv = "_URUNC_TEST_LOAD_PROCESS"

func TestMain(m *testing.M) {
	if os.Getenv(loadProcessHelperEnv) == "1" {
		p, err := loadExecProcess(&cli.Command{}, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(len(p.Env))
		os.Exit(0)
	}
	if os.Getenv(execHelperEnv) == "1" {
		app := &cli.Command{
			Name:     "urunc",
			Flags:    []cli.Flag{&cli.StringFlag{Name: "root"}},
			Commands: []*cli.Command{execCommand},
		}
		if err := app.Run(context.Background(), os.Args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A detached exec into a container that is not urunc's goes to runc, and
// urunc reports what runc reports. containerd always runs exec detached.
func TestDetachedExecOfRuncContainerGoesToRunc(t *testing.T) {
	const id = "plain"
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, id), 0o700))
	state, err := json.Marshal(specs.State{Version: specs.Version, ID: id, Status: specs.StateRunning, Bundle: t.TempDir()})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, id, "state.json"), state, 0o600))

	// A runc that records its arguments, writes the pid file and succeeds,
	// as runc exec --detach does.
	bin := t.TempDir()
	argsFile := filepath.Join(bin, "runc.args")
	pidFile := filepath.Join(t.TempDir(), "exec.pid")
	runc := "#!/bin/sh\necho \"$@\" > " + argsFile + "\necho 4242 > " + pidFile + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "runc"), []byte(runc), 0o700)) //nolint:gosec // the fake runc must be executable

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], //nolint:gosec // the test binary itself
		"--root", root, "exec", "--detach", "--pid-file", pidFile, id, "/bin/true")
	cmd.Env = append(os.Environ(), execHelperEnv+"=1", "PATH="+bin)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "urunc exec: %s", out)

	args, err := os.ReadFile(argsFile)
	require.NoError(t, err)
	require.Equal(t, "--root "+root+" exec --detach --pid-file "+pidFile+" "+id+" /bin/true", strings.TrimSpace(string(args)))
	pid, err := os.ReadFile(pidFile)
	require.NoError(t, err)
	require.Equal(t, "4242", strings.TrimSpace(string(pid)))
}

// The detached proxy child gets the process spec through a file, so a spec
// larger than the kernel's cap on one environment string (MAX_ARG_STRLEN,
// 128 KiB) still reaches it.
func TestDetachedExecPassesALargeProcessSpec(t *testing.T) {
	proc := specs.Process{Args: []string{"/bin/true"}}
	for i := range 4000 {
		proc.Env = append(proc.Env, fmt.Sprintf("SVC_%04d_SERVICE_HOST=%s", i, strings.Repeat("x", 40)))
	}
	data, err := json.Marshal(proc)
	require.NoError(t, err)
	require.Greater(t, len(data), 128<<10)
	src := filepath.Join(t.TempDir(), "process.json")
	require.NoError(t, os.WriteFile(src, data, 0o600))

	// The same spec in one environment string does not get past execve.
	tooBig := exec.Command(os.Args[0]) //nolint:gosec // the test binary itself
	tooBig.Env = append(os.Environ(), execProcessEnv+"="+string(data))
	require.ErrorIs(t, tooBig.Run(), syscall.E2BIG)

	spec, err := processSpecFile(src)
	require.NoError(t, err)
	defer spec.Close()
	// containerd removes its file once the parent returns.
	require.NoError(t, os.Remove(src))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0]) //nolint:gosec // the test binary itself
	child.ExtraFiles = []*os.File{spec}
	child.Env = append(os.Environ(), loadProcessHelperEnv+"=1", execProcessEnv+"=3")
	out, err := child.Output()
	require.NoError(t, err)
	require.Equal(t, fmt.Sprint(len(proc.Env)), string(out))
}

// Only the guest of a generic container boot runs the exec agent. An exec into
// any other urunc container fails at once with the reason, detached or not,
// instead of waiting for an agent that is not there.
func TestExecRefusesAGuestWithoutTheAgent(t *testing.T) {
	const id = "unikernel"
	root := t.TempDir()
	bundle := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"ociVersion":"1.0.2","linux":{}}`), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(root, id), 0o700))
	state, err := json.Marshal(specs.State{
		Version: specs.Version, ID: id, Status: specs.StateRunning, Bundle: bundle,
		Annotations: map[string]string{
			"com.urunc.unikernel.unikernelType": "unikraft",
			"com.urunc.unikernel.hypervisor":    "qemu",
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, id, "state.json"), state, 0o600))

	for _, detach := range []bool{true, false} {
		args := []string{"--root", root, "exec"}
		if detach {
			args = append(args, "--detach")
		}
		args = append(args, id, "/bin/true")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], args...) //nolint:gosec // the test binary itself
		cmd.Env = append(os.Environ(), execHelperEnv+"=1")
		started := time.Now()
		out, err := cmd.CombinedOutput()
		cancel()
		require.Error(t, err, "detach=%t", detach)
		require.Contains(t, string(out), "container "+id+" has no exec agent", "detach=%t", detach)
		require.Less(t, time.Since(started), 5*time.Second, "detach=%t: the exec waited for the agent", detach)
	}
}

// A detached exec whose pid file cannot be written fails, and its proxy child
// is killed and reaped before it starts the guest command, so nothing runs
// for an exec that containerd records as failed.
func TestRecordExecProxyKillsTheChildWithoutAPidFile(t *testing.T) {
	start := func(t *testing.T) (*os.Process, *os.File) {
		t.Helper()
		child := exec.Command("sleep", "60")
		require.NoError(t, child.Start())
		readyR, readyW, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { readyR.Close() })
		// The child reports the session open.
		_, err = readyW.Write([]byte{0})
		require.NoError(t, err)
		require.NoError(t, readyW.Close())
		return child.Process, readyR
	}

	t.Run("an unwritable pid file", func(t *testing.T) {
		proc, readyR := start(t)
		pid := proc.Pid
		err := recordExecProxy(proc, readyR, filepath.Join(t.TempDir(), "gone", "exec.pid"), 5*time.Second)
		if err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		require.ErrorContains(t, err, "could not write pid file")
		// Reaped, not a zombie: the pid is gone.
		require.ErrorIs(t, syscall.Kill(pid, 0), syscall.ESRCH)
	})

	t.Run("a written pid file", func(t *testing.T) {
		proc, readyR := start(t)
		pid := proc.Pid
		pidFile := filepath.Join(t.TempDir(), "exec.pid")
		require.NoError(t, recordExecProxy(proc, readyR, pidFile, 5*time.Second))
		// Released: reap it by pid, as containerd does.
		t.Cleanup(func() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &ws, 0, nil)
		})
		got, err := os.ReadFile(pidFile)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprint(pid), string(got))
		require.NoError(t, syscall.Kill(pid, 0), "the child is not left running")
	})
}

// The write end of the parent pipe outlives the function that made it, so
// the detached child reads EOF only when the parent process exits, and it is
// close-on-exec.
func TestExecParentPipeStaysOpenUntilExit(t *testing.T) {
	parentR, err := openExecParentPipe()
	require.NoError(t, err)
	defer parentR.Close()
	w := execParentPipe
	require.NotNil(t, w)

	flags, err := unix.FcntlInt(w.Fd(), unix.F_GETFD, 0)
	require.NoError(t, err)
	require.NotZero(t, flags&unix.FD_CLOEXEC, "the write end is inherited")

	runtime.GC()
	runtime.GC()
	require.NoError(t, parentR.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, err = parentR.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded, "the child saw EOF before the parent exited")

	// What the exit does.
	require.NoError(t, w.Close())
	require.NoError(t, parentR.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = parentR.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}
