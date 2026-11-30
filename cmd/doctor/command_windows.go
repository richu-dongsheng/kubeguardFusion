//go:build windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func runVersionCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	extension := strings.ToLower(filepath.Ext(path))
	if extension != ".cmd" && extension != ".bat" {
		return exec.CommandContext(ctx, path, args...).Output()
	}
	if strings.ContainsAny(path, "\"\r\n") {
		return nil, errWindowsWrapperPath
	}
	for _, arg := range args {
		if arg != "--version" {
			return nil, errWindowsWrapperArg
		}
	}
	shell, err := exec.LookPath("cmd.exe")
	if err != nil {
		return nil, err
	}
	const wrapperPathEnv = "KUBEGUARD_DOCTOR_WRAPPER_PATH"
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(key, wrapperPathEnv) {
			env = append(env, entry)
		}
	}
	env = append(env, wrapperPathEnv+"="+path)
	commandLine := `cmd.exe /d /v:off /c call "%` + wrapperPathEnv + `%"`
	for _, arg := range args {
		commandLine += " " + arg
	}
	command := exec.CommandContext(ctx, shell)
	command.SysProcAttr = &syscall.SysProcAttr{CmdLine: commandLine}
	command.Env = env
	return command.Output()
}
