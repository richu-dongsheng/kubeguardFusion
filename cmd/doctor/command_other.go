//go:build !windows

package main

import (
	"context"
	"os/exec"
)

func runVersionCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, path, args...).Output()
}
