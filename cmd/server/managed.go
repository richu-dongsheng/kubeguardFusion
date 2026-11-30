package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var launchIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// The desktop launcher requests graceful shutdown through an instance-specific
// local file. The HTTP server has no lifecycle endpoint.
func managedLaunch(ctx context.Context, listener net.Listener) (context.Context, func(), error) {
	dir, id := os.Getenv("KGF_LAUNCH_DIR"), os.Getenv("KGF_LAUNCH_ID")
	if dir == "" && id == "" {
		return ctx, func() {}, nil
	}
	if !filepath.IsAbs(dir) || !launchIDPattern.MatchString(id) {
		return ctx, nil, errors.New("invalid desktop launch metadata")
	}
	if addr, ok := listener.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() {
		return ctx, nil, errors.New("desktop launch requires a loopback listener")
	}
	addressPath := filepath.Join(dir, id+".address")
	stopPath := filepath.Join(dir, id+".stop")
	if err := os.WriteFile(addressPath, []byte("http://"+listener.Addr().String()), 0600); err != nil {
		return ctx, nil, errors.New("could not publish desktop listener address")
	}
	child, cancel := context.WithCancel(ctx)
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-child.Done():
				return
			case <-ticker.C:
				if stat, err := os.Lstat(stopPath); err == nil && stat.Mode().IsRegular() {
					cancel()
					return
				}
			}
		}
	}()
	return child, cancel, nil
}
