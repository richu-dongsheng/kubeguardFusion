package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if !hasPair(args, "--key", "test.pub") &&
		!(hasPair(args, "--certificate-identity", "release@example.invalid") && hasPair(args, "--certificate-oidc-issuer", "https://issuer.example.invalid")) {
		fmt.Fprintln(os.Stderr, "required explicit trust policy missing")
		os.Exit(2)
	}
	target := ""
	if len(args) > 0 {
		target = args[len(args)-1]
	}
	switch {
	case strings.Contains(target, "/sleep@"):
		time.Sleep(5 * time.Second)
	case strings.Contains(target, "/large@"):
		_, _ = os.Stdout.Write(make([]byte, 2048))
	case strings.Contains(target, "/registry@"):
		fmt.Fprintln(os.Stderr, "no such host")
		os.Exit(1)
	case strings.Contains(target, "/failed@"):
		fmt.Fprintln(os.Stderr, "no signatures found")
		os.Exit(1)
	default:
		fmt.Println("verified signature")
	}
}

func hasPair(args []string, key, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key && args[i+1] == value {
			return true
		}
	}
	return false
}
