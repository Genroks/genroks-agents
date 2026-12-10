//go:build !windows

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunsSystemTool(t *testing.T) {
	r := New(Allowlist{"echo": {"/bin/echo", "/usr/bin/echo"}})
	out, err := r.Run(context.Background(), Cmd{Name: "echo", Args: []string{"hello"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out.Stdout)) != "hello" || out.ExitCode != 0 {
		t.Fatalf("unexpected output %+v", out)
	}
}

func TestNonZeroExitIsNotAnError(t *testing.T) {
	r := New(Allowlist{"false": {"/usr/bin/false", "/bin/false"}})
	out, err := r.Run(context.Background(), Cmd{Name: "false"})
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode == 0 {
		t.Fatal("want a non-zero exit code")
	}
}

func TestTimeoutKillsTool(t *testing.T) {
	r := New(Allowlist{"sleep": {"/bin/sleep", "/usr/bin/sleep"}})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.Run(ctx, Cmd{Name: "sleep", Args: []string{"30"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("tool was not killed in time")
	}
}

func TestRefusesToolsAUserCouldReplace(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("files created by root are root-owned")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho owned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := New(Allowlist{"tool": {tool}})
	if _, err := r.Run(context.Background(), Cmd{Name: "tool"}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("want ErrUnsafePath, got %v", err)
	}
}
