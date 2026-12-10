// Package runner executes the small set of external tools the agent may call.
//
// The agent is read-only and never runs commands supplied by the cloud. Every
// tool is listed here by name with fixed absolute paths, so PATH tricks cannot
// redirect a call, and nothing outside the list can run.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

// maxOutput caps the bytes read from any tool.
const maxOutput = 1 << 20

var (
	// ErrNotAllowed means the tool is not on the allowlist. This is a bug in a collector.
	ErrNotAllowed = errors.New("tool is not allowlisted")
	// ErrNotFound means the tool is allowlisted but not installed.
	ErrNotFound = errors.New("tool is not installed")
	// ErrOutputTooLarge means the tool printed more than the agent will read.
	ErrOutputTooLarge = errors.New("tool output too large")
)

// Runner runs an allowlisted tool and returns its standard output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Allowlist maps a tool name to the absolute paths it may be run from.
type Allowlist map[string][]string

// New returns a Runner restricted to the allowlist.
func New(allowed Allowlist) Runner {
	return &allowlisted{allowed: allowed}
}

type allowlisted struct {
	allowed Allowlist
}

func (r *allowlisted) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	paths, ok := r.allowed[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, name)
	}
	path := ""
	for _, p := range paths {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			path = p
			break
		}
	}
	if path == "" {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}

	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = minimalEnv()
	out := &limitedBuffer{limit: maxOutput}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		if errors.Is(out.err, ErrOutputTooLarge) {
			return nil, ErrOutputTooLarge
		}
		return nil, fmt.Errorf("run %s: %w", name, err)
	}
	return out.buf.Bytes(), nil
}

// minimalEnv is a fixed environment: stable output format, no inherited secrets.
func minimalEnv() []string {
	if runtime.GOOS == "windows" {
		return []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	}
	return []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	err   error
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.err = ErrOutputTooLarge
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}
