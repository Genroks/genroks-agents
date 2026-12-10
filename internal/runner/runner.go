// Package runner executes the small, fixed set of external tools the agent
// may call.
//
// The agent is read-only and never runs commands supplied by the cloud. Each
// tool is allowlisted by name with absolute candidate paths, so PATH tricks
// cannot redirect a call and nothing outside the list can run. On Unix the
// resolved binary and its directory must be owned by root and not writable by
// anyone else, so a local user cannot swap a tool the agent runs as root.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// maxOutput caps the bytes read from each output stream of a tool.
const maxOutput = 1 << 20

var (
	// ErrNotAllowed means the tool is not on the allowlist. This is a bug in a collector.
	ErrNotAllowed = errors.New("tool is not allowlisted")
	// ErrNotFound means the tool is allowlisted but not installed.
	ErrNotFound = errors.New("tool is not installed")
	// ErrUnsafePath means the tool could be modified by a non-root user, so it is not run.
	ErrUnsafePath = errors.New("tool path is not safe to run")
	// ErrOutputTooLarge means the tool printed more than the agent will read.
	ErrOutputTooLarge = errors.New("tool output too large")
	// ErrUnsupported means the request cannot be honored on this platform.
	ErrUnsupported = errors.New("not supported on this platform")
)

// Credential identifies a local user to run a tool as (Unix only).
type Credential struct {
	UID uint32
	GID uint32
}

// Cmd is one tool invocation.
type Cmd struct {
	// Name is the allowlisted tool name.
	Name string
	Args []string
	// AsUser runs the tool as another local user. Used only to read settings
	// that live in the signed-in user's session.
	AsUser *Credential
	// Env adds variables to the fixed minimal environment.
	Env []string
}

// Output is the result of a tool that ran to completion. A non-zero exit
// code is not an error: some tools report state through it.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner runs allowlisted tools.
type Runner interface {
	Run(ctx context.Context, cmd Cmd) (Output, error)
}

// Allowlist maps a tool name to the absolute paths it may be run from, in order of preference.
type Allowlist map[string][]string

// New returns a Runner restricted to the allowlist.
func New(allowed Allowlist) Runner {
	return &allowlisted{allowed: allowed}
}

type allowlisted struct {
	allowed Allowlist
}

// Resolve returns the first existing candidate path of an allowlisted tool.
func (r *allowlisted) resolve(name string) (string, error) {
	paths, ok := r.allowed[name]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrNotAllowed, name)
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		if err := checkSafe(p); err != nil {
			return "", fmt.Errorf("%w: %s", ErrUnsafePath, name)
		}
		return p, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}

func (r *allowlisted) Run(ctx context.Context, c Cmd) (Output, error) {
	path, err := r.resolve(c.Name)
	if err != nil {
		return Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return Output{}, err
	}

	cmd := exec.CommandContext(ctx, path, c.Args...)
	cmd.Env = append(minimalEnv(), c.Env...)
	cmd.Dir = rootDir()
	if err := configure(cmd, c.AsUser); err != nil {
		return Output{}, err
	}
	// Never wait forever for pipes that a killed child's own children keep open.
	cmd.WaitDelay = 2 * time.Second

	stdout := &limitedBuffer{limit: maxOutput}
	stderr := &limitedBuffer{limit: maxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return Output{}, ErrOutputTooLarge
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Output{}, ctxErr
	}
	out := Output{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			out.ExitCode = exitErr.ExitCode()
			return out, nil
		}
		return Output{}, fmt.Errorf("run %s: %w", c.Name, runErr)
	}
	return out, nil
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.exceeded = true
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}
