// Package collector defines read-only collectors that observe one security
// fact each. A collector reports what it saw. It never decides pass or fail,
// never changes anything on the device and never returns user content.
package collector

import (
	"context"
	"os"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

// Env gives collectors controlled access to the machine. Tests replace it.
type Env struct {
	Run      runner.Runner
	ReadFile func(path string) ([]byte, error)
	Now      func() time.Time
}

// DefaultEnv returns an Env backed by the real machine and the platform allowlist.
func DefaultEnv() Env {
	return Env{
		Run:      runner.New(platformAllowlist()),
		ReadFile: os.ReadFile,
		Now:      time.Now,
	}
}

// Result is what a collector returns. Value is set only for StatusCollected.
type Result struct {
	Status        protocol.Status
	ErrorCategory protocol.ErrorCategory
	Value         any
}

// Collector observes one check.
type Collector interface {
	// ID is the stable check identifier from the protocol.
	ID() string
	// Version changes whenever the collection logic changes.
	Version() string
	Collect(ctx context.Context, env Env) Result
}

// Platform returns the collectors for the current operating system.
// Every check in the protocol is always present, so a missing implementation
// is reported as unsupported rather than silently skipped.
func Platform() []Collector {
	return platformCollectors()
}

// unsupported reports that a check is not implemented on this platform yet.
// The backend must treat it as unknown, never as passed.
type unsupported struct{ id string }

// Unsupported returns a collector that always reports StatusUnsupported.
func Unsupported(id string) Collector { return unsupported{id: id} }

func (u unsupported) ID() string      { return u.id }
func (u unsupported) Version() string { return "0" }
func (u unsupported) Collect(context.Context, Env) Result {
	return Result{Status: protocol.StatusUnsupported}
}
