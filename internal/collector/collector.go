// Package collector defines read-only collectors. Each observes one security
// fact. A collector reports what it saw. It never decides pass or fail, never
// changes anything on the device and never returns user content.
//
// Layout: gathering code lives in collect_<os>.go files (build tags by file
// suffix) and stays thin. Interpreting tool output lives in *_parsers.go
// files without build tags, so every parser is unit tested on every OS.
package collector

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Genroks/genroks-agents/internal/privilege"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
	"github.com/Genroks/genroks-agents/internal/session"
)

// Env gives collectors controlled access to the machine. Tests replace the fields.
type Env struct {
	Run      runner.Runner
	ReadFile func(path string) ([]byte, error)
	Stat     func(path string) (fs.FileInfo, error)
	Glob     func(pattern string) ([]string, error)
	Now      func() time.Time
	// IsRoot is true when the agent runs as root, SYSTEM or an elevated administrator.
	IsRoot bool
	// LookupConsole finds the user signed in at the screen. Nil means "nobody".
	LookupConsole func(ctx context.Context, r runner.Runner) (*session.User, error)

	consoleOnce sync.Once
	console     *session.User
	consoleErr  error
}

// DefaultEnv returns an Env backed by the real machine and the platform allowlist.
func DefaultEnv() *Env {
	return &Env{
		Run:           runner.New(Allowlist()),
		ReadFile:      os.ReadFile,
		Stat:          os.Stat,
		Glob:          filepath.Glob,
		Now:           time.Now,
		IsRoot:        privilege.IsAdmin(),
		LookupConsole: session.Console,
	}
}

// Console returns the user signed in at the screen, looked up once per scan.
func (e *Env) Console(ctx context.Context) (*session.User, error) {
	e.consoleOnce.Do(func() {
		if e.LookupConsole != nil {
			e.console, e.consoleErr = e.LookupConsole(ctx, e.Run)
		}
	})
	return e.console, e.consoleErr
}

// exists reports whether a path exists.
func (e *Env) exists(path string) bool {
	_, err := e.Stat(path)
	return err == nil
}

// modTime returns the modification time of a path, or nil.
func (e *Env) modTime(path string) *time.Time {
	info, err := e.Stat(path)
	if err != nil {
		return nil
	}
	t := info.ModTime().UTC()
	return &t
}

// Allowlist returns every external tool the agent may run on this platform.
func Allowlist() runner.Allowlist { return platformAllowlist() }

// Result is what a collector returns. Value is set only for StatusCollected.
type Result struct {
	Status protocol.Status
	Reason protocol.Reason
	Value  any
}

// Collected wraps an observed value.
func Collected(v any) Result { return Result{Status: protocol.StatusCollected, Value: v} }

// Unsupported means the fact cannot be determined on this platform or setup.
func Unsupported(r protocol.Reason) Result {
	return Result{Status: protocol.StatusUnsupported, Reason: r}
}

// Unavailable means the fact cannot be determined right now.
func Unavailable(r protocol.Reason) Result {
	return Result{Status: protocol.StatusUnavailable, Reason: r}
}

// Failed means the collector could not do its job.
func Failed(r protocol.Reason) Result { return Result{Status: protocol.StatusError, Reason: r} }

// Denied means the operating system refused access.
func Denied() Result { return Result{Status: protocol.StatusPermissionDenied} }

// TimedOut means the collector ran out of time.
func TimedOut() Result { return Result{Status: protocol.StatusTimeout} }

// FromError maps a runner or lookup error to a result.
func FromError(err error) Result {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return TimedOut()
	case errors.Is(err, runner.ErrNotFound):
		return Failed(protocol.ReasonToolMissing)
	case errors.Is(err, fs.ErrPermission), errors.Is(err, errDenied):
		return Denied()
	case errors.Is(err, runner.ErrNotAllowed), errors.Is(err, runner.ErrUnsafePath), errors.Is(err, runner.ErrUnsupported):
		return Failed(protocol.ReasonUnexpected)
	default:
		return Failed(protocol.ReasonCommandFailed)
	}
}

// errDenied marks a collector that needs privileges it does not have.
var errDenied = errors.New("insufficient privileges")

// Collector observes one check.
type Collector interface {
	// ID is the stable check identifier from the protocol.
	ID() string
	// Version changes whenever the collection logic changes.
	Version() string
	Collect(ctx context.Context, env *Env) Result
}

// Func adapts a function to the Collector interface.
type Func struct {
	CheckID string
	Ver     string
	Fn      func(ctx context.Context, env *Env) Result
}

func (f Func) ID() string                                   { return f.CheckID }
func (f Func) Version() string                              { return f.Ver }
func (f Func) Collect(ctx context.Context, env *Env) Result { return f.Fn(ctx, env) }

// Platform returns the collectors for the current operating system, one per
// protocol check, in report order. A check that is not implemented on this
// platform is still present and reports "unsupported", so it can never go
// silently missing.
func Platform() []Collector {
	byID := map[string]Collector{}
	for _, c := range platformCollectors() {
		byID[c.ID()] = c
	}
	out := make([]Collector, 0, len(protocol.AllChecks))
	for _, id := range protocol.AllChecks {
		if c, ok := byID[id]; ok {
			out = append(out, c)
			continue
		}
		id := id
		out = append(out, Func{CheckID: id, Ver: "0", Fn: func(context.Context, *Env) Result {
			return Unsupported(protocol.ReasonPlatform)
		}})
	}
	return out
}

func ptr[T any](v T) *T { return &v }

// daysSince returns whole days between t and now, never negative.
func daysSince(t time.Time, now time.Time) int {
	d := int(now.Sub(t).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}
