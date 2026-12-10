// Package install puts the agent on a computer and removes it again: it
// copies the program to its standard location and registers it with the
// operating system's scheduler. It runs only when an administrator runs
// "genroks-agent install" or "genroks-agent uninstall".
//
// The management tools it calls (systemctl, launchctl, schtasks) have their
// own allowlist, separate from the read-only tools the collectors may use.
package install

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Genroks/genroks-agents/internal/runner"
	"github.com/Genroks/genroks-agents/internal/state"
)

// Options describe an installation.
type Options struct {
	Paths state.Paths
	// Source is the program file to install (normally the running executable).
	Source string
	Log    *slog.Logger
	Run    runner.Runner
}

// Defaults fills in the runner.
func (o *Options) defaults() {
	if o.Run == nil {
		o.Run = runner.New(allowlist())
	}
}

// Install copies the program and registers the hourly schedule.
func Install(ctx context.Context, o Options) error {
	o.defaults()
	if err := copyProgram(o.Source, o.Paths.Binary); err != nil {
		return fmt.Errorf("copy program to %s: %w", o.Paths.Binary, err)
	}
	return register(ctx, o)
}

// Uninstall removes the schedule, the program and all local data.
func Uninstall(ctx context.Context, o Options) error {
	o.defaults()
	if err := unregister(ctx, o); err != nil {
		return err
	}
	if err := os.RemoveAll(o.Paths.Dir); err != nil {
		return fmt.Errorf("remove %s: %w", o.Paths.Dir, err)
	}
	if o.Paths.LogDir != "" && !isInside(o.Paths.LogDir, o.Paths.Dir) {
		_ = os.RemoveAll(o.Paths.LogDir)
	}
	return removeProgram(o.Paths.Binary)
}

// copyProgram installs src at dst in one step. On Windows the running program
// cannot be overwritten, so an existing file is moved aside first.
func copyProgram(src, dst string) error {
	same, err := samePath(src, dst)
	if err != nil {
		return err
	}
	if same {
		return nil // reinstalling from the installed copy
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	return replaceFile(tmp, dst)
}

func samePath(a, b string) (bool, error) {
	ai, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false, nil
	}
	return os.SameFile(ai, bi), nil
}

func isInside(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
