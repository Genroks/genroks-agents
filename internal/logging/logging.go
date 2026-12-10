// Package logging sets up the agent log: a small file in the agent's log
// directory, rotated at 1 MB, plus stderr for interactive commands. Logs
// contain operational events only, never report values, keys or tokens.
package logging

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

const maxLogSize = 1 << 20

// Setup returns a logger and a function that closes the log file.
func Setup(dir string, toStderr, verbose bool) (*slog.Logger, func()) {
	var writers []io.Writer
	closer := func() {}
	if dir != "" {
		if f, err := openRotated(filepath.Join(dir, "agent.log")); err == nil {
			writers = append(writers, f)
			closer = func() { _ = f.Close() }
		}
	}
	if toStderr || len(writers) == 0 {
		writers = append(writers, os.Stderr)
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	h := slog.NewTextHandler(io.MultiWriter(writers...), &slog.HandlerOptions{Level: level})
	return slog.New(h), closer
}

func openRotated(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogSize {
		_ = os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

// Discard returns a logger that drops everything (tests).
func Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
