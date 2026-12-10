//go:build darwin

package session

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/Genroks/genroks-agents/internal/runner"
)

// Console returns the user who owns the macOS console, or nil at the login window.
func Console(ctx context.Context, r runner.Runner) (*User, error) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("console owner unknown")
	}
	if st.Uid == 0 {
		return nil, nil // login window, nobody signed in
	}
	out, err := r.Run(ctx, runner.Cmd{Name: "stat", Args: []string{"-f", "%Su", "/dev/console"}})
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(string(out.Stdout))
	if out.ExitCode != 0 || name == "" || name == "root" || name == "loginwindow" {
		return nil, nil
	}
	return &User{
		UID:  strconv.FormatUint(uint64(st.Uid), 10),
		GID:  strconv.FormatUint(uint64(st.Gid), 10),
		Name: name,
	}, nil
}
