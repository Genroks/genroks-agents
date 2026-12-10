//go:build linux

package session

import (
	"context"
	"errors"
	"strings"

	"github.com/Genroks/genroks-agents/internal/runner"
)

// Console returns the user with an active local graphical session, or nil.
func Console(ctx context.Context, r runner.Runner) (*User, error) {
	out, err := r.Run(ctx, runner.Cmd{Name: "loginctl", Args: []string{"list-sessions", "--no-legend", "--no-pager"}})
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, errors.New("loginctl list-sessions failed")
	}
	for _, id := range parseSessionIDs(out.Stdout) {
		o, err := r.Run(ctx, runner.Cmd{Name: "loginctl", Args: []string{
			"show-session", id, "--no-pager",
			"-p", "Name", "-p", "User", "-p", "Active", "-p", "Remote",
			"-p", "Type", "-p", "Class", "-p", "Desktop",
		}})
		if err != nil {
			return nil, err
		}
		if o.ExitCode != 0 {
			continue // the session ended between the two calls
		}
		p := parseProperties(o.Stdout)
		if !isActiveGraphical(p) {
			continue
		}
		u := &User{UID: p["User"], Name: p["Name"], Desktop: strings.ToLower(p["Desktop"])}
		pw, err := r.Run(ctx, runner.Cmd{Name: "getent", Args: []string{"passwd", u.UID}})
		if err != nil {
			return nil, err
		}
		if name, _, gid, home, ok := parsePasswd(string(pw.Stdout)); ok && pw.ExitCode == 0 {
			if u.Name == "" {
				u.Name = name
			}
			u.GID, u.Home = gid, home
		}
		return u, nil
	}
	return nil, nil
}
