//go:build windows

package session

import (
	"context"
	"errors"

	"golang.org/x/sys/windows"

	"github.com/Genroks/genroks-agents/internal/runner"
)

// noConsoleSession is returned by WTSGetActiveConsoleSessionId when no session is attached.
const noConsoleSession = 0xFFFFFFFF

// Console returns the user of the active console session, or nil.
//
// As SYSTEM (the scheduled task) it asks Terminal Services for the console
// session's user. An elevated administrator running a manual scan cannot do
// that, so it falls back to the user running the command.
func Console(ctx context.Context, _ runner.Runner) (*User, error) {
	id := windows.WTSGetActiveConsoleSessionId()
	if id == noConsoleSession {
		return nil, nil
	}
	var tok windows.Token
	err := windows.WTSQueryUserToken(id, &tok)
	switch {
	case err == nil:
		defer tok.Close()
		return userFromToken(tok)
	case errors.Is(err, windows.ERROR_NO_TOKEN):
		return nil, nil // nobody signed in
	case errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD):
		return userFromToken(windows.GetCurrentProcessToken())
	default:
		return nil, err
	}
}

func userFromToken(tok windows.Token) (*User, error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := tu.User.Sid
	u := &User{UID: sid.String()}
	if name, _, _, err := sid.LookupAccount(""); err == nil {
		u.Name = name
	}
	return u, nil
}
