//go:build !windows

package state

import (
	"errors"
	"os"
	"syscall"
)

func isWindows() bool { return false }

// EnsureDir creates the state directory readable by root only, and tightens
// it if it already exists with wider permissions.
func EnsureDir(p Paths) error {
	for _, d := range []string{p.Dir, p.LogDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Lock takes an exclusive, non-blocking lock for one run. The OS releases it
// if the process dies.
func Lock(p Paths) (func(), error) {
	f, err := os.OpenFile(p.LockFile(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
