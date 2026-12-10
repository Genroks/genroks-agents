//go:build windows

package runner

import (
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

// minimalEnv inherits the environment on Windows. The agent runs as SYSTEM
// from Task Scheduler, whose environment is fixed by the OS, and PowerShell
// needs its standard variables to load modules. Tools are always called by
// absolute path, so PATH cannot redirect them.
func minimalEnv() []string {
	return os.Environ()
}

func rootDir() string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\`
	}
	return dir
}

func configure(cmd *exec.Cmd, as *Credential) error {
	if as != nil {
		return ErrUnsupported
	}
	return nil
}

// checkSafe is a no-op on Windows: tools are taken from the system directory,
// which only administrators and the OS can modify.
func checkSafe(string) error { return nil }
