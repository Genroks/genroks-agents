//go:build windows

package install

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/Genroks/genroks-agents/internal/runner"
)

func allowlist() runner.Allowlist {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	return runner.Allowlist{"schtasks": {filepath.Join(sys, "schtasks.exe")}}
}

func register(ctx context.Context, o Options) error {
	content, err := render(taskXML, templateData{Binary: o.Paths.Binary, LogDir: o.Paths.LogDir})
	if err != nil {
		return err
	}
	// The task definition is written next to the agent's protected data and removed afterwards.
	xmlPath := filepath.Join(o.Paths.Dir, "task.xml")
	if err := os.WriteFile(xmlPath, utf16LE(strings.ReplaceAll(string(content), "\n", "\r\n")), 0o600); err != nil {
		return err
	}
	defer os.Remove(xmlPath)
	out, err := o.Run.Run(ctx, runner.Cmd{Name: "schtasks", Args: []string{"/Create", "/TN", taskName, "/XML", xmlPath, "/F"}})
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("schtasks /Create failed: %s", firstLine(append(out.Stdout, out.Stderr...)))
	}
	return nil
}

func unregister(ctx context.Context, o Options) error {
	_, _ = o.Run.Run(ctx, runner.Cmd{Name: "schtasks", Args: []string{"/Delete", "/TN", taskName, "/F"}})
	return nil
}

// replaceFile moves an existing (possibly running) program aside first,
// because Windows cannot overwrite a running executable.
func replaceFile(tmp, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		old := dst + ".old"
		_ = os.Remove(old)
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dst)
}

// removeProgram deletes the program, or schedules deletion at the next
// restart when it is still running (for example during uninstall).
func removeProgram(path string) error {
	for _, p := range []string{path + ".old", path} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			name, _ := windows.UTF16PtrFromString(p)
			if err := windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
				return err
			}
		}
	}
	_ = os.Remove(filepath.Dir(path)) // the folder, if it is empty now
	return nil
}
