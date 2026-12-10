//go:build linux

package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Genroks/genroks-agents/internal/runner"
)

const (
	unitDir     = "/etc/systemd/system"
	serviceName = "genroks-agent.service"
	timerName   = "genroks-agent.timer"
)

func allowlist() runner.Allowlist {
	return runner.Allowlist{"systemctl": {"/usr/bin/systemctl", "/bin/systemctl"}}
}

func systemctl(ctx context.Context, o Options, args ...string) error {
	out, err := o.Run.Run(ctx, runner.Cmd{Name: "systemctl", Args: args})
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("systemctl %v failed: %s", args, firstLine(out.Stderr))
	}
	return nil
}

func register(ctx context.Context, o Options) error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this Linux system does not run systemd, which the agent needs for its schedule")
	}
	data := templateData{Binary: o.Paths.Binary, LogDir: o.Paths.LogDir}
	for name, tmpl := range map[string]string{serviceName: systemdService, timerName: systemdTimer} {
		content, err := render(tmpl, data)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(unitDir, name), content, 0o644); err != nil {
			return err
		}
	}
	if err := systemctl(ctx, o, "daemon-reload"); err != nil {
		return err
	}
	return systemctl(ctx, o, "enable", "--now", timerName)
}

func unregister(ctx context.Context, o Options) error {
	_ = systemctl(ctx, o, "disable", "--now", timerName)
	_ = systemctl(ctx, o, "stop", serviceName)
	for _, name := range []string{timerName, serviceName} {
		if err := os.Remove(filepath.Join(unitDir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return systemctl(ctx, o, "daemon-reload")
}

func replaceFile(tmp, dst string) error { return os.Rename(tmp, dst) }

func removeProgram(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
