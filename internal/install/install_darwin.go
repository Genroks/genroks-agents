//go:build darwin

package install

import (
	"context"
	"fmt"
	"os"

	"github.com/Genroks/genroks-agents/internal/runner"
)

const plistPath = "/Library/LaunchDaemons/" + launchdLabel + ".plist"

func allowlist() runner.Allowlist {
	return runner.Allowlist{
		"launchctl": {"/bin/launchctl"},
		"xattr":     {"/usr/bin/xattr"},
	}
}

func register(ctx context.Context, o Options) error {
	// A copy made from a browser download keeps the quarantine flag, which
	// would stop launchd from starting it. Best effort.
	_, _ = o.Run.Run(ctx, runner.Cmd{Name: "xattr", Args: []string{"-d", "com.apple.quarantine", o.Paths.Binary}})

	content, err := render(launchdPlist, templateData{Binary: o.Paths.Binary, LogDir: o.Paths.LogDir})
	if err != nil {
		return err
	}
	if err := os.WriteFile(plistPath, content, 0o644); err != nil {
		return err
	}
	// Replace a loaded older definition, then load the new one.
	_, _ = o.Run.Run(ctx, runner.Cmd{Name: "launchctl", Args: []string{"bootout", "system/" + launchdLabel}})
	out, err := o.Run.Run(ctx, runner.Cmd{Name: "launchctl", Args: []string{"bootstrap", "system", plistPath}})
	if err != nil {
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("launchctl bootstrap failed: %s", firstLine(out.Stderr))
	}
	return nil
}

func unregister(ctx context.Context, o Options) error {
	_, _ = o.Run.Run(ctx, runner.Cmd{Name: "launchctl", Args: []string{"bootout", "system/" + launchdLabel}})
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func replaceFile(tmp, dst string) error { return os.Rename(tmp, dst) }

func removeProgram(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
