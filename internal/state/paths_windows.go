//go:build windows

package state

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

func defaultPaths() Paths {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		programFiles = `C:\Program Files`
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		programData = `C:\ProgramData`
	}
	dir := filepath.Join(programData, "Genroks", "Agent")
	return Paths{
		Binary: filepath.Join(programFiles, "Genroks", "Agent", "genroks-agent.exe"),
		Dir:    dir,
		LogDir: filepath.Join(dir, "logs"),
	}
}
