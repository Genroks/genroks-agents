//go:build darwin

package state

func defaultPaths() Paths {
	return Paths{
		Binary: "/usr/local/bin/genroks-agent",
		Dir:    "/Library/Application Support/Genroks/Agent",
		LogDir: "/Library/Logs/Genroks",
	}
}
