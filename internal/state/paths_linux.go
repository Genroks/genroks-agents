//go:build linux

package state

func defaultPaths() Paths {
	return Paths{
		Binary: "/usr/local/bin/genroks-agent",
		Dir:    "/var/lib/genroks-agent",
		LogDir: "/var/lib/genroks-agent/logs",
	}
}
