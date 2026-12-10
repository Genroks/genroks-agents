// Package session finds the person signed in at the device's screen.
//
// Some security settings (screen lock above all) belong to the signed-in
// user's session. The agent runs as root or SYSTEM and reads those settings
// for the console user directly, instead of running a second, unprivileged
// agent in the user's session. The user's name and id are used locally to
// find the settings and are never sent to Genroks.
package session

import (
	"bufio"
	"bytes"
	"strings"
)

// User is the person signed in at the physical console.
type User struct {
	// UID is the numeric user id on Unix, the SID on Windows.
	UID string
	// GID is the primary group id on Unix.
	GID string
	// Name is the local account name.
	Name string
	// Home is the home directory on Unix.
	Home string
	// Desktop is the lowercase desktop name reported by logind on Linux (for example "gnome", "ubuntu", "kde").
	Desktop string
}

// parseProperties parses "Key=Value" lines (loginctl show-session output).
func parseProperties(out []byte) map[string]string {
	props := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(out))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return props
}

// parseSessionIDs returns the first column of "loginctl list-sessions --no-legend".
func parseSessionIDs(out []byte) []string {
	var ids []string
	s := bufio.NewScanner(bytes.NewReader(out))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) > 0 {
			ids = append(ids, fields[0])
		}
	}
	return ids
}

// isActiveGraphical reports whether a logind session is a local, active,
// graphical user session (not a greeter, not SSH, not a text console).
func isActiveGraphical(p map[string]string) bool {
	if p["Active"] != "yes" || p["Remote"] == "yes" {
		return false
	}
	if c := p["Class"]; c != "" && c != "user" {
		return false
	}
	switch p["Type"] {
	case "x11", "wayland", "mir":
		return true
	}
	return false
}

// parsePasswd parses one "getent passwd" line into name, uid, gid and home.
func parsePasswd(line string) (name, uid, gid, home string, ok bool) {
	f := strings.Split(strings.TrimSpace(line), ":")
	if len(f) < 7 || f[0] == "" || f[2] == "" {
		return "", "", "", "", false
	}
	return f[0], f[2], f[3], f[5], true
}
