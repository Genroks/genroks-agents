// Package privilege tells whether the agent runs with administrator rights.
package privilege

// IsAdmin is true for root on Linux and macOS, and for SYSTEM or an elevated
// administrator on Windows.
func IsAdmin() bool { return isAdmin() }
