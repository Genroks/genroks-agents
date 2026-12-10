//go:build !windows

package privilege

import "os"

func isAdmin() bool { return os.Geteuid() == 0 }
