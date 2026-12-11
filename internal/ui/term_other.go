//go:build !windows

package ui

// Terminals on macOS and Linux understand ANSI colors and Unicode in a UTF-8 locale.
func enableColor(_ interface{ Fd() uintptr }) (brand string, ok bool) {
	return "\x1b[38;5;33m", true
}

func platformSymbols() Symbols {
	if unicodeLocale() {
		return unicodeSymbols
	}
	return asciiSymbols
}
