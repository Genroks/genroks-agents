//go:build windows

package ui

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableColor turns on ANSI escape sequences for the console (Windows 10 and later). Bright cyan
// stays readable on the dark blue background of Windows PowerShell.
func enableColor(f interface{ Fd() uintptr }) (brand string, ok bool) {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return "", false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
		if err := windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
			return "", false
		}
	}
	return "\x1b[96m", true
}

// platformSymbols uses full Unicode in Windows Terminal and the glyphs every console font has
// elsewhere (Windows PowerShell in the classic console).
func platformSymbols() Symbols {
	if os.Getenv("WT_SESSION") != "" {
		return unicodeSymbols
	}
	return consoleSymbols
}
