// Package ui prints what people read in a terminal: a calm layout with color and symbols when the
// output is a terminal that supports them, plain text everywhere else (pipes, logs, old consoles).
// It never prints anything the agent does not also send to Genroks.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Symbols used in the layout. Three sets: full Unicode, the glyphs every Windows console font has,
// and ASCII.
type Symbols struct {
	OK, Fail, Warn, Bullet, Dot, Mark string
	Spinner                           []string
}

var (
	unicodeSymbols = Symbols{OK: "✓", Fail: "✗", Warn: "!", Bullet: "•", Dot: "●", Mark: "◆", Spinner: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}}
	consoleSymbols = Symbols{OK: "√", Fail: "×", Warn: "!", Bullet: "•", Dot: "●", Mark: "■", Spinner: []string{"|", "/", "-", "\\"}}
	asciiSymbols   = Symbols{OK: "+", Fail: "x", Warn: "!", Bullet: "-", Dot: "*", Mark: "*", Spinner: []string{"|", "/", "-", "\\"}}
)

// Style says how output is decorated.
type Style struct {
	Color   bool
	Brand   string // escape sequence for the brand color
	Symbols Symbols
}

const (
	reset  = "\x1b[0m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
	red    = "\x1b[31m"
	green  = "\x1b[32m"
	yellow = "\x1b[33m"
)

// Printer writes the layout. Safe for one goroutine plus its own spinner.
type Printer struct {
	w     io.Writer
	style Style
	mu    sync.Mutex
}

// New returns a printer for w, decorated when w is a terminal that supports it.
func New(w io.Writer) *Printer {
	return &Printer{w: w, style: detect(w)}
}

// Plain returns a printer without color, with ASCII symbols (tests, logs).
func Plain(w io.Writer) *Printer {
	return &Printer{w: w, style: Style{Symbols: asciiSymbols}}
}

// Symbols returns the symbol set in use.
func (p *Printer) Symbols() Symbols { return p.style.Symbols }

func detect(w io.Writer) Style {
	f, ok := w.(*os.File)
	if !ok || !isTerminal(f) {
		return Style{Symbols: asciiSymbols}
	}
	symbols := platformSymbols()
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Style{Symbols: symbols}
	}
	brand, color := enableColor(f)
	return Style{Color: color, Brand: brand, Symbols: symbols}
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// unicodeLocale reports whether the locale allows Unicode output. An unset locale is treated as
// UTF-8, which is what macOS and current Linux terminals use.
func unicodeLocale() bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(name); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return true
}

func (p *Printer) paint(code, s string) string {
	if !p.style.Color || code == "" {
		return s
	}
	return code + s + reset
}

func (p *Printer) printf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.w, format, args...)
}

// Blank prints an empty line.
func (p *Printer) Blank() { p.printf("\n") }

// Banner prints the product line, with an optional version and a dimmed tagline.
func (p *Printer) Banner(version, tagline string) {
	title := p.paint(bold+p.style.Brand, p.style.Symbols.Mark+" Genroks Agent")
	if version != "" {
		title += "  " + p.paint(dim, version)
	}
	p.printf("\n  %s\n", title)
	if tagline != "" {
		p.printf("    %s\n", p.paint(dim, tagline))
	}
	p.printf("\n")
}

const labelWidth = 34

func pad(s string, width int) string {
	if n := utf8.RuneCountInString(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s + " "
}

func (p *Printer) mark(kind string) string {
	switch kind {
	case "ok":
		return p.paint(green, p.style.Symbols.OK)
	case "fail":
		return p.paint(red, p.style.Symbols.Fail)
	default:
		return p.paint(yellow, p.style.Symbols.Warn)
	}
}

func (p *Printer) step(kind, text, detail string) {
	if detail == "" {
		p.printf("  %s %s\n", p.mark(kind), text)
		return
	}
	p.printf("  %s %s%s\n", p.mark(kind), pad(text, labelWidth), p.paint(dim, detail))
}

// Done prints a completed step with an optional dimmed detail.
func (p *Printer) Done(text, detail string) { p.step("ok", text, detail) }

// Warn prints a step that needs attention.
func (p *Printer) Warn(text, detail string) { p.step("warn", text, detail) }

// Fail prints a failed step.
func (p *Printer) Fail(text, detail string) { p.step("fail", text, detail) }

// Section prints a bold section title.
func (p *Printer) Section(title string) { p.printf("  %s\n", p.paint(bold, title)) }

// Field prints an aligned label and value inside a section.
func (p *Printer) Field(label, value string) {
	p.printf("    %s%s\n", p.paint(dim, pad(label, 20)), value)
}

// Status prints a colored dot with a line of text (connection state).
func (p *Printer) Status(kind, text string) {
	color := green
	switch kind {
	case "fail":
		color = red
	case "warn":
		color = yellow
	}
	p.printf("  %s %s\n", p.paint(color, p.style.Symbols.Dot), p.paint(bold, text))
}

// Line prints indented text; Hint prints it dimmed.
func (p *Printer) Line(text string) { p.printf("  %s\n", text) }
func (p *Printer) Hint(text string) { p.printf("  %s\n", p.paint(dim, text)) }

// Command prints a labeled command to copy.
func (p *Printer) Command(label, command string) {
	p.printf("  %s%s\n", p.paint(dim, pad(label, 12)), command)
}

// Start shows text with a spinner while work runs (terminals only) and returns a function that
// replaces it with the final line. Without a terminal it prints nothing until the end.
func (p *Printer) Start(text string) (finish func(kind, text, detail string)) {
	if !p.style.Color {
		return func(kind, text, detail string) { p.step(kind, text, detail) }
	}
	stop := make(chan struct{})
	stopped := make(chan struct{})
	frames := p.style.Symbols.Spinner
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(90 * time.Millisecond)
		defer ticker.Stop()
		for i := 0; ; i++ {
			p.printf("\r\x1b[2K  %s %s", p.paint(p.style.Brand, frames[i%len(frames)]), text)
			select {
			case <-stop:
				p.printf("\r\x1b[2K")
				return
			case <-ticker.C:
			}
		}
	}()
	var once sync.Once
	return func(kind, text, detail string) {
		once.Do(func() {
			close(stop)
			<-stopped
		})
		p.step(kind, text, detail)
	}
}
