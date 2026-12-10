package install

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Genroks/genroks-agents/internal/plist"
)

func TestTemplatesRender(t *testing.T) {
	d := templateData{Binary: "/usr/local/bin/genroks-agent", LogDir: "/Library/Logs/Genroks"}
	svc, err := render(systemdService, d)
	if err != nil || !strings.Contains(string(svc), "ExecStart=/usr/local/bin/genroks-agent run") {
		t.Fatalf("service: %v\n%s", err, svc)
	}
	p, err := render(launchdPlist, d)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := plist.Parse(p)
	if err != nil {
		t.Fatalf("launchd plist does not parse: %v", err)
	}
	if parsed.String("Label") != launchdLabel || parsed.Int("StartInterval") == nil || *parsed.Int("StartInterval") != 3600 {
		t.Fatalf("plist %v", parsed)
	}
	task, err := render(taskXML, templateData{Binary: `C:\Program Files\Genroks\Agent\genroks-agent.exe`})
	if err != nil || !strings.Contains(string(task), `<Command>"C:\Program Files\Genroks\Agent\genroks-agent.exe"</Command>`) {
		t.Fatalf("task: %v", err)
	}
}

func TestUTF16LE(t *testing.T) {
	b := utf16LE("<é>")
	if !bytes.Equal(b[:2], []byte{0xFF, 0xFE}) || len(b) != 2+3*2 {
		t.Fatalf("bytes %v", b)
	}
	codes := make([]uint16, 0, 3)
	for i := 2; i < len(b); i += 2 {
		codes = append(codes, uint16(b[i])|uint16(b[i+1])<<8)
	}
	if string(utf16.Decode(codes)) != "<é>" {
		t.Fatal("round trip")
	}
}

func TestCopyProgram(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "download", "genroks-agent")
	dst := filepath.Join(dir, "bin", "genroks-agent")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyProgram(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyProgram(src, dst); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "v2" {
		t.Fatalf("upgrade did not replace the program: %q", got)
	}
	if err := copyProgram(dst, dst); err != nil {
		t.Fatalf("installing from the installed copy must be a no-op: %v", err)
	}
}

func TestIsInside(t *testing.T) {
	sep := string(filepath.Separator)
	if !isInside(filepath.Join(sep+"a", "b", "logs"), filepath.Join(sep+"a", "b")) {
		t.Fatal("logs inside state dir")
	}
	if isInside(filepath.Join(sep+"Library", "Logs"), filepath.Join(sep+"Library", "Application Support")) {
		t.Fatal("separate directories")
	}
}
