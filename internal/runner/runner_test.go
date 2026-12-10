package runner

import (
	"context"
	"errors"
	"testing"
)

func TestRejectsToolsOutsideAllowlist(t *testing.T) {
	r := New(Allowlist{"echo": {"/bin/echo"}})
	_, err := r.Run(context.Background(), Cmd{Name: "rm", Args: []string{"-rf", "/"}})
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("want ErrNotAllowed, got %v", err)
	}
}

func TestReportsMissingTool(t *testing.T) {
	r := New(Allowlist{"ghost": {"/nonexistent/ghost", `C:\nonexistent\ghost.exe`}})
	_, err := r.Run(context.Background(), Cmd{Name: "ghost"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{limit: 4}
	if _, err := b.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("de")); !errors.Is(err, ErrOutputTooLarge) || !b.exceeded {
		t.Fatalf("want overflow, got %v", err)
	}
}
