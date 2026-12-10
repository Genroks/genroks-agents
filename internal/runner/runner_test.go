package runner

import (
	"context"
	"errors"
	"testing"
)

func TestRejectsToolsOutsideAllowlist(t *testing.T) {
	r := New(Allowlist{"echo": {"/bin/echo"}})
	_, err := r.Run(context.Background(), "rm", "-rf", "/")
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("want ErrNotAllowed, got %v", err)
	}
}

func TestReportsMissingTool(t *testing.T) {
	r := New(Allowlist{"ghost": {"/nonexistent/ghost"}})
	_, err := r.Run(context.Background(), "ghost")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
