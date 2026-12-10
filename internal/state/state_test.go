package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

func testPaths(t *testing.T) Paths {
	dir := t.TempDir()
	return Paths{Dir: dir, LogDir: filepath.Join(dir, "logs")}
}

func TestConfigRoundTripAndBounds(t *testing.T) {
	p := testPaths(t)
	if _, err := LoadConfig(p); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("want ErrNotEnrolled, got %v", err)
	}
	c := &Config{ServerURL: "https://example.test", DeviceID: "dev_1", ScanIntervalSeconds: 60, HeartbeatIntervalSeconds: 10 * 86400}
	if err := SaveConfig(p, c); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScanInterval() != MinScanInterval || got.HeartbeatInterval() != MaxHeartbeatInterval {
		t.Fatalf("intervals not bounded: %v %v", got.ScanInterval(), got.HeartbeatInterval())
	}
	if (Config{}).ScanInterval() != DefaultScanInterval {
		t.Fatal("default scan interval")
	}
}

func TestOutboxKeepsNewestAndOrders(t *testing.T) {
	p := testPaths(t)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < MaxOutbox+3; i++ {
		r := protocol.Report{ReportID: "r" + string(rune('a'+i)), Scan: protocol.Scan{CompletedAt: base.Add(time.Duration(i) * time.Hour)}}
		if err := Enqueue(p, r); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := Pending(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != MaxOutbox {
		t.Fatalf("outbox has %d files", len(pending))
	}
	// The three oldest reports were dropped; the oldest kept one comes first.
	if filepath.Base(pending[0])[11:] != "rd.json" || filepath.Base(pending[len(pending)-1])[11:] != "rm.json" {
		t.Fatalf("unexpected order: %s ... %s", pending[0], pending[len(pending)-1])
	}
}

func TestLockIsExclusive(t *testing.T) {
	p := testPaths(t)
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	unlock()
	unlock2, err := Lock(p)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock2()
}

func TestLoadStateToleratesDamage(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.StateFile(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := LoadState(p); s.LastScanAt != nil {
		t.Fatal("a damaged state file must start fresh")
	}
}
