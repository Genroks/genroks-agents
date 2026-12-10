//go:build e2e

package agent

// End-to-end test against a running Genroks API, or the API's interop test
// (apps/api/src/endpoint-agent/agent-interop.spec.ts in genroks-v2), which starts one:
//
//	GENROKS_E2E_SERVER=http://127.0.0.1:8800 GENROKS_E2E_TOKEN=gae_... \
//	  go test -tags e2e -count=1 -run TestEndToEnd -v ./internal/agent
//
// It enrolls with the token, scans this machine, sends the report, resends it,
// sends a heartbeat and unenrolls. State lives in a temporary directory:
// nothing is installed and nothing on the machine is changed.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/state"
)

func TestEndToEnd(t *testing.T) {
	server, token := os.Getenv("GENROKS_E2E_SERVER"), os.Getenv("GENROKS_E2E_TOKEN")
	if server == "" || token == "" {
		t.Skip("set GENROKS_E2E_SERVER and GENROKS_E2E_TOKEN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	dir := t.TempDir()
	a := New(state.Paths{Dir: dir, LogDir: dir}, slog.New(slog.NewTextHandler(io.Discard, nil)), protocol.Agent{Version: "0.0.0-e2e"})
	cfg, err := a.Enroll(ctx, server, token, strings.HasPrefix(server, "http://"))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	t.Logf("enrolled as %s", cfg.DeviceID)

	res, err := a.Run(ctx, RunOptions{ForceScan: true, Trigger: protocol.TriggerManual})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !res.Scanned || res.Sent != 1 || res.Pending != 0 || res.Revoked {
		t.Fatalf("run = %+v, want one report scanned and sent", res)
	}
	for _, o := range res.Report.Observations {
		t.Logf("%-20s %s %s", o.CheckID, o.Status, o.Reason)
	}

	c, err := a.client(cfg, state.LoadState(a.Paths))
	if err != nil {
		t.Fatal(err)
	}
	// A retry sends the same bytes again: accepted once, then reported as a duplicate.
	body, err := json.Marshal(res.Report)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := c.Report(ctx, body); err != nil || !resp.Duplicate {
		t.Fatalf("resend = %+v, %v; want a duplicate", resp, err)
	}

	hb, err := c.Heartbeat(ctx, protocol.HeartbeatRequest{SchemaVersion: protocol.SchemaVersion, Agent: a.Info})
	if err != nil || hb.ServerTime.IsZero() {
		t.Fatalf("heartbeat = %+v, %v", hb, err)
	}

	if err := a.Unenroll(ctx); err != nil {
		t.Fatalf("unenroll: %v", err)
	}
	// Genroks no longer accepts this device, and the agent goes idle.
	res, err = a.Run(ctx, RunOptions{ForceScan: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Revoked {
		t.Fatalf("run after unenroll = %+v, want revoked", res)
	}
}
