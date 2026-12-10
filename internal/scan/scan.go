// Package scan runs the collectors and assembles a report.
package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/id"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

// DefaultCollectorTimeout bounds each collector so one hung tool cannot stall a scan.
const DefaultCollectorTimeout = 20 * time.Second

// Options configure one scan.
type Options struct {
	DeviceID         string
	AgentVersion     string
	AgentCommit      string
	Trigger          string
	Context          string
	Device           protocol.Device
	Collectors       []collector.Collector
	Env              collector.Env
	CollectorTimeout time.Duration
}

// Run executes every collector and returns the report. It never fails as a
// whole: a collector that errors, times out or panics yields an observation
// with a matching status, and the others still run.
func Run(ctx context.Context, o Options) protocol.Report {
	if o.CollectorTimeout <= 0 {
		o.CollectorTimeout = DefaultCollectorTimeout
	}
	now := o.Env.Now
	if now == nil {
		now = time.Now
	}

	started := now().UTC()
	obs := make([]protocol.Observation, 0, len(o.Collectors))
	for _, c := range o.Collectors {
		obs = append(obs, runOne(ctx, c, o.Env, o.CollectorTimeout, now))
	}
	completed := now().UTC()

	return protocol.Report{
		SchemaVersion: protocol.SchemaVersion,
		ReportID:      id.NewUUID(),
		DeviceID:      o.DeviceID,
		SentAt:        completed,
		Agent:         protocol.Agent{Version: o.AgentVersion, Commit: o.AgentCommit},
		Device:        o.Device,
		Scan: protocol.Scan{
			ScanID:      id.NewUUID(),
			Trigger:     o.Trigger,
			Context:     o.Context,
			StartedAt:   started,
			CompletedAt: completed,
		},
		Observations: obs,
	}
}

func runOne(ctx context.Context, c collector.Collector, env collector.Env, timeout time.Duration, now func() time.Time) protocol.Observation {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	done := make(chan collector.Result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				_ = fmt.Sprint(r) // never forward panic text: it could contain local data
				done <- collector.Result{Status: protocol.StatusError, ErrorCategory: protocol.ErrUnexpected}
			}
		}()
		done <- c.Collect(cctx, env)
	}()

	var res collector.Result
	select {
	case res = <-done:
	case <-cctx.Done():
		res = collector.Result{Status: protocol.StatusTimeout}
	}

	o := protocol.Observation{
		CheckID:          c.ID(),
		CollectorVersion: c.Version(),
		CollectedAt:      now().UTC(),
		Status:           res.Status,
		ErrorCategory:    res.ErrorCategory,
	}
	// Only a collected result carries a value, so unknown can never look like known.
	if res.Status == protocol.StatusCollected {
		o.Value = res.Value
	}
	return o
}
