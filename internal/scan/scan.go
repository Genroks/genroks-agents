// Package scan runs the collectors and assembles a report.
package scan

import (
	"context"
	"time"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/id"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

// DefaultCollectorTimeout bounds each collector so one hung tool cannot stall a scan.
const DefaultCollectorTimeout = 30 * time.Second

// Options configure one scan.
type Options struct {
	DeviceID   string
	Agent      protocol.Agent
	Trigger    string
	Device     protocol.Device
	Collectors []collector.Collector
	Env        *collector.Env
	// CollectorTimeout defaults to DefaultCollectorTimeout.
	CollectorTimeout time.Duration
}

// Run executes the collectors one after another and returns the report. It
// never fails as a whole: a collector that errors, times out or panics
// yields an observation with a matching status, and the others still run.
func Run(ctx context.Context, o Options) protocol.Report {
	if o.CollectorTimeout <= 0 {
		o.CollectorTimeout = DefaultCollectorTimeout
	}
	if o.Env == nil {
		o.Env = &collector.Env{}
	}
	now := o.Env.Now
	if now == nil {
		now = time.Now
	}

	started := now().UTC().Truncate(time.Second)
	obs := make([]protocol.Observation, 0, len(o.Collectors))
	for _, c := range o.Collectors {
		obs = append(obs, runOne(ctx, c, o.Env, o.CollectorTimeout, now))
	}
	completed := now().UTC().Truncate(time.Second)

	return protocol.Report{
		SchemaVersion: protocol.SchemaVersion,
		ReportID:      id.NewUUID(),
		DeviceID:      o.DeviceID,
		Agent:         o.Agent,
		Device:        o.Device,
		Scan: protocol.Scan{
			ScanID:      id.NewUUID(),
			Trigger:     o.Trigger,
			StartedAt:   started,
			CompletedAt: completed,
		},
		Observations: obs,
	}
}

func runOne(ctx context.Context, c collector.Collector, env *collector.Env, timeout time.Duration, now func() time.Time) protocol.Observation {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	done := make(chan collector.Result, 1)
	go func() {
		defer func() {
			// Never forward panic text: it could contain local data.
			if recover() != nil {
				done <- collector.Failed(protocol.ReasonUnexpected)
			}
		}()
		done <- c.Collect(cctx, env)
	}()

	var res collector.Result
	select {
	case res = <-done:
	case <-cctx.Done():
		res = collector.TimedOut()
	}

	o := protocol.Observation{
		CheckID:          c.ID(),
		CollectorVersion: c.Version(),
		CollectedAt:      now().UTC().Truncate(time.Second),
		Status:           res.Status,
	}
	// Only a collected result carries a value, and never a reason, so an
	// unknown fact can never look like a known one.
	if res.Status == protocol.StatusCollected {
		o.Value = res.Value
	} else {
		o.Reason = res.Reason
	}
	return o
}
