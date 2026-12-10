// Package agent ties the pieces together: enrollment, the scheduled run
// (send waiting reports, scan when due, heartbeat when quiet) and removal.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/client"
	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/device"
	"github.com/Genroks/genroks-agents/internal/identity"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
	"github.com/Genroks/genroks-agents/internal/scan"
	"github.com/Genroks/genroks-agents/internal/state"
)

// MaxWaitForUser is how long a due scan may wait for someone to sign in, so
// that user-session settings such as the screen lock can be read.
const MaxWaitForUser = 12 * time.Hour

// maxJitter spreads scans of many devices over an hour.
const maxJitter = time.Hour

// Agent runs the agent's jobs. Fields are replaceable for tests.
type Agent struct {
	Paths      state.Paths
	Log        *slog.Logger
	Info       protocol.Agent
	Now        func() time.Time
	Device     func(ctx context.Context) protocol.Device
	Collectors func() []collector.Collector
	NewEnv     func() *collector.Env
	Jitter     func(max time.Duration) time.Duration
}

// New returns an Agent wired to the real machine.
func New(paths state.Paths, log *slog.Logger, info protocol.Agent) *Agent {
	return &Agent{
		Paths: paths,
		Log:   log,
		Info:  info,
		Now:   time.Now,
		Device: func(ctx context.Context) protocol.Device {
			return device.Collect(ctx, runner.New(collector.Allowlist()))
		},
		Collectors: collector.Platform,
		NewEnv:     collector.DefaultEnv,
		Jitter:     func(max time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(max))) },
	}
}

func (a *Agent) userAgent() string { return "genroks-agent/" + a.Info.Version }

var tokenPattern = regexp.MustCompile(`^gae_[A-Za-z0-9_-]{32,128}$`)

// Enroll registers this device with Genroks using a one-time token and
// stores the configuration and device key.
func (a *Agent) Enroll(ctx context.Context, serverURL, token string, allowHTTP bool) (*state.Config, error) {
	token = strings.TrimSpace(token)
	if !tokenPattern.MatchString(token) {
		return nil, errors.New("the enrollment token is not valid: copy the full token from Genroks, it starts with gae_")
	}
	u, err := client.ValidateServerURL(serverURL, allowHTTP)
	if err != nil {
		return nil, err
	}
	if err := state.EnsureDir(a.Paths); err != nil {
		return nil, fmt.Errorf("prepare %s: %w", a.Paths.Dir, err)
	}
	key, err := identity.Generate()
	if err != nil {
		return nil, err
	}
	keyPEM, err := key.PrivateKeyPEM()
	if err != nil {
		return nil, err
	}
	pub, err := key.PublicKeyPEM()
	if err != nil {
		return nil, err
	}
	c, err := client.New(client.Options{ServerURL: u.String(), AllowInsecureHTTP: allowHTTP, Key: key, UserAgent: a.userAgent(), Now: a.Now})
	if err != nil {
		return nil, err
	}
	resp, err := c.Enroll(ctx, protocol.EnrollRequest{
		SchemaVersion:   protocol.SchemaVersion,
		EnrollmentToken: token,
		PublicKey:       protocol.PublicKey{Algorithm: protocol.KeyAlgorithm, PEM: pub},
		Agent:           a.Info,
		Device:          a.Device(ctx),
	})
	if err != nil {
		return nil, explainEnrollError(err)
	}

	// Only store the key once Genroks accepted it.
	if err := state.WriteFileAtomic(a.Paths.KeyFile(), keyPEM); err != nil {
		return nil, fmt.Errorf("store device key: %w", err)
	}
	cfg := &state.Config{
		ServerURL:                u.String(),
		DeviceID:                 resp.DeviceID,
		AllowInsecureHTTP:        allowHTTP,
		EnrolledAt:               a.Now().UTC(),
		ScanIntervalSeconds:      resp.ScanIntervalSeconds,
		HeartbeatIntervalSeconds: resp.HeartbeatIntervalSeconds,
	}
	if err := state.SaveConfig(a.Paths, cfg); err != nil {
		return nil, err
	}
	// Reports queued for an earlier enrollment would be signed by the wrong key.
	_ = os.RemoveAll(a.Paths.OutboxDir())
	now := a.Now().UTC()
	st := state.State{ClockOffsetSeconds: int64(c.ClockOffset() / time.Second), LastContactAt: &now}
	if err := state.SaveState(a.Paths, st); err != nil {
		return nil, err
	}
	a.Log.Info("enrolled", "device_id", cfg.DeviceID, "server", cfg.ServerURL)
	return cfg, nil
}

func explainEnrollError(err error) error {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case protocol.ErrorTokenInvalid:
			return errors.New("Genroks did not accept the enrollment token: it is wrong, expired or already used. Create a new one in Genroks")
		case protocol.ErrorRateLimited:
			return errors.New("too many enrollment attempts, wait a few minutes and try again")
		case protocol.ErrorInvalidRequest:
			return fmt.Errorf("Genroks rejected the enrollment request: %s", apiErr.Message)
		}
	}
	return fmt.Errorf("could not reach Genroks to enroll: %w", err)
}

// RunOptions tune one scheduled run.
type RunOptions struct {
	// ForceScan scans now even if no scan is due.
	ForceScan bool
	// Trigger is recorded in the report (default "scheduled").
	Trigger string
}

// RunResult says what a run did.
type RunResult struct {
	Scanned   bool
	Report    *protocol.Report
	Sent      int
	Pending   int
	Revoked   bool
	Postponed bool
}

// Run does whatever is due: send waiting reports, scan, heartbeat. It is
// what the OS scheduler starts every hour. Network problems are not errors:
// reports wait in the outbox for the next run.
func (a *Agent) Run(ctx context.Context, opts RunOptions) (RunResult, error) {
	var res RunResult
	unlock, err := state.Lock(a.Paths)
	if errors.Is(err, state.ErrLocked) {
		a.Log.Info("another run is active, skipping")
		return res, nil
	}
	if err != nil {
		return res, err
	}
	defer unlock()

	cfg, err := state.LoadConfig(a.Paths)
	if errors.Is(err, state.ErrNotEnrolled) {
		a.Log.Warn("not enrolled, nothing to do")
		return res, nil
	}
	if err != nil {
		return res, err
	}
	st := state.LoadState(a.Paths)
	if st.Revoked {
		res.Revoked = true
		a.Log.Warn("this device was revoked in Genroks, the agent stays idle until it is enrolled again or removed")
		return res, nil
	}
	c, err := a.client(cfg, st)
	if err != nil {
		return res, err
	}
	defer func() {
		st.ClockOffsetSeconds = int64(c.ClockOffset() / time.Second)
		if err := state.SaveState(a.Paths, st); err != nil {
			a.Log.Error("save state", "error", err)
		}
	}()

	a.flush(ctx, c, &st, &res)

	now := a.Now()
	if !st.Revoked {
		if env, due, postponed := a.scanDue(ctx, now, st, opts); due {
			trigger := opts.Trigger
			if trigger == "" {
				trigger = protocol.TriggerScheduled
			}
			report := a.Scan(ctx, cfg.DeviceID, trigger, env)
			if err := state.Enqueue(a.Paths, report); err != nil {
				return res, fmt.Errorf("queue report: %w", err)
			}
			res.Scanned, res.Report = true, &report
			completed := report.Scan.CompletedAt
			next := now.Add(cfg.ScanInterval() + a.Jitter(maxJitter)).UTC()
			st.LastScanAt, st.LastScanID, st.NextScanAt = &completed, report.Scan.ScanID, &next
			a.flush(ctx, c, &st, &res)
		} else if postponed {
			res.Postponed = true
			a.Log.Info("scan due, waiting for someone to sign in so the screen lock can be read")
		}
	}

	if !st.Revoked && (st.LastContactAt == nil || now.Sub(*st.LastContactAt) >= cfg.HeartbeatInterval()) {
		a.heartbeat(ctx, c, &st)
	}
	res.Revoked = st.Revoked
	if pending, err := state.Pending(a.Paths); err == nil {
		res.Pending = len(pending)
	}
	return res, nil
}

// scanDue decides whether to scan now. A due scan waits (up to
// MaxWaitForUser) for a signed-in user, because user-session checks cannot
// be read at the login screen.
func (a *Agent) scanDue(ctx context.Context, now time.Time, st state.State, opts RunOptions) (env *collector.Env, due, postponed bool) {
	env = a.NewEnv()
	if opts.ForceScan || st.LastScanAt == nil || st.NextScanAt == nil {
		return env, true, false
	}
	if now.Before(*st.NextScanAt) {
		return nil, false, false
	}
	if now.Sub(*st.NextScanAt) >= MaxWaitForUser {
		return env, true, false
	}
	if u, err := env.Console(ctx); err != nil || u != nil {
		return env, true, false
	}
	return nil, false, true
}

// Scan runs every collector once and returns the report. Nothing is sent.
func (a *Agent) Scan(ctx context.Context, deviceID, trigger string, env *collector.Env) protocol.Report {
	if env == nil {
		env = a.NewEnv()
	}
	r := scan.Run(ctx, scan.Options{
		DeviceID:   deviceID,
		Agent:      a.Info,
		Trigger:    trigger,
		Device:     a.Device(ctx),
		Collectors: a.Collectors(),
		Env:        env,
	})
	counts := map[protocol.Status]int{}
	for _, o := range r.Observations {
		counts[o.Status]++
	}
	a.Log.Info("scan complete", "scan_id", r.Scan.ScanID, "collected", counts[protocol.StatusCollected], "unknown", len(r.Observations)-counts[protocol.StatusCollected])
	return r
}

// flush sends waiting reports, oldest first, and stops at the first network problem.
func (a *Agent) flush(ctx context.Context, c *client.Client, st *state.State, res *RunResult) {
	files, err := state.Pending(a.Paths)
	if err != nil {
		a.Log.Error("read outbox", "error", err)
		return
	}
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			_ = os.Remove(f)
			continue
		}
		resp, err := c.Report(ctx, body)
		switch {
		case err == nil:
			_ = os.Remove(f)
			res.Sent++
			now := a.Now().UTC()
			st.LastContactAt, st.LastError, st.LastErrorAt = &now, "", nil
			a.Log.Info("report sent", "report_id", resp.ReportID, "duplicate", resp.Duplicate)
		case client.IsRevoked(err):
			st.Revoked = true
			a.Log.Warn("Genroks revoked this device")
			return
		case client.IsRejected(err):
			// Sending the same report again can never succeed.
			_ = os.Remove(f)
			a.recordError(st, err)
			a.Log.Error("report rejected by Genroks and dropped", "error", err)
		default:
			a.recordError(st, err)
			a.Log.Warn("report not sent, will retry on the next run", "error", err)
			return
		}
	}
}

func (a *Agent) heartbeat(ctx context.Context, c *client.Client, st *state.State) {
	req := protocol.HeartbeatRequest{SchemaVersion: protocol.SchemaVersion, Agent: a.Info}
	if pending, err := state.Pending(a.Paths); err == nil {
		req.PendingReports = min(len(pending), 100)
	}
	if st.LastScanID != "" && st.LastScanAt != nil {
		req.LastScan = &protocol.ScanRef{ScanID: st.LastScanID, CompletedAt: *st.LastScanAt}
	}
	resp, err := c.Heartbeat(ctx, req)
	switch {
	case err == nil:
		now := a.Now().UTC()
		st.LastContactAt = &now
		if v := resp.LatestAgentVersion; v != "" && v != a.Info.Version {
			a.Log.Info("a newer agent version is available", "latest", v, "running", a.Info.Version)
		}
	case client.IsRevoked(err):
		st.Revoked = true
		a.Log.Warn("Genroks revoked this device")
	default:
		a.recordError(st, err)
		a.Log.Warn("heartbeat failed", "error", err)
	}
}

func (a *Agent) recordError(st *state.State, err error) {
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	now := a.Now().UTC()
	st.LastError, st.LastErrorAt = msg, &now
}

func (a *Agent) client(cfg *state.Config, st state.State) (*client.Client, error) {
	keyPEM, err := os.ReadFile(a.Paths.KeyFile())
	if err != nil {
		return nil, fmt.Errorf("read device key: %w", err)
	}
	key, err := identity.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	return client.New(client.Options{
		ServerURL:         cfg.ServerURL,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		DeviceID:          cfg.DeviceID,
		Key:               key,
		ClockOffset:       time.Duration(st.ClockOffsetSeconds) * time.Second,
		UserAgent:         a.userAgent(),
		Now:               a.Now,
	})
}

// Unenroll tells Genroks the agent is being removed. Best effort: removal
// goes ahead even when Genroks cannot be reached.
func (a *Agent) Unenroll(ctx context.Context) error {
	cfg, err := state.LoadConfig(a.Paths)
	if err != nil {
		return nil
	}
	c, err := a.client(cfg, state.LoadState(a.Paths))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Unenroll(ctx, protocol.UnenrollRequest{SchemaVersion: protocol.SchemaVersion, Reason: "uninstalled"})
}

// Status describes the agent on this device.
type Status struct {
	Config  *state.Config
	State   state.State
	Pending int
}

// Status reads the current configuration and state.
func (a *Agent) Status() (Status, error) {
	cfg, err := state.LoadConfig(a.Paths)
	if err != nil && !errors.Is(err, state.ErrNotEnrolled) {
		return Status{}, err
	}
	s := Status{Config: cfg, State: state.LoadState(a.Paths)}
	if pending, err := state.Pending(a.Paths); err == nil {
		s.Pending = len(pending)
	}
	return s, nil
}
