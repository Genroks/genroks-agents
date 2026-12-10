package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/identity"
	"github.com/Genroks/genroks-agents/internal/logging"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
	"github.com/Genroks/genroks-agents/internal/session"
	"github.com/Genroks/genroks-agents/internal/state"
)

// fakeGenroks is a minimal server that enrolls one device and verifies signatures.
type fakeGenroks struct {
	t       *testing.T
	mu      sync.Mutex
	pubKey  string
	reports []protocol.Report
	beats   int
	down    bool
	revoked bool
}

func (f *fakeGenroks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(r.Body)
	now := time.Now().UTC().Format(time.RFC3339)
	if r.URL.Path == protocol.PathEnroll {
		var req protocol.EnrollRequest
		_ = json.Unmarshal(body, &req)
		f.pubKey = req.PublicKey.PEM
		_, _ = w.Write([]byte(`{"device_id":"dev_test1","server_time":"` + now + `","scan_interval_seconds":86400,"heartbeat_interval_seconds":14400}`))
		return
	}
	canonical := protocol.CanonicalString(r.Method, r.URL.Path, r.Header.Get(protocol.HeaderTimestamp), r.Header.Get(protocol.HeaderNonce), r.Header.Get(protocol.HeaderDevice), protocol.BodyHash(body))
	if err := identity.Verify(f.pubKey, canonical, r.Header.Get(protocol.HeaderSignature)); err != nil {
		f.t.Errorf("bad signature on %s: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.revoked {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"device_revoked","message":"Revoked."}}`))
		return
	}
	switch r.URL.Path {
	case protocol.PathReport:
		var rep protocol.Report
		_ = json.Unmarshal(body, &rep)
		f.reports = append(f.reports, rep)
		_, _ = w.Write([]byte(`{"report_id":"` + rep.ReportID + `","duplicate":false,"server_time":"` + now + `"}`))
	case protocol.PathHeartbeat:
		f.beats++
		_, _ = w.Write([]byte(`{"server_time":"` + now + `","latest_agent_version":"0.0.0-test"}`))
	case protocol.PathUnenroll:
		_, _ = w.Write([]byte(`{"server_time":"` + now + `"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type fixture struct {
	agent  *Agent
	server *fakeGenroks
	url    string
	clock  time.Time
	user   *session.User
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	srv := &fakeGenroks{t: t}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	f := &fixture{server: srv, url: ts.URL, clock: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), user: &session.User{UID: "1000"}}
	a := &Agent{
		Paths: state.Paths{Dir: dir, LogDir: filepath.Join(dir, "logs")},
		Log:   logging.Discard(),
		Info:  protocol.Agent{Version: "0.0.0-test"},
		Now:   func() time.Time { return f.clock },
		Device: func(context.Context) protocol.Device {
			return protocol.Device{Hostname: "test", OS: protocol.OS{Family: "linux", Name: "Test", Version: "1", Arch: "amd64"}}
		},
		Collectors: func() []collector.Collector {
			return []collector.Collector{collector.Func{CheckID: protocol.CheckFirewall, Ver: "1", Fn: func(context.Context, *collector.Env) collector.Result {
				return collector.Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallUFW})
			}}}
		},
		NewEnv: func() *collector.Env {
			return &collector.Env{Now: func() time.Time { return f.clock }, LookupConsole: func(context.Context, runner.Runner) (*session.User, error) { return f.user, nil }}
		},
		Jitter: func(time.Duration) time.Duration { return 0 },
	}
	f.agent = a
	return f
}

const token = "gae_abcdefghijklmnopqrstuvwxyz0123456789AB"

func (f *fixture) enroll(t *testing.T) {
	t.Helper()
	if _, err := f.agent.Enroll(context.Background(), f.url, token, true); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollRejectsBadInputWithoutContactingServer(t *testing.T) {
	f := newFixture(t)
	if _, err := f.agent.Enroll(context.Background(), f.url, "not-a-token", true); err == nil {
		t.Fatal("bad token accepted")
	}
	if _, err := f.agent.Enroll(context.Background(), f.url, token, false); err == nil {
		t.Fatal("plain http accepted without the explicit flag")
	}
}

func TestFirstRunScansAndSends(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	res, err := f.agent.Run(context.Background(), RunOptions{Trigger: protocol.TriggerInitial})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Scanned || res.Sent != 1 || res.Pending != 0 {
		t.Fatalf("result %+v", res)
	}
	if len(f.server.reports) != 1 || f.server.reports[0].DeviceID != "dev_test1" || f.server.reports[0].Scan.Trigger != protocol.TriggerInitial {
		t.Fatalf("server got %+v", f.server.reports)
	}
	st := state.LoadState(f.agent.Paths)
	if st.NextScanAt == nil || !st.NextScanAt.Equal(f.clock.Add(24*time.Hour)) {
		t.Fatalf("next scan %v", st.NextScanAt)
	}

	// An hour later nothing is due: no scan and no heartbeat.
	f.clock = f.clock.Add(time.Hour)
	res, _ = f.agent.Run(context.Background(), RunOptions{})
	if res.Scanned || f.server.beats != 0 {
		t.Fatalf("nothing should be due: %+v beats=%d", res, f.server.beats)
	}

	// After the heartbeat interval the device says it is alive.
	f.clock = f.clock.Add(4 * time.Hour)
	_, _ = f.agent.Run(context.Background(), RunOptions{})
	if f.server.beats != 1 {
		t.Fatalf("beats = %d", f.server.beats)
	}
}

func TestOfflineReportsWaitInOutbox(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	f.server.down = true
	res, err := f.agent.Run(context.Background(), RunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Scanned || res.Sent != 0 || res.Pending != 1 {
		t.Fatalf("offline: %+v", res)
	}
	if st := state.LoadState(f.agent.Paths); st.LastError == "" {
		t.Fatal("the failure must be recorded")
	}
	f.server.down = false
	f.clock = f.clock.Add(time.Hour)
	res, _ = f.agent.Run(context.Background(), RunOptions{})
	if res.Scanned || res.Sent != 1 || res.Pending != 0 || len(f.server.reports) != 1 {
		t.Fatalf("back online: %+v", res)
	}
}

func TestDueScanWaitsForUserButNotForever(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	_, _ = f.agent.Run(context.Background(), RunOptions{})
	f.user = nil // nobody signed in

	f.clock = f.clock.Add(25 * time.Hour)
	res, _ := f.agent.Run(context.Background(), RunOptions{})
	if res.Scanned || !res.Postponed {
		t.Fatalf("should wait for a user: %+v", res)
	}
	f.clock = f.clock.Add(MaxWaitForUser)
	res, _ = f.agent.Run(context.Background(), RunOptions{})
	if !res.Scanned {
		t.Fatal("should scan after waiting long enough")
	}
}

func TestRevokedDeviceGoesIdle(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	f.server.revoked = true
	res, _ := f.agent.Run(context.Background(), RunOptions{})
	if !res.Revoked {
		t.Fatalf("result %+v", res)
	}
	f.server.revoked = false
	f.clock = f.clock.Add(48 * time.Hour)
	res, _ = f.agent.Run(context.Background(), RunOptions{ForceScan: true})
	if res.Scanned || !res.Revoked {
		t.Fatalf("a revoked agent must stay idle: %+v", res)
	}
}

func TestUnenrollAndStatus(t *testing.T) {
	f := newFixture(t)
	if s, err := f.agent.Status(); err != nil || s.Config != nil {
		t.Fatalf("status before enrollment: %+v %v", s, err)
	}
	f.enroll(t)
	if err := f.agent.Unenroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, _ := f.agent.Status()
	if s.Config == nil || s.Config.DeviceID != "dev_test1" || strconv.Itoa(s.Pending) != "0" {
		t.Fatalf("status %+v", s)
	}
}
