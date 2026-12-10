// Package state holds everything the agent keeps on disk: configuration,
// the device key, run state and a small outbox of reports that could not be
// sent yet. The directory is readable only by root (Linux, macOS) or by
// SYSTEM and Administrators (Windows).
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

// Paths says where the agent keeps its files.
type Paths struct {
	Binary string // the installed program
	Dir    string // configuration, key, run state and outbox
	LogDir string
}

func (p Paths) ConfigFile() string { return filepath.Join(p.Dir, "config.json") }
func (p Paths) KeyFile() string    { return filepath.Join(p.Dir, "device.key") }
func (p Paths) StateFile() string  { return filepath.Join(p.Dir, "state.json") }
func (p Paths) OutboxDir() string  { return filepath.Join(p.Dir, "outbox") }
func (p Paths) LockFile() string   { return filepath.Join(p.Dir, "agent.lock") }

// Config is written once at enrollment.
type Config struct {
	ServerURL                string    `json:"server_url"`
	DeviceID                 string    `json:"device_id"`
	AllowInsecureHTTP        bool      `json:"allow_insecure_http,omitempty"`
	EnrolledAt               time.Time `json:"enrolled_at"`
	ScanIntervalSeconds      int       `json:"scan_interval_seconds"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
}

// Interval bounds enforced by the agent, whatever the server says.
const (
	MinScanInterval      = 6 * time.Hour
	MaxScanInterval      = 7 * 24 * time.Hour
	DefaultScanInterval  = 24 * time.Hour
	MinHeartbeatInterval = time.Hour
	MaxHeartbeatInterval = 24 * time.Hour
	DefaultHeartbeat     = 4 * time.Hour
)

// ScanInterval returns the bounded scan interval.
func (c Config) ScanInterval() time.Duration {
	return clamp(time.Duration(c.ScanIntervalSeconds)*time.Second, MinScanInterval, MaxScanInterval, DefaultScanInterval)
}

// HeartbeatInterval returns the bounded heartbeat interval.
func (c Config) HeartbeatInterval() time.Duration {
	return clamp(time.Duration(c.HeartbeatIntervalSeconds)*time.Second, MinHeartbeatInterval, MaxHeartbeatInterval, DefaultHeartbeat)
}

func clamp(d, lo, hi, def time.Duration) time.Duration {
	switch {
	case d <= 0:
		return def
	case d < lo:
		return lo
	case d > hi:
		return hi
	}
	return d
}

// State changes on every run.
type State struct {
	LastScanAt         *time.Time `json:"last_scan_at,omitempty"`
	LastScanID         string     `json:"last_scan_id,omitempty"`
	NextScanAt         *time.Time `json:"next_scan_at,omitempty"`
	LastContactAt      *time.Time `json:"last_contact_at,omitempty"`
	ClockOffsetSeconds int64      `json:"clock_offset_seconds,omitempty"`
	Revoked            bool       `json:"revoked,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	LastErrorAt        *time.Time `json:"last_error_at,omitempty"`
}

// ErrNotEnrolled means there is no configuration yet.
var ErrNotEnrolled = errors.New("this device is not enrolled")

// LoadConfig reads the configuration.
func LoadConfig(p Paths) (*Config, error) {
	data, err := os.ReadFile(p.ConfigFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.ServerURL == "" || c.DeviceID == "" {
		return nil, ErrNotEnrolled
	}
	return &c, nil
}

// SaveConfig writes the configuration.
func SaveConfig(p Paths, c *Config) error { return writeJSON(p.ConfigFile(), c) }

// LoadState reads the run state. A missing or damaged file is a fresh state.
func LoadState(p Paths) State {
	var s State
	if data, err := os.ReadFile(p.StateFile()); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	return s
}

// SaveState writes the run state.
func SaveState(p Paths, s State) error { return writeJSON(p.StateFile(), s) }

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, data)
}

// WriteFileAtomic replaces a file in one step, so a crash never leaves it half written.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !isWindows() {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// MaxOutbox is how many unsent reports the agent keeps. Older ones are dropped.
const MaxOutbox = 10

// Enqueue stores a report until it is sent.
func Enqueue(p Paths, r protocol.Report) error {
	if err := os.MkdirAll(p.OutboxDir(), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%010d-%s.json", r.Scan.CompletedAt.Unix(), r.ReportID)
	if err := WriteFileAtomic(filepath.Join(p.OutboxDir(), name), data); err != nil {
		return err
	}
	pending, err := Pending(p)
	if err != nil {
		return err
	}
	for len(pending) > MaxOutbox {
		_ = os.Remove(pending[0])
		pending = pending[1:]
	}
	return nil
}

// Pending lists outbox files, oldest first.
func Pending(p Paths) ([]string, error) {
	entries, err := os.ReadDir(p.OutboxDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, filepath.Join(p.OutboxDir(), e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// ErrLocked means another run of the agent is active.
var ErrLocked = errors.New("another genroks-agent run is active")
