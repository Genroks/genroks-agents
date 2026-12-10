// Package protocol holds the Go types for the Genroks agent wire protocol.
//
// The JSON Schemas in protocol/v1 are the canonical definition. These types
// mirror them and are checked against the schemas in tests.
package protocol

import "time"

// SchemaVersion is the wire protocol major version.
const SchemaVersion = "1"

// Status is the outcome of a single collector run.
//
// Only StatusCollected carries a value. Every other status means "we do not
// know", and the backend must never treat it as a pass.
type Status string

const (
	StatusCollected        Status = "collected"
	StatusUnsupported      Status = "unsupported"
	StatusNotApplicable    Status = "not_applicable"
	StatusError            Status = "error"
	StatusTimeout          Status = "timeout"
	StatusPermissionDenied Status = "permission_denied"
)

// ErrorCategory is a coarse, non-sensitive reason for StatusError.
type ErrorCategory string

const (
	ErrToolMissing   ErrorCategory = "tool_missing"
	ErrCommandFailed ErrorCategory = "command_failed"
	ErrParseFailed   ErrorCategory = "parse_failed"
	ErrUnexpected    ErrorCategory = "unexpected"
)

// Check identifiers. They are stable wire values.
const (
	CheckDiskEncryption    = "disk_encryption"
	CheckScreenLock        = "screen_lock"
	CheckFirewall          = "firewall"
	CheckEndpointProtector = "endpoint_protection"
	CheckOSUpdates         = "os_updates"
)

// Scan trigger values.
const (
	TriggerInitial   = "initial"
	TriggerScheduled = "scheduled"
	TriggerManual    = "manual"
	TriggerRetry     = "retry"
)

// Scan context values. System checks run as root or SYSTEM. User checks run
// inside the signed-in user's session.
const (
	ContextSystem = "system"
	ContextUser   = "user"
)

// Report is one scan result sent to Genroks.
type Report struct {
	SchemaVersion string        `json:"schema_version"`
	ReportID      string        `json:"report_id"`
	DeviceID      string        `json:"device_id"`
	SentAt        time.Time     `json:"sent_at"`
	Agent         Agent         `json:"agent"`
	Device        Device        `json:"device"`
	Scan          Scan          `json:"scan"`
	Observations  []Observation `json:"observations"`
}

// Agent identifies the running agent build.
type Agent struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// Device holds identity and OS facts. It never contains user content.
type Device struct {
	Hostname      string `json:"hostname"`
	OS            OS     `json:"os"`
	SerialNumber  string `json:"serial_number,omitempty"`
	Model         string `json:"model,omitempty"`
	MachineIDHash string `json:"machine_id_hash,omitempty"`
}

// OS describes the operating system.
type OS struct {
	Family  string `json:"family"` // windows, macos, linux
	Name    string `json:"name"`
	Version string `json:"version"`
	Build   string `json:"build,omitempty"`
	Arch    string `json:"arch"` // amd64, arm64, other
}

// Scan describes one scan run.
type Scan struct {
	ScanID      string    `json:"scan_id"`
	Trigger     string    `json:"trigger"`
	Context     string    `json:"context"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// Observation is the result of one collector.
type Observation struct {
	CheckID          string        `json:"check_id"`
	CollectorVersion string        `json:"collector_version"`
	CollectedAt      time.Time     `json:"collected_at"`
	Status           Status        `json:"status"`
	ErrorCategory    ErrorCategory `json:"error_category,omitempty"`
	Value            any           `json:"value,omitempty"`
}

// DiskEncryptionValue is the value of the disk_encryption check.
type DiskEncryptionValue struct {
	Encrypted  bool     `json:"encrypted"`  // system volume
	Protection string   `json:"protection"` // on, off, suspended, partial, unknown
	Method     string   `json:"method,omitempty"`
	Volumes    []Volume `json:"volumes,omitempty"`
}

// Volume is one mounted volume.
type Volume struct {
	Mount     string `json:"mount"`
	Encrypted bool   `json:"encrypted"`
}

// ScreenLockValue is the value of the screen_lock check.
type ScreenLockValue struct {
	Enabled         bool  `json:"enabled"`
	TimeoutSeconds  *int  `json:"timeout_seconds"`
	PasswordRequire *bool `json:"password_required"`
	GraceSeconds    *int  `json:"grace_seconds"`
}

// FirewallValue is the value of the firewall check.
type FirewallValue struct {
	Enabled  bool              `json:"enabled"`
	Provider string            `json:"provider"`
	Profiles []FirewallProfile `json:"profiles,omitempty"`
}

// FirewallProfile is one firewall profile (for example Windows Domain).
type FirewallProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// EndpointProtectionValue is the value of the endpoint_protection check.
// An empty product list means nothing was detected, which is a valid result.
type EndpointProtectionValue struct {
	Products []ProtectionProduct `json:"products"`
}

// ProtectionProduct is one detected antivirus or EDR product.
type ProtectionProduct struct {
	Name               string `json:"name"`
	Vendor             string `json:"vendor,omitempty"`
	Kind               string `json:"kind"` // av, edr, both
	Running            *bool  `json:"running"`
	RealtimeProtection *bool  `json:"realtime_protection"`
	SignatureAgeDays   *int   `json:"signature_age_days"`
}

// OSUpdatesValue is the value of the os_updates check.
type OSUpdatesValue struct {
	AutoUpdatesEnabled     *bool      `json:"auto_updates_enabled"`
	PendingSecurityUpdates *int       `json:"pending_security_updates"`
	RebootPending          *bool      `json:"reboot_pending"`
	LastUpdateCheckAt      *time.Time `json:"last_update_check_at"`
}
