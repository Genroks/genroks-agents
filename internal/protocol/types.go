// Package protocol defines the Genroks agent wire protocol (version 1) in Go.
//
// The JSON Schemas in protocol/v1 are the canonical definition. The types in
// this package mirror them, and the tests validate every message the agent
// can produce against those schemas.
package protocol

import "time"

// SchemaVersion is the wire protocol major version sent in every message.
const SchemaVersion = "1"

// Status is the outcome of one collector run.
//
// Only StatusCollected carries a value. Every other status means the fact is
// unknown, and Genroks must never treat it as passed.
type Status string

const (
	StatusCollected        Status = "collected"
	StatusUnsupported      Status = "unsupported"       // cannot be determined on this platform or setup
	StatusUnavailable      Status = "unavailable"       // cannot be determined right now
	StatusNotApplicable    Status = "not_applicable"    // the concept does not exist on this device
	StatusPermissionDenied Status = "permission_denied" // the operating system refused access
	StatusTimeout          Status = "timeout"
	StatusError            Status = "error"
)

// Reason is a coarse, non-sensitive explanation for a status other than
// collected. It is never free text, because free text could contain local data.
type Reason string

const (
	ReasonPlatform      Reason = "platform"        // not implemented for this operating system
	ReasonConfiguration Reason = "configuration"   // this setup is not recognized
	ReasonNoUserSession Reason = "no_user_session" // a user setting, and nobody is signed in
	ReasonToolMissing   Reason = "tool_missing"
	ReasonCommandFailed Reason = "command_failed"
	ReasonParseFailed   Reason = "parse_failed"
	ReasonUnexpected    Reason = "unexpected"
)

// Check identifiers. They are stable wire values.
const (
	CheckDiskEncryption     = "disk_encryption"
	CheckScreenLock         = "screen_lock"
	CheckFirewall           = "firewall"
	CheckEndpointProtection = "endpoint_protection"
	CheckOSUpdates          = "os_updates"
)

// AllChecks lists every check in protocol v1, in report order.
var AllChecks = []string{
	CheckDiskEncryption,
	CheckScreenLock,
	CheckFirewall,
	CheckEndpointProtection,
	CheckOSUpdates,
}

// Scan triggers.
const (
	TriggerInitial   = "initial"
	TriggerScheduled = "scheduled"
	TriggerManual    = "manual"
)

// UnenrolledDeviceID is used for local scans that are never sent.
const UnenrolledDeviceID = "unenrolled"

// Agent identifies the running agent build.
type Agent struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// OS describes the operating system.
type OS struct {
	Family  string `json:"family"` // windows, macos, linux
	Name    string `json:"name"`
	Version string `json:"version"`
	Build   string `json:"build,omitempty"`
	Arch    string `json:"arch"` // amd64, arm64, other
}

// Device holds identity and OS facts. It never contains user content.
type Device struct {
	Hostname      string `json:"hostname"`
	OS            OS     `json:"os"`
	Manufacturer  string `json:"manufacturer,omitempty"`
	Model         string `json:"model,omitempty"`
	SerialNumber  string `json:"serial_number,omitempty"`
	MachineIDHash string `json:"machine_id_hash,omitempty"`
}

// Report is one scan result.
type Report struct {
	SchemaVersion string        `json:"schema_version"`
	ReportID      string        `json:"report_id"`
	DeviceID      string        `json:"device_id"`
	Agent         Agent         `json:"agent"`
	Device        Device        `json:"device"`
	Scan          Scan          `json:"scan"`
	Observations  []Observation `json:"observations"`
}

// Scan describes one scan run.
type Scan struct {
	ScanID      string    `json:"scan_id"`
	Trigger     string    `json:"trigger"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// Observation is the result of one collector.
type Observation struct {
	CheckID          string    `json:"check_id"`
	CollectorVersion string    `json:"collector_version"`
	CollectedAt      time.Time `json:"collected_at"`
	Status           Status    `json:"status"`
	Reason           Reason    `json:"reason,omitempty"`
	Value            any       `json:"value,omitempty"`
}

// ReportResponse acknowledges a report.
type ReportResponse struct {
	ReportID   string    `json:"report_id"`
	Duplicate  bool      `json:"duplicate"`
	ServerTime time.Time `json:"server_time"`
}

// DiskEncryptionValue is the value of the disk_encryption check.
type DiskEncryptionValue struct {
	Encrypted  bool     `json:"encrypted"`
	Protection string   `json:"protection"` // on, off, suspended, partial, unknown
	Method     string   `json:"method,omitempty"`
	Volumes    []Volume `json:"volumes,omitempty"`
}

// Volume is one checked data volume.
type Volume struct {
	Mount     string `json:"mount"`
	Encrypted bool   `json:"encrypted"`
}

// Screen lock mechanisms.
const (
	MechanismIdleLock         = "idle_lock"
	MechanismScreensaver      = "screensaver"
	MechanismInactivityPolicy = "inactivity_policy"
)

// ScreenLockValue is the value of the screen_lock check.
type ScreenLockValue struct {
	Enabled          bool    `json:"enabled"`
	Mechanism        *string `json:"mechanism"`
	TimeoutSeconds   *int    `json:"timeout_seconds"`
	PasswordRequired *bool   `json:"password_required"`
	GraceSeconds     *int    `json:"grace_seconds"`
}

// Firewall providers.
const (
	FirewallWindows = "windows_defender_firewall"
	FirewallMacOS   = "macos_application_firewall"
	FirewallUFW     = "ufw"
	FirewallD       = "firewalld"
	FirewallNFT     = "nftables"
	FirewallIPT     = "iptables"
	FirewallNone    = "none"
)

// FirewallValue is the value of the firewall check.
type FirewallValue struct {
	Enabled  bool              `json:"enabled"`
	Provider string            `json:"provider"`
	Profiles []FirewallProfile `json:"profiles,omitempty"`
}

// FirewallProfile is one Windows firewall profile (domain, private, public).
type FirewallProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// Protection product kinds.
const (
	KindAV   = "av"
	KindEDR  = "edr"
	KindBoth = "both"
)

// EndpointProtectionValue is the value of the endpoint_protection check.
type EndpointProtectionValue struct {
	Products []ProtectionProduct `json:"products"`
}

// ProtectionProduct is one detected antivirus or EDR product.
type ProtectionProduct struct {
	Name               string `json:"name"`
	Vendor             string `json:"vendor,omitempty"`
	Kind               string `json:"kind"`
	Builtin            bool   `json:"builtin"`
	Running            *bool  `json:"running"`
	RealtimeProtection *bool  `json:"realtime_protection"`
	SignaturesUpToDate *bool  `json:"signatures_up_to_date"`
	SignatureAgeDays   *int   `json:"signature_age_days"`
}

// OSUpdatesValue is the value of the os_updates check.
type OSUpdatesValue struct {
	AutoUpdatesEnabled     *bool      `json:"auto_updates_enabled"`
	PendingUpdates         *int       `json:"pending_updates"`
	PendingSecurityUpdates *int       `json:"pending_security_updates"`
	RebootPending          *bool      `json:"reboot_pending"`
	LastUpdateCheckAt      *time.Time `json:"last_update_check_at"`
	LastUpdateInstalledAt  *time.Time `json:"last_update_installed_at"`
}

// PublicKey is the device public key sent at enrollment.
type PublicKey struct {
	Algorithm string `json:"algorithm"`
	PEM       string `json:"pem"`
}

// KeyAlgorithm is the only device key algorithm in protocol v1.
const KeyAlgorithm = "ecdsa-p256-sha256"

// EnrollRequest registers a device.
type EnrollRequest struct {
	SchemaVersion   string    `json:"schema_version"`
	EnrollmentToken string    `json:"enrollment_token"`
	PublicKey       PublicKey `json:"public_key"`
	Agent           Agent     `json:"agent"`
	Device          Device    `json:"device"`
}

// EnrollResponse is returned after a successful enrollment.
type EnrollResponse struct {
	DeviceID                 string    `json:"device_id"`
	ServerTime               time.Time `json:"server_time"`
	ScanIntervalSeconds      int       `json:"scan_interval_seconds"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
}

// ScanRef points at a completed scan.
type ScanRef struct {
	ScanID      string    `json:"scan_id"`
	CompletedAt time.Time `json:"completed_at"`
}

// HeartbeatRequest is a liveness message.
type HeartbeatRequest struct {
	SchemaVersion  string   `json:"schema_version"`
	Agent          Agent    `json:"agent"`
	LastScan       *ScanRef `json:"last_scan,omitempty"`
	PendingReports int      `json:"pending_reports"`
}

// HeartbeatResponse answers a heartbeat.
type HeartbeatResponse struct {
	ServerTime         time.Time `json:"server_time"`
	LatestAgentVersion string    `json:"latest_agent_version,omitempty"`
}

// UnenrollRequest tells Genroks the agent was removed.
type UnenrollRequest struct {
	SchemaVersion string `json:"schema_version"`
	Reason        string `json:"reason"`
}

// UnenrollResponse answers an unenroll.
type UnenrollResponse struct {
	ServerTime time.Time `json:"server_time"`
}

// Error codes returned by the server.
const (
	ErrorInvalidRequest = "invalid_request"
	ErrorUnauthorized   = "unauthorized"
	ErrorClockSkew      = "clock_skew"
	ErrorDeviceRevoked  = "device_revoked"
	ErrorTokenInvalid   = "token_invalid"
	ErrorRateLimited    = "rate_limited"
	ErrorServer         = "server_error"
)

// ErrorResponse is the body of every error answer.
type ErrorResponse struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	ServerTime *time.Time `json:"server_time,omitempty"`
}
