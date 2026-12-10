package protocol_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/identity"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/scan"
)

const base = "https://github.com/Genroks/genroks-agents/protocol/v1/"

var schemaFiles = []string{"common", "report", "enroll", "heartbeat", "unenroll"}

func protocolDir(parts ...string) string {
	return filepath.Join(append([]string{"..", "..", "protocol", "v1"}, parts...)...)
}

func compile(t *testing.T, ref string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range schemaFiles {
		fh, err := os.Open(protocolDir(f + ".schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(fh)
		fh.Close()
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if err := c.AddResource(base+f+".schema.json", doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(base + ref)
	if err != nil {
		t.Fatalf("compile %s: %v", ref, err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, data []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

func TestExamplesMatchSchemas(t *testing.T) {
	cases := map[string]string{
		"report.request.linux.json":   "report.schema.json",
		"report.request.windows.json": "report.schema.json#/$defs/request",
		"report.response.json":        "report.schema.json#/$defs/response",
		"enroll.request.json":         "enroll.schema.json",
		"enroll.response.json":        "enroll.schema.json#/$defs/response",
		"heartbeat.request.json":      "heartbeat.schema.json",
		"heartbeat.response.json":     "heartbeat.schema.json#/$defs/response",
		"unenroll.request.json":       "unenroll.schema.json",
		"unenroll.response.json":      "unenroll.schema.json#/$defs/response",
		"error.response.json":         "common.schema.json#/$defs/errorResponse",
	}
	for file, ref := range cases {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(protocolDir("examples", file))
			if err != nil {
				t.Fatal(err)
			}
			if err := validate(t, compile(t, ref), data); err != nil {
				t.Fatalf("example does not match schema: %v", err)
			}
		})
	}
}

// Examples must also decode into the Go types without losing fields.
func TestExamplesRoundTripThroughGoTypes(t *testing.T) {
	data, err := os.ReadFile(protocolDir("examples", "report.request.linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r protocol.Report
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("Go types do not cover the example: %v", err)
	}
}

func TestSignatureVector(t *testing.T) {
	data, err := os.ReadFile(protocolDir("examples", "signature.vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if got := protocol.BodyHash([]byte(v["body"])); got != v["body_sha256"] {
		t.Fatalf("body hash = %s, want %s", got, v["body_sha256"])
	}
	canonical := protocol.CanonicalString(v["method"], v["path"], v["timestamp"], v["nonce"], v["device_id"], v["body_sha256"])
	if canonical != v["canonical"] {
		t.Fatalf("canonical string drifted:\n%q\nwant\n%q", canonical, v["canonical"])
	}
	if err := identity.Verify(v["public_key_pem"], canonical, v["signature"]); err != nil {
		t.Fatalf("vector signature does not verify: %v", err)
	}
}

type fake struct {
	id  string
	res collector.Result
}

func (f fake) ID() string      { return f.id }
func (f fake) Version() string { return "1" }
func (f fake) Collect(context.Context, *collector.Env) collector.Result {
	return f.res
}

func ptr[T any](v T) *T { return &v }

func runScan(cs ...collector.Collector) []byte {
	rep := scan.Run(context.Background(), scan.Options{
		DeviceID:   protocol.UnenrolledDeviceID,
		Agent:      protocol.Agent{Version: "0.0.0-test"},
		Trigger:    protocol.TriggerManual,
		Device:     protocol.Device{Hostname: "h", OS: protocol.OS{Family: "linux", Name: "Test", Version: "1", Arch: "amd64"}},
		Collectors: cs,
		Env:        &collector.Env{Now: time.Now},
	})
	data, _ := json.Marshal(rep)
	return data
}

func TestEveryValueShapeMatchesSchema(t *testing.T) {
	now := time.Now().UTC()
	data := runScan(
		fake{protocol.CheckDiskEncryption, collector.Collected(protocol.DiskEncryptionValue{Encrypted: true, Protection: "on", Method: "luks", Volumes: []protocol.Volume{{Mount: "/", Encrypted: true}}})},
		fake{protocol.CheckScreenLock, collector.Collected(protocol.ScreenLockValue{Enabled: true, Mechanism: ptr(protocol.MechanismIdleLock), TimeoutSeconds: ptr(300), PasswordRequired: ptr(true), GraceSeconds: ptr(0)})},
		fake{protocol.CheckFirewall, collector.Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallWindows, Profiles: []protocol.FirewallProfile{{Name: "domain", Enabled: true}}})},
		fake{protocol.CheckEndpointProtection, collector.Collected(protocol.EndpointProtectionValue{Products: []protocol.ProtectionProduct{{Name: "Example AV", Kind: protocol.KindAV, Running: ptr(true)}}})},
		fake{protocol.CheckOSUpdates, collector.Collected(protocol.OSUpdatesValue{AutoUpdatesEnabled: ptr(true), PendingUpdates: ptr(2), LastUpdateCheckAt: &now})},
	)
	if err := validate(t, compile(t, "report.schema.json"), data); err != nil {
		t.Fatalf("generated report does not match schema: %v\n%s", err, data)
	}
}

func TestZeroValuesMatchSchema(t *testing.T) {
	// Collectors must be able to report "nothing known" inside a collected value.
	data := runScan(
		fake{protocol.CheckScreenLock, collector.Collected(protocol.ScreenLockValue{})},
		fake{protocol.CheckEndpointProtection, collector.Collected(protocol.EndpointProtectionValue{Products: []protocol.ProtectionProduct{}})},
		fake{protocol.CheckOSUpdates, collector.Collected(protocol.OSUpdatesValue{})},
	)
	if err := validate(t, compile(t, "report.schema.json"), data); err != nil {
		t.Fatalf("zero values do not match schema: %v\n%s", err, data)
	}
}

func TestUnknownStatusesMatchSchemaAndCarryNoValue(t *testing.T) {
	data := runScan(
		fake{protocol.CheckDiskEncryption, collector.Result{Status: protocol.StatusUnsupported, Reason: protocol.ReasonPlatform, Value: protocol.DiskEncryptionValue{Encrypted: true}}},
		fake{protocol.CheckScreenLock, collector.Unavailable(protocol.ReasonNoUserSession)},
		fake{protocol.CheckFirewall, collector.Failed(protocol.ReasonToolMissing)},
		fake{protocol.CheckEndpointProtection, collector.Result{Status: protocol.StatusPermissionDenied}},
		fake{protocol.CheckOSUpdates, collector.Result{Status: protocol.StatusNotApplicable}},
	)
	var rep protocol.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	for _, o := range rep.Observations {
		if o.Value != nil {
			t.Fatalf("%s: a %s observation carried a value", o.CheckID, o.Status)
		}
	}
	if err := validate(t, compile(t, "report.schema.json"), data); err != nil {
		t.Fatalf("degraded report does not match schema: %v\n%s", err, data)
	}
}

func TestSchemaRejectsInvalidReports(t *testing.T) {
	s := compile(t, "report.schema.json")
	good, err := os.ReadFile(protocolDir("examples", "report.request.linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		fn(m)
		out, _ := json.Marshal(m)
		return out
	}
	obs := func(m map[string]any, i int) map[string]any {
		return m["observations"].([]any)[i].(map[string]any)
	}
	bad := map[string][]byte{
		"collected without value": mutate(func(m map[string]any) { delete(obs(m, 0), "value") }),
		"collected with reason":   mutate(func(m map[string]any) { obs(m, 0)["reason"] = "platform" }),
		"unknown with value": mutate(func(m map[string]any) {
			o := obs(m, 0)
			o["status"] = "unsupported"
		}),
		"error without reason": mutate(func(m map[string]any) {
			o := obs(m, 0)
			delete(o, "value")
			o["status"] = "error"
		}),
		"error with wrong reason": mutate(func(m map[string]any) {
			o := obs(m, 0)
			delete(o, "value")
			o["status"] = "error"
			o["reason"] = "no_user_session"
		}),
		"unavailable without reason": mutate(func(m map[string]any) {
			o := obs(m, 1)
			delete(o, "value")
			o["status"] = "unavailable"
		}),
		"unknown top-level field":     mutate(func(m map[string]any) { m["browser_history"] = []string{} }),
		"unknown device field":        mutate(func(m map[string]any) { m["device"].(map[string]any)["username"] = "someone" }),
		"unknown check id":            mutate(func(m map[string]any) { obs(m, 0)["check_id"] = "browser_history" }),
		"value of wrong shape":        mutate(func(m map[string]any) { obs(m, 0)["value"] = map[string]any{"encrypted": "yes", "protection": "on"} }),
		"extra field inside a value":  mutate(func(m map[string]any) { obs(m, 2)["value"].(map[string]any)["rules"] = []string{"allow 22"} }),
		"free text collector version": mutate(func(m map[string]any) { obs(m, 0)["collector_version"] = "see /home/user/notes" }),
		"wrong schema version":        mutate(func(m map[string]any) { m["schema_version"] = "2" }),
		"raw machine id": mutate(func(m map[string]any) {
			m["device"].(map[string]any)["machine_id_hash"] = "4c4c4544-0042-3510-8051-c3c04f4d3732"
		}),
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if err := validate(t, s, data); err == nil {
				t.Fatal("schema accepted an invalid report")
			}
		})
	}
}
