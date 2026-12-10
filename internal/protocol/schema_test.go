package protocol_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/scan"
)

const base = "https://github.com/Genroks/genroks-agents/protocol/v1/"

func compile(t *testing.T, ref string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []string{"report", "enroll", "heartbeat"} {
		path := filepath.Join("..", "..", "protocol", "v1", f+".schema.json")
		fh, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(fh)
		fh.Close()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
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

func validateJSON(t *testing.T, s *jsonschema.Schema, data []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

func TestExamplesMatchSchemas(t *testing.T) {
	cases := map[string]string{
		"report.linux.json":       "report.schema.json",
		"report.degraded.json":    "report.schema.json",
		"enroll.request.json":     "enroll.schema.json#/$defs/request",
		"enroll.response.json":    "enroll.schema.json#/$defs/response",
		"heartbeat.request.json":  "heartbeat.schema.json#/$defs/request",
		"heartbeat.response.json": "heartbeat.schema.json#/$defs/response",
	}
	for file, ref := range cases {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "protocol", "v1", "examples", file))
			if err != nil {
				t.Fatal(err)
			}
			if err := validateJSON(t, compile(t, ref), data); err != nil {
				t.Fatalf("example does not match schema: %v", err)
			}
		})
	}
}

// fake returns a fixed result so every status and value shape is exercised.
type fake struct {
	id  string
	res collector.Result
}

func (f fake) ID() string                                              { return f.id }
func (f fake) Version() string                                         { return "1" }
func (f fake) Collect(context.Context, collector.Env) collector.Result { return f.res }

func ptr[T any](v T) *T { return &v }

func TestGeneratedReportMatchesSchema(t *testing.T) {
	collectors := []collector.Collector{
		fake{protocol.CheckDiskEncryption, collector.Result{Status: protocol.StatusCollected, Value: protocol.DiskEncryptionValue{Encrypted: true, Protection: "on", Method: "luks", Volumes: []protocol.Volume{{Mount: "/", Encrypted: true}}}}},
		fake{protocol.CheckScreenLock, collector.Result{Status: protocol.StatusCollected, Value: protocol.ScreenLockValue{Enabled: true, TimeoutSeconds: ptr(300)}}},
		fake{protocol.CheckFirewall, collector.Result{Status: protocol.StatusCollected, Value: protocol.FirewallValue{Enabled: true, Provider: "ufw"}}},
		fake{protocol.CheckEndpointProtector, collector.Result{Status: protocol.StatusCollected, Value: protocol.EndpointProtectionValue{Products: []protocol.ProtectionProduct{{Name: "Example AV", Kind: "av", Running: ptr(true)}}}}},
		fake{protocol.CheckOSUpdates, collector.Result{Status: protocol.StatusCollected, Value: protocol.OSUpdatesValue{AutoUpdatesEnabled: ptr(true), PendingSecurityUpdates: ptr(2)}}},
	}
	rep := scan.Run(context.Background(), scan.Options{
		DeviceID: "unenrolled", AgentVersion: "0.0.0-test", Trigger: protocol.TriggerManual, Context: protocol.ContextSystem,
		Device:     protocol.Device{Hostname: "h", OS: protocol.OS{Family: "linux", Name: "Test", Version: "1", Arch: "amd64"}},
		Collectors: collectors,
		Env:        collector.Env{Now: time.Now},
	})
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(t, compile(t, "report.schema.json"), data); err != nil {
		t.Fatalf("generated report does not match schema: %v\n%s", err, data)
	}
}

func TestUnknownNeverCarriesValueAndErrorNamesCategory(t *testing.T) {
	collectors := []collector.Collector{
		fake{protocol.CheckDiskEncryption, collector.Result{Status: protocol.StatusUnsupported, Value: protocol.DiskEncryptionValue{Encrypted: true, Protection: "on"}}},
		fake{protocol.CheckFirewall, collector.Result{Status: protocol.StatusError, ErrorCategory: protocol.ErrToolMissing}},
		fake{protocol.CheckOSUpdates, collector.Result{Status: protocol.StatusPermissionDenied}},
	}
	rep := scan.Run(context.Background(), scan.Options{
		DeviceID: "unenrolled", AgentVersion: "0.0.0-test", Trigger: protocol.TriggerManual, Context: protocol.ContextSystem,
		Device:     protocol.Device{Hostname: "h", OS: protocol.OS{Family: "linux", Name: "Test", Version: "1", Arch: "amd64"}},
		Collectors: collectors,
		Env:        collector.Env{Now: time.Now},
	})
	for _, o := range rep.Observations {
		if o.Status != protocol.StatusCollected && o.Value != nil {
			t.Fatalf("%s: non-collected observation must not carry a value", o.CheckID)
		}
	}
	data, _ := json.Marshal(rep)
	if err := validateJSON(t, compile(t, "report.schema.json"), data); err != nil {
		t.Fatalf("degraded report does not match schema: %v", err)
	}
}

func TestSchemaRejectsInvalidReports(t *testing.T) {
	s := compile(t, "report.schema.json")
	good, err := os.ReadFile(filepath.Join("..", "..", "protocol", "v1", "examples", "report.linux.json"))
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
	obs := func(m map[string]any) map[string]any {
		return m["observations"].([]any)[0].(map[string]any)
	}
	bad := map[string][]byte{
		"collected without value": mutate(func(m map[string]any) { delete(obs(m), "value") }),
		"unsupported with value": mutate(func(m map[string]any) {
			o := m["observations"].([]any)[4].(map[string]any)
			o["value"] = map[string]any{"enabled": true}
		}),
		"error without category": mutate(func(m map[string]any) {
			o := obs(m)
			delete(o, "value")
			o["status"] = "error"
		}),
		"unknown field":        mutate(func(m map[string]any) { m["extra"] = 1 }),
		"unknown check id":     mutate(func(m map[string]any) { obs(m)["check_id"] = "browser_history" }),
		"value of wrong shape": mutate(func(m map[string]any) { obs(m)["value"] = map[string]any{"encrypted": "yes", "protection": "on"} }),
		"wrong schema version": mutate(func(m map[string]any) { m["schema_version"] = "2" }),
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if err := validateJSON(t, s, data); err == nil {
				t.Fatal("schema accepted an invalid report")
			}
		})
	}
}
