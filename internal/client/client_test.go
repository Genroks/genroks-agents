package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/identity"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

// verifyingServer checks signatures exactly like the Genroks API should.
func verifyingServer(t *testing.T, key *identity.Key, serverNow func() time.Time, handler func(w http.ResponseWriter, body []byte)) *httptest.Server {
	pub, err := key.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get(protocol.HeaderTimestamp)
		sec, _ := strconv.ParseInt(ts, 10, 64)
		if d := serverNow().Unix() - sec; d > protocol.MaxClockSkewSeconds || d < -protocol.MaxClockSkewSeconds {
			w.WriteHeader(http.StatusUnauthorized)
			now := serverNow().UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "clock_skew", "message": "Clock skew."}, "server_time": now})
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/prefix")
		canonical := protocol.CanonicalString(r.Method, path, ts, r.Header.Get(protocol.HeaderNonce), r.Header.Get(protocol.HeaderDevice), protocol.BodyHash(body))
		if err := identity.Verify(pub, canonical, r.Header.Get(protocol.HeaderSignature)); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"Bad signature."}}`))
			return
		}
		handler(w, body)
	}))
}

func TestSignedReportIsVerifiedAndPrefixIsIgnored(t *testing.T) {
	key, _ := identity.Generate()
	srv := verifyingServer(t, key, time.Now, func(w http.ResponseWriter, body []byte) {
		_, _ = w.Write([]byte(`{"report_id":"6f1c2a9e-4b7d-4e0a-9c55-0d7a3f2b1e10","duplicate":false,"server_time":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	})
	defer srv.Close()

	c, err := New(Options{ServerURL: srv.URL + "/prefix/", AllowInsecureHTTP: true, DeviceID: "dev_1", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Report(context.Background(), []byte(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Duplicate || resp.ReportID == "" {
		t.Fatalf("unexpected response %+v", resp)
	}
}

func TestClockSkewIsCorrectedOnce(t *testing.T) {
	key, _ := identity.Generate()
	var calls atomic.Int32
	serverNow := func() time.Time { return time.Now().Add(2 * time.Hour) }
	srv := verifyingServer(t, key, serverNow, func(w http.ResponseWriter, body []byte) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"server_time":"` + serverNow().UTC().Format(time.RFC3339) + `"}`))
	})
	defer srv.Close()

	c, _ := New(Options{ServerURL: srv.URL + "/prefix", AllowInsecureHTTP: true, DeviceID: "dev_1", Key: key})
	if _, err := c.Heartbeat(context.Background(), protocol.HeartbeatRequest{SchemaVersion: "1"}); err != nil {
		t.Fatalf("heartbeat after clock correction: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d", calls.Load())
	}
	if off := c.ClockOffset(); off < 119*time.Minute || off > 121*time.Minute {
		t.Fatalf("offset = %v", off)
	}
}

func TestErrorsAreClassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"device_revoked","message":"This device was revoked.\u001b[31m"}}`))
	}))
	defer srv.Close()
	key, _ := identity.Generate()
	c, _ := New(Options{ServerURL: srv.URL, AllowInsecureHTTP: true, DeviceID: "dev_1", Key: key})
	_, err := c.Report(context.Background(), []byte(`{}`))
	if !IsRevoked(err) || IsRejected(err) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "\u001b") {
		t.Fatal("control characters from the server must be stripped")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/agent/v1/enroll", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(Options{ServerURL: srv.URL, AllowInsecureHTTP: true})
	if _, err := c.Enroll(context.Background(), protocol.EnrollRequest{}); err == nil {
		t.Fatal("a redirect must fail the request")
	}
}

func TestValidateServerURL(t *testing.T) {
	ok := []string{"https://api.genroks.com", "https://api.genroks.com/base/"}
	for _, s := range ok {
		if _, err := ValidateServerURL(s, false); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{"http://api.genroks.com", "ftp://x", "https://user:pw@x", "https://x?a=1", "not a url", ""}
	for _, s := range bad {
		if _, err := ValidateServerURL(s, false); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	if _, err := ValidateServerURL("http://192.168.1.10:8800", true); err != nil {
		t.Fatal("http is allowed when explicitly enabled")
	}
}
