// Package client talks to the Genroks agent API. It only makes outbound
// HTTPS requests. The server can answer, but never send commands.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Genroks/genroks-agents/internal/identity"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

// maxResponse caps how much of a response the agent reads.
const maxResponse = 64 << 10

// Options configure a client.
type Options struct {
	ServerURL         string
	AllowInsecureHTTP bool // plain HTTP, for local testing against a development server only
	DeviceID          string
	Key               *identity.Key
	ClockOffset       time.Duration // server time minus device time, learned from earlier answers
	UserAgent         string
	Timeout           time.Duration
	// Now is the device clock. Tests replace it.
	Now func() time.Time
}

// Client is a Genroks agent API client.
type Client struct {
	base     *url.URL
	http     *http.Client
	deviceID string
	key      *identity.Key
	ua       string
	now      func() time.Time

	mu     sync.Mutex
	offset time.Duration
}

// APIError is an error answer from the server.
type APIError struct {
	Status     int
	Code       string
	Message    string
	ServerTime *time.Time
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("server answered %d", e.Status)
	}
	return fmt.Sprintf("server answered %d %s: %s", e.Status, e.Code, e.Message)
}

// IsRevoked reports whether Genroks revoked this device.
func IsRevoked(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == protocol.ErrorDeviceRevoked
}

// IsRejected reports whether the server rejected the request itself, so
// sending the same request again can never succeed.
func IsRejected(err error) bool {
	var e *APIError
	if !errors.As(err, &e) {
		return false
	}
	return e.Status == http.StatusBadRequest || e.Status == http.StatusRequestEntityTooLarge || e.Status == http.StatusUnprocessableEntity
}

// ValidateServerURL accepts https URLs, and http only when explicitly allowed.
func ValidateServerURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	case u.Scheme == "http":
		return nil, errors.New("the server URL must use https (use --allow-insecure-http only for a local test server)")
	default:
		return nil, fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the server URL must not contain credentials, a query or a fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

// New builds a client.
func New(o Options) (*Client, error) {
	base, err := ValidateServerURL(o.ServerURL, o.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	}
	return &Client{
		base: base,
		http: &http.Client{
			Transport: transport,
			Timeout:   o.Timeout,
			// Never follow redirects: a request goes to the configured server or nowhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		deviceID: o.DeviceID,
		key:      o.Key,
		ua:       o.UserAgent,
		now:      o.Now,
		offset:   o.ClockOffset,
	}, nil
}

// ClockOffset returns the last known server time minus device time.
func (c *Client) ClockOffset() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offset
}

func (c *Client) learnServerTime(t *time.Time) {
	if t == nil || t.IsZero() {
		return
	}
	d := t.Sub(c.now())
	if d > -30*time.Second && d < 30*time.Second {
		d = 0 // ignore normal network latency
	}
	c.mu.Lock()
	c.offset = d.Truncate(time.Second)
	c.mu.Unlock()
}

// Enroll registers the device. It is the only unsigned call.
func (c *Client) Enroll(ctx context.Context, req protocol.EnrollRequest) (*protocol.EnrollResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var resp protocol.EnrollResponse
	if err := c.do(ctx, protocol.PathEnroll, body, false, &resp); err != nil {
		return nil, err
	}
	c.learnServerTime(&resp.ServerTime)
	return &resp, nil
}

// Report sends one report. body is the exact JSON that is signed and sent.
func (c *Client) Report(ctx context.Context, body []byte) (*protocol.ReportResponse, error) {
	var resp protocol.ReportResponse
	if err := c.signed(ctx, protocol.PathReport, body, &resp); err != nil {
		return nil, err
	}
	c.learnServerTime(&resp.ServerTime)
	return &resp, nil
}

// Heartbeat sends a liveness message.
func (c *Client) Heartbeat(ctx context.Context, req protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var resp protocol.HeartbeatResponse
	if err := c.signed(ctx, protocol.PathHeartbeat, body, &resp); err != nil {
		return nil, err
	}
	c.learnServerTime(&resp.ServerTime)
	return &resp, nil
}

// Unenroll tells Genroks the agent is being removed.
func (c *Client) Unenroll(ctx context.Context, req protocol.UnenrollRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	var resp protocol.UnenrollResponse
	return c.signed(ctx, protocol.PathUnenroll, body, &resp)
}

// signed sends a signed request. When the server says the device clock is
// off, it adopts the server's time and retries once.
func (c *Client) signed(ctx context.Context, path string, body []byte, out any) error {
	if c.key == nil || c.deviceID == "" {
		return errors.New("client: not enrolled")
	}
	err := c.do(ctx, path, body, true, out)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Code == protocol.ErrorClockSkew && apiErr.ServerTime != nil {
		c.learnServerTime(apiErr.ServerTime)
		err = c.do(ctx, path, body, true, out)
	}
	return err
}

func (c *Client) do(ctx context.Context, path string, body []byte, sign bool, out any) error {
	u := *c.base
	u.Path = c.base.Path + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	ua := c.ua
	if ua == "" {
		ua = "genroks-agent"
	}
	req.Header.Set("User-Agent", fmt.Sprintf("%s (%s; %s)", ua, runtime.GOOS, runtime.GOARCH))

	if sign {
		ts := strconv.FormatInt(c.now().Add(c.ClockOffset()).Unix(), 10)
		nonce := identity.NewNonce()
		canonical := protocol.CanonicalString(http.MethodPost, path, ts, nonce, c.deviceID, protocol.BodyHash(body))
		sig, err := c.key.Sign(canonical)
		if err != nil {
			return err
		}
		req.Header.Set(protocol.HeaderDevice, c.deviceID)
		req.Header.Set(protocol.HeaderTimestamp, ts)
		req.Header.Set(protocol.HeaderNonce, nonce)
		req.Header.Set(protocol.HeaderSignature, sig)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return redactURLError(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{Status: resp.StatusCode}
		var e protocol.ErrorResponse
		if json.Unmarshal(data, &e) == nil {
			apiErr.Code = e.Error.Code
			apiErr.Message = sanitize(e.Error.Message)
			apiErr.ServerTime = e.ServerTime
		}
		return apiErr
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("unexpected answer from server: %w", err)
		}
	}
	return nil
}

var unsafeChars = regexp.MustCompile(`[^\p{L}\p{N} .,:;()'/_-]`)

// sanitize keeps server messages short and printable before they are logged.
func sanitize(s string) string {
	s = unsafeChars.ReplaceAllString(s, "")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// redactURLError keeps the operation and cause but drops the full URL.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s request failed: %w", ue.Op, ue.Err)
	}
	return err
}
