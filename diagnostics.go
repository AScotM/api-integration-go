package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Decode a single JSON value without rounding integer identifiers.
func decode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

// Reject ambiguous encoded separators and traversal before applying the path boundary.
func within(base, target *url.URL) bool {
	escaped := strings.ToLower(target.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%25") || strings.Contains(target.Path, "\\") {
		return false
	}
	for _, part := range strings.Split(target.Path, "/") {
		if part == ".." || part == "." {
			return false
		}
	}
	root := path.Clean(base.Path)
	actual := path.Clean(target.Path)
	return root == "/" || actual == root || strings.HasPrefix(actual, root+"/")
}

// Reports omit every query value, not just known credential names.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[invalid URL]"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
	}
	return u.String()
}

func transportError(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "request deadline exceeded"
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() {
		return "network timeout"
	}
	return "HTTP transport failed"
}

func retryable(err error) bool {
	var n net.Error
	return errors.As(err, &n) && n.Timeout()
}

func retryAfter(value string) (time.Duration, bool) {
	if n, err := strconv.ParseInt(value, 10, 32); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(value); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

func tlsName(state *tls.ConnectionState) string {
	if state == nil {
		return ""
	}
	return tls.VersionName(state.Version) + " / " + tls.CipherSuiteName(state.CipherSuite)
}

// Trace callbacks can execute concurrently. Record elapsed milestones rather
// than claiming that overlapping DNS and connection attempts are additive.
type requestTrace struct {
	mu    sync.Mutex
	start time.Time
	marks map[string]float64
}

func newTrace() *requestTrace {
	return &requestTrace{start: time.Now(), marks: make(map[string]float64)}
}
func (t *requestTrace) mark(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.marks[name] = float64(time.Since(t.start).Microseconds()) / 1000
}
func (t *requestTrace) snapshot() map[string]float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]float64, len(t.marks))
	for k, v := range t.marks {
		out[k] = v
	}
	return out
}
func (t *requestTrace) hooks() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { t.mark("dns_start") },
		DNSDone:           func(httptrace.DNSDoneInfo) { t.mark("dns_done") },
		ConnectStart:      func(string, string) { t.mark("connect_start") },
		ConnectDone:       func(string, string, error) { t.mark("connect_done") },
		TLSHandshakeStart: func() { t.mark("tls_start") },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { t.mark("tls_done") },
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				t.mark("connection_reused")
			} else {
				t.mark("connection_new")
			}
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { t.mark("request_written") },
		GotFirstResponseByte: func() { t.mark("first_byte") },
	}
}
func render(r result) string {
	var b strings.Builder
	accent, reset := "", ""
	if info, err := os.Stdout.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" {
		accent = "\x1b[38;5;110m"
		reset = "\x1b[0m"
	}
	fmt.Fprintf(&b, "%sAPI INTEGRATION / OBSERVATORY  2.0%s\n%s\n", accent, reset, strings.Repeat("─", 54))
	fmt.Fprintf(&b, "%s %q\nHTTP %d  success=%t\nLatency: %.2f ms  |  Bytes: %d  |  Attempts: %d\n", r.Method, r.URL, r.StatusCode, r.Success, r.Elapsed*1000, r.Bytes, r.Attempts)
	fmt.Fprintf(&b, "Protocol: %q\nTLS: %q\nSHA-256: %s\n", r.Protocol, r.TLS, r.SHA256)
	if r.Error != "" {
		fmt.Fprintf(&b, "Error: %q\n", r.Error)
	}
	return b.String()
}
