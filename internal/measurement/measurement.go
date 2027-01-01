// Package measurement collects facts. Thresholds, retries and incidents belong to Pulsitor.
package measurement

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const BodyLimit = 65536
const Capability = "website_v1"

type Task struct {
	RunID          string    `json:"run_id"`
	Kind           string    `json:"kind"`
	URL            string    `json:"url"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	ExpiresAt      time.Time `json:"expires_at"`
	Method         string    `json:"method,omitempty"`
	AuthType       string    `json:"auth_type,omitempty"`
	Username       string    `json:"username,omitempty"`
	Password       string    `json:"password,omitempty"`
	CaptureBody    bool      `json:"capture_body,omitempty"`
	BodyLimit      int       `json:"body_limit,omitempty"`
}

type Result struct {
	RunID                string     `json:"run_id"`
	DurationMS           float64    `json:"duration_ms"`
	StatusCode           *int       `json:"status_code,omitempty"`
	Error                string     `json:"error,omitempty"`
	BodyBase64           *string    `json:"body_base64,omitempty"`
	BodyTruncated        bool       `json:"body_truncated"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at,omitempty"`
}

func (t Task) Validate() error {
	u, err := url.Parse(t.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || len(t.URL) > 8192 {
		return errors.New("invalid measurement URL")
	}
	if len(t.RunID) != 36 || t.TimeoutSeconds < 1 || t.TimeoutSeconds > 60 || t.ExpiresAt.IsZero() {
		return errors.New("invalid measurement limits")
	}
	if t.Kind == "tls" {
		return nil
	}
	if t.Kind != "http" || t.BodyLimit < 0 || t.BodyLimit > BodyLimit {
		return errors.New("invalid measurement kind or body limit")
	}
	switch t.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return errors.New("invalid HTTP method")
	}
	switch t.AuthType {
	case "none", "basic", "digest":
	default:
		return errors.New("invalid HTTP authentication")
	}
	return nil
}

// Batch is bounded by the protocol. Previously collected results survive a failed
// report, so retrying transport does not repeat a POST/DELETE against the target.
func Batch(ctx context.Context, tasks []Task, previous []Result) []Result {
	if len(tasks) > 4 {
		return nil
	}
	results := make([]Result, len(tasks))
	var wg sync.WaitGroup
	for i, task := range tasks {
		cached := false
		for _, result := range previous {
			if result.RunID == task.RunID {
				results[i] = result
				cached = true
				break
			}
		}
		if cached {
			continue
		}
		wg.Add(1)
		go func(i int, task Task) { defer wg.Done(); results[i] = Execute(ctx, task) }(i, task)
	}
	wg.Wait()
	return results
}

func Execute(parent context.Context, task Task) (result Result) {
	result.RunID = task.RunID
	start := time.Now()
	defer func() { result.DurationMS = float64(time.Since(start).Microseconds()) / 1000 }()
	if task.Validate() != nil {
		result.Error = "invalid_task"
		return
	}
	if !task.ExpiresAt.After(start) {
		result.Error = "expired"
		return
	}
	deadline := start.Add(time.Duration(task.TimeoutSeconds) * time.Second)
	if task.ExpiresAt.Before(deadline) {
		deadline = task.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	u, _ := url.Parse(task.URL)
	if task.Kind == "tls" {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		// This connection only reads certificate metadata. It sends no HTTP request
		// or credentials. Expired/self-signed certificates must still be measurable.
		dialer := tls.Dialer{Config: &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true}} // #nosec G402 -- metadata probe
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
		if err != nil {
			result.Error = errorCode(ctx, err, "tls_failed")
			return
		}
		defer conn.Close()
		certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
		if len(certs) == 0 {
			result.Error = "tls_failed"
			return
		}
		expiration := certs[0].NotAfter.UTC()
		result.CertificateExpiresAt = &expiration
		return
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // Measure the network of this agent, without an ambient proxy.
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("redirect limit")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("invalid redirect")
		}
		if req.URL.User != nil {
			return errors.New("credentials in redirect")
		}
		if !sameOrigin(req.URL, via[0].URL) {
			req.Header.Del("Authorization")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, task.Method, task.URL, nil)
	if err != nil {
		result.Error = "invalid_task"
		return
	}
	request.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Pulsitor/1.0; +https://www.pulsitor.com/)")
	if task.AuthType == "basic" {
		request.SetBasicAuth(task.Username, task.Password)
	}
	response, err := client.Do(request)
	if err == nil && task.AuthType == "digest" && response.StatusCode == http.StatusUnauthorized && sameOrigin(response.Request.URL, u) {
		auth, authErr := digestAuthorization(response.Header.Get("WWW-Authenticate"), response.Request.Method, response.Request.URL.RequestURI(), task.Username, task.Password)
		if authErr != nil {
			response.Body.Close()
			result.Error = "auth_unsupported"
			return
		}
		response.Body.Close()
		retry := response.Request.Clone(ctx)
		retry.Header.Set("Authorization", auth)
		response, err = client.Do(retry)
	}
	if err != nil {
		result.Error = errorCode(ctx, err, "connection_failed")
		return
	}
	defer response.Body.Close()
	status := response.StatusCode
	result.StatusCode = &status
	// Always consume the response under the task deadline, so response time has
	// the same full-transfer meaning as the cloud HTTP executor. Only the captured
	// prefix occupies memory or crosses the reporting connection.
	if task.CaptureBody {
		limit := int64(task.BodyLimit)
		body, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
		if readErr != nil {
			result.Error = errorCode(ctx, readErr, "body_read_failed")
			return
		}
		result.BodyTruncated = len(body) > int(limit)
		if result.BodyTruncated {
			body = body[:limit]
		}
		encoded := base64.StdEncoding.EncodeToString(body)
		result.BodyBase64 = &encoded
	}
	if _, readErr := io.Copy(io.Discard, response.Body); readErr != nil {
		result.Error = errorCode(ctx, readErr, "body_read_failed")
		result.BodyBase64 = nil
	}
	return
}

func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func errorCode(ctx context.Context, err error, fallback string) string {
	var netErr net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	return fallback
}
