// Package introspect implements the sidecar side of bearer-token introspection.
// It forwards the opaque Authorization header over cleartext HTTP/2 on loopback
// to a controlled .NET endpoint and never parses or logs the bearer token.
package introspect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// ErrUnauthorized is returned for a rejected or expired credential. Every
// unauthorized outcome is intentionally indistinguishable to the edge caller.
var ErrUnauthorized = errors.New("bearer credential rejected")

const (
	maxResponseBytes = 16 << 10
	defaultTimeout   = 3 * time.Second
)

// Principal is the minimum verified identity returned by introspection.
type Principal struct {
	Subject string // authenticated device subject (sub)
	TokenID string // authenticated token record id (jti)
}

// ValidateURL accepts only an explicit http URL with a literal loopback host,
// no credentials, query or fragment, and a non-empty absolute path. It never
// resolves DNS.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid introspection URL")
	}
	if u.Scheme != "http" {
		return fmt.Errorf("introspection URL must use http on loopback")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("introspection URL must not contain credentials, query or fragment")
	}
	if u.Host == "" || u.Path == "" || u.Path[0] != '/' {
		return fmt.Errorf("introspection URL requires a host and absolute path")
	}
	for i := 0; i < len(u.Path); i++ {
		if u.Path[i] < 0x21 || u.Path[i] == 0x7f {
			return fmt.Errorf("introspection path contains control or whitespace characters")
		}
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("introspection host must be a loopback IP literal")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("introspection port out of range")
		}
	}
	return nil
}

// Client performs HTTP/2 (h2c) introspection requests against one fixed URL.
type Client struct {
	endpoint   string
	httpClient *http.Client
	transport  *http.Transport
	timeout    time.Duration
}

// NewClient validates endpoint and builds a dedicated h2c-only HTTP client.
// Proxies are disabled and redirects are never followed.
func NewClient(endpoint string, timeout time.Duration) (*Client, error) {
	if err := ValidateURL(endpoint); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                  nil,
		Protocols:              protocols,
		DialContext:            dialer.DialContext,
		MaxResponseHeaderBytes: 8 << 10,
		MaxConnsPerHost:        16,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	return &Client{
		endpoint:  endpoint,
		transport: transport,
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		timeout: timeout,
	}, nil
}

// CloseIdleConnections releases pooled h2c connections.
func (c *Client) CloseIdleConnections() { c.httpClient.CloseIdleConnections() }

type introspectionResponse struct {
	Active  bool   `json:"active"`
	Subject string `json:"sub"`
	TokenID string `json:"jti"`
}

func validateIdentity(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Authenticate forwards authorization (the complete opaque Authorization
// header value) to the introspection endpoint. Only HTTP 200 with active=true
// and valid sub/jti is an authenticated principal. HTTP 401/403 and an inactive
// record are ErrUnauthorized; transport, protocol, status and body failures are
// plain errors so the edge fails closed with 503. No error contains the header
// value or the response body.
func (c *Client) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	if authorization == "" {
		return Principal{}, ErrUnauthorized
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, nil)
	if err != nil {
		return Principal{}, fmt.Errorf("build introspection request")
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Principal{}, fmt.Errorf("introspection request failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {
			return Principal{}, fmt.Errorf("read introspection response")
		}
		if len(body) > maxResponseBytes {
			return Principal{}, fmt.Errorf("introspection response too large")
		}
		var r introspectionResponse
		if err := json.Unmarshal(body, &r); err != nil {
			return Principal{}, fmt.Errorf("decode introspection response")
		}
		if !r.Active {
			return Principal{}, ErrUnauthorized
		}
		if !validateIdentity(r.Subject) || !validateIdentity(r.TokenID) {
			return Principal{}, fmt.Errorf("introspection response missing verified identity")
		}
		return Principal{Subject: r.Subject, TokenID: r.TokenID}, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return Principal{}, ErrUnauthorized
	default:
		return Principal{}, fmt.Errorf("introspection returned status %d", resp.StatusCode)
	}
}
