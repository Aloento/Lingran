// Package introspect implements the sidecar side of bearer-token introspection.
// Before sending an opaque Authorization header it authenticates the h2c
// endpoint with the per-launch local trust key, on the same pinned connection.
package introspect

import (
	"bytes"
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

	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

// ErrUnauthorized is returned for a rejected or expired credential. Every
// unauthorized outcome is intentionally indistinguishable to the edge caller.
var ErrUnauthorized = errors.New("bearer credential rejected")

const (
	maxResponseBytes = 16 << 10
	defaultTimeout   = 3 * time.Second
)

// Principal is the verified identity and its one-time fabric capability. The
// capability is a local secret: it must not be logged, persisted or returned
// outside the edge-to-fabric OPEN handshake.
type Principal struct {
	Subject    string
	TokenID    string
	Capability []byte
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

// Client performs mutually authenticated HTTP/2 (h2c) introspection requests
// against one fixed URL. Only one h2c connection is pooled so both requests of
// one preflight/authenticate exchange stay on the connection that owns the
// server challenge. Proxies and redirects are disabled.
type Client struct {
	endpoint   string
	path       string
	key        []byte
	httpClient *http.Client
	transport  *http.Transport
	timeout    time.Duration
	// gate serializes complete preflight/authenticate exchanges. The server
	// keeps one outstanding challenge per h2c connection, so concurrent calls
	// must not interleave their requests on the single pooled connection.
	gate chan struct{}
}

// NewClient validates endpoint/key and builds a dedicated h2c-only HTTP client.
func NewClient(endpoint string, timeout time.Duration, key []byte) (*Client, error) {
	if err := ValidateURL(endpoint); err != nil {
		return nil, err
	}
	if !localtrust.ValidKey(key) {
		return nil, fmt.Errorf("invalid local trust key")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid introspection URL")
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
		MaxConnsPerHost:        1,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	return &Client{
		endpoint:  endpoint,
		path:      u.Path,
		key:       append([]byte(nil), key...),
		transport: transport,
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		timeout: timeout,
		gate:    make(chan struct{}, 1),
	}, nil
}

// CloseIdleConnections releases pooled h2c connections.
func (c *Client) CloseIdleConnections() { c.httpClient.CloseIdleConnections() }

type introspectionResponse struct {
	Active           bool   `json:"active"`
	Subject          string `json:"sub"`
	TokenID          string `json:"jti"`
	FabricCapability string `json:"fabricCapability"`
}

type revalidationResponse struct {
	Active  bool   `json:"active"`
	Subject string `json:"sub"`
	TokenID string `json:"jti"`
}

// decodeResponse accepts exactly one JSON object with no unknown fields and no
// trailing value. It never includes the body in an error.
func decodeResponse(body []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return fmt.Errorf("decode introspection response")
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("decode introspection response")
	}
	return nil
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

func singleHeader(h http.Header, name string) (string, bool) {
	values := h.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return values[0], true
}

func (c *Client) newRequest(ctx context.Context) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, nil)
}

func requireH2(resp *http.Response) error {
	if resp.ProtoMajor != 2 {
		return fmt.Errorf("introspection response was not HTTP/2")
	}
	return nil
}

// preflight proves knowledge of the local key to the endpoint and verifies its
// proof in reply. It sends no bearer credential.
func (c *Client) preflight(ctx context.Context) (clientNonce, serverNonce []byte, err error) {
	clientNonce, err = localtrust.Random(localtrust.NonceSize)
	if err != nil {
		return nil, nil, err
	}
	req, err := c.newRequest(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("build introspection preflight")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set(localtrust.HeaderPhase, localtrust.PhaseChallenge)
	req.Header.Set(localtrust.HeaderNonce, localtrust.Encode(clientNonce))
	req.Header.Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectChallengeRequest(c.key, c.path, clientNonce)))
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("introspection preflight failed")
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16))
	if readErr != nil || resp.StatusCode != http.StatusOK || len(body) != 0 || requireH2(resp) != nil {
		return nil, nil, fmt.Errorf("introspection preflight rejected")
	}
	serverNonceText, ok := singleHeader(resp.Header, localtrust.HeaderServerNonce)
	if !ok {
		return nil, nil, fmt.Errorf("introspection preflight missing server nonce")
	}
	serverNonce, err = localtrust.DecodeExact(serverNonceText, localtrust.NonceSize)
	if err != nil {
		return nil, nil, fmt.Errorf("introspection preflight invalid server nonce")
	}
	proofText, ok := singleHeader(resp.Header, localtrust.HeaderProof)
	if !ok {
		return nil, nil, fmt.Errorf("introspection preflight missing proof")
	}
	proof, err := localtrust.DecodeExact(proofText, localtrust.ProofSize)
	if err != nil || !localtrust.Equal(proof, localtrust.IntrospectChallengeReply(c.key, c.path, clientNonce, serverNonce)) {
		return nil, nil, fmt.Errorf("introspection endpoint authentication failed")
	}
	return clientNonce, serverNonce, nil
}

// Authenticate first authenticates the loopback endpoint, then forwards the
// complete Authorization field value on the same h2c connection. Only status
// 200, a valid response proof, active=true, valid sub/jti and a valid one-time
// fabric capability are an authenticated principal. HTTP 401/403 and inactive
// are ErrUnauthorized; every other failure is a plain error for 503. No error
// contains the header value, capability or response body.
func (c *Client) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	return c.exchange(ctx, authorization, false)
}

// Revalidate performs the same locally authenticated h2c preflight and
// forwards the complete Authorization value, but uses the domain-separated
// revalidate phase. The endpoint must return active=true and the same
// sub/jti; its signed body has no fabric capability. A successful result has
// an empty Capability. HTTP 401/403 are ErrUnauthorized and every other
// failure is a plain error. Callers must fail closed on either.
func (c *Client) Revalidate(ctx context.Context, authorization string) (Principal, error) {
	if authorization == "" {
		return Principal{}, ErrUnauthorized
	}
	// Include queueing for the single introspection exchange in this deadline.
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.exchange(ctx, authorization, true)
}

func (c *Client) exchange(ctx context.Context, authorization string, revalidate bool) (Principal, error) {
	if authorization == "" {
		return Principal{}, ErrUnauthorized
	}
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return Principal{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	clientNonce, serverNonce, err := c.preflight(ctx)
	if err != nil {
		return Principal{}, err
	}
	authNonce, err := localtrust.Random(localtrust.NonceSize)
	if err != nil {
		return Principal{}, err
	}
	req, err := c.newRequest(ctx)
	if err != nil {
		return Principal{}, fmt.Errorf("build introspection request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", authorization)
	phase := localtrust.PhaseAuthenticate
	if revalidate {
		phase = localtrust.PhaseRevalidate
	}
	req.Header.Set(localtrust.HeaderPhase, phase)
	req.Header.Set(localtrust.HeaderNonce, localtrust.Encode(authNonce))
	req.Header.Set(localtrust.HeaderServerNonce, localtrust.Encode(serverNonce))
	if revalidate {
		req.Header.Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectRevalidateRequest(c.key, c.path, clientNonce, serverNonce, authNonce, authorization)))
	} else {
		req.Header.Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectAuthenticateRequest(c.key, c.path, clientNonce, serverNonce, authNonce, authorization)))
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Principal{}, fmt.Errorf("introspection request failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if err := requireH2(resp); err != nil {
		return Principal{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {
			return Principal{}, fmt.Errorf("read introspection response")
		}
		if len(body) > maxResponseBytes {
			return Principal{}, fmt.Errorf("introspection response too large")
		}
		proofText, ok := singleHeader(resp.Header, localtrust.HeaderProof)
		if !ok {
			return Principal{}, fmt.Errorf("introspection response missing proof")
		}
		proof, err := localtrust.DecodeExact(proofText, localtrust.ProofSize)
		var expectedProof []byte
		if revalidate {
			expectedProof = localtrust.IntrospectRevalidateResponse(c.key, c.path, clientNonce, serverNonce, authNonce, body)
		} else {
			expectedProof = localtrust.IntrospectResponse(c.key, c.path, clientNonce, serverNonce, authNonce, body)
		}
		if err != nil || !localtrust.Equal(proof, expectedProof) {
			return Principal{}, fmt.Errorf("introspection response authentication failed")
		}
		if revalidate {
			var r revalidationResponse
			if err := decodeResponse(body, &r); err != nil {
				return Principal{}, err
			}
			if !r.Active {
				return Principal{}, ErrUnauthorized
			}
			if !validateIdentity(r.Subject) || !validateIdentity(r.TokenID) {
				return Principal{}, fmt.Errorf("introspection response missing verified identity")
			}
			return Principal{Subject: r.Subject, TokenID: r.TokenID}, nil
		}
		var r introspectionResponse
		if err := decodeResponse(body, &r); err != nil {
			return Principal{}, err
		}
		if !r.Active {
			return Principal{}, ErrUnauthorized
		}
		if !validateIdentity(r.Subject) || !validateIdentity(r.TokenID) {
			return Principal{}, fmt.Errorf("introspection response missing verified identity")
		}
		capability, err := localtrust.DecodeExact(r.FabricCapability, localtrust.CapabilitySize)
		if err != nil {
			return Principal{}, fmt.Errorf("introspection response missing fabric capability")
		}
		return Principal{Subject: r.Subject, TokenID: r.TokenID, Capability: capability}, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return Principal{}, ErrUnauthorized
	default:
		return Principal{}, fmt.Errorf("introspection returned status %d", resp.StatusCode)
	}
}
