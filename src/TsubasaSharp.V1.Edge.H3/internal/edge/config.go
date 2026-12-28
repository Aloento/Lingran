package edge

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tsubasa.example/v1/edge/h3/internal/fabric"
	"tsubasa.example/v1/edge/h3/internal/introspect"
	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

const (
	defaultMaxConnections     = 64
	defaultMaxProxyRequests   = 128
	defaultMaxAuthRequests    = 32
	defaultMaxLanes           = 32
	defaultMaxDatagramBytes   = 1200
	defaultMaxRequestBody     = 1 << 20
	defaultIdleTimeout        = 30 * time.Second
	defaultHandshakeTimeout   = 5 * time.Second
	defaultMaxIncomingStream  = 64
	defaultRevalidateInterval = time.Second
	minRevalidateInterval     = 50 * time.Millisecond
	maxRevalidateInterval     = 5 * time.Minute
	maxAllowedConnections     = 1024
	maxAllowedProxyRequests   = 1024
	maxAllowedAuthRequests    = 512
	maxAllowedLanes           = 512
	maxAllowedIncomingStream  = 512
	maxAllowedRequestBody     = 64 << 20
	maxAllowedIdleTimeout     = 5 * time.Minute
	maxAllowedHandshake       = 30 * time.Second
)

// Config is the complete, static sidecar configuration. There is no runtime
// control API. Zero-valued numeric limits select the documented defaults;
// negative values are rejected. TLS secrets are read from the certificate and
// key files. The per-launch local trust key is supplied by the host process;
// bearer tokens, capabilities and nonces exist only in memory.
type Config struct {
	// Listen is the single UDP socket, e.g. "0.0.0.0:4433" or "127.0.0.1:4433".
	Listen string
	// CertFile and KeyFile hold the TLS 1.3 certificate chain and private key.
	CertFile string
	KeyFile  string
	// Origin is the controlled loopback HTTP origin for ordinary HTTP/3
	// reverse proxying, e.g. "http://127.0.0.1:8080".
	Origin string
	// IntrospectionURL is the controlled loopback h2c endpoint that validates
	// the opaque Authorization header, e.g. "http://127.0.0.1:8081/introspect".
	IntrospectionURL string
	// FabricAddress is the loopback TCP endpoint for authenticated lane frames.
	FabricAddress string
	// LocalTrustKey is the 32-byte random key shared with the local .NET
	// introspection endpoint and fabric listener. There is no default. The CLI
	// reads it from localtrust.EnvKey instead of argv. It is never logged.
	LocalTrustKey []byte

	MaxConnections       int
	MaxProxyRequests     int
	MaxAuthRequests      int
	MaxLanes             int
	MaxIncomingStreams   int
	MaxDatagramPayload   int
	MaxRequestBody       int64
	IdleTimeout          time.Duration
	HandshakeIdleTimeout time.Duration
	// RevalidateInterval bounds how often an open TS1 lane rechecks its
	// bearer against the signed loopback introspection endpoint. The first
	// check is one interval after a token group gains its first lane.
	RevalidateInterval time.Duration

	// Logger receives lifecycle and error events. It must never receive request
	// headers, bearer credentials or query strings.
	Logger *slog.Logger
}

func (c *Config) applyDefaults() {
	if c.MaxConnections == 0 {
		c.MaxConnections = defaultMaxConnections
	}
	if c.MaxProxyRequests == 0 {
		c.MaxProxyRequests = defaultMaxProxyRequests
	}
	if c.MaxAuthRequests == 0 {
		c.MaxAuthRequests = defaultMaxAuthRequests
	}
	if c.MaxLanes == 0 {
		c.MaxLanes = defaultMaxLanes
	}
	if c.MaxIncomingStreams == 0 {
		c.MaxIncomingStreams = defaultMaxIncomingStream
	}
	if c.MaxDatagramPayload == 0 {
		c.MaxDatagramPayload = defaultMaxDatagramBytes
	}
	if c.MaxRequestBody == 0 {
		c.MaxRequestBody = defaultMaxRequestBody
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	if c.HandshakeIdleTimeout == 0 {
		c.HandshakeIdleTimeout = defaultHandshakeTimeout
	}
	if c.RevalidateInterval == 0 {
		c.RevalidateInterval = defaultRevalidateInterval
	}
}

func validateIPLiteralHost(raw string, allowEmpty bool) error {
	if raw == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("host must be an IP literal")
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return fmt.Errorf("host %q must be an IP literal", raw)
	}
	if strings.Contains(raw, "%") {
		return fmt.Errorf("host zones are not allowed")
	}
	return nil
}

func parsePort(s string, allowZero bool) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 || (n == 0 && !allowZero) {
		return 0, fmt.Errorf("port out of range")
	}
	return n, nil
}

func validateListen(raw string) error {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("listen must be a UDP host:port: %w", err)
	}
	if err := validateIPLiteralHost(host, true); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := parsePort(port, true); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	return nil
}

func parseLoopbackOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("origin is not a valid URL")
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("origin must use http on loopback")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, fmt.Errorf("origin must not contain credentials, query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("origin must not contain a base path")
	}
	if u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("origin requires a loopback host")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("origin host must be a loopback IP literal")
	}
	if p := u.Port(); p != "" {
		if _, err := parsePort(p, false); err != nil {
			return nil, fmt.Errorf("origin: %w", err)
		}
	}
	return u, nil
}

func validateFabricAddress(raw string) error {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("fabric address must be host:port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("fabric host must be a loopback IP literal")
	}
	if _, err := parsePort(port, false); err != nil {
		return fmt.Errorf("fabric: %w", err)
	}
	return nil
}

func validateRange(name string, value, minValue, maxValue int) error {
	if value < minValue || value > maxValue {
		return fmt.Errorf("%s must be in %d..%d", name, minValue, maxValue)
	}
	return nil
}

// Validate applies zero-value defaults and checks every field. It performs no
// network or filesystem I/O.
func (c *Config) Validate() error {
	c.applyDefaults()
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if err := validateListen(c.Listen); err != nil {
		return err
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return fmt.Errorf("certificate and key files are required")
	}
	if !localtrust.ValidKey(c.LocalTrustKey) {
		return fmt.Errorf("local trust key must be 32 non-zero bytes")
	}
	if _, err := parseLoopbackOrigin(c.Origin); err != nil {
		return err
	}
	if err := introspect.ValidateURL(c.IntrospectionURL); err != nil {
		return err
	}
	if err := validateFabricAddress(c.FabricAddress); err != nil {
		return err
	}
	if err := validateRange("maxConnections", c.MaxConnections, 1, maxAllowedConnections); err != nil {
		return err
	}
	if err := validateRange("maxProxyRequests", c.MaxProxyRequests, 1, maxAllowedProxyRequests); err != nil {
		return err
	}
	if err := validateRange("maxAuthRequests", c.MaxAuthRequests, 1, maxAllowedAuthRequests); err != nil {
		return err
	}
	if err := validateRange("maxLanes", c.MaxLanes, 1, maxAllowedLanes); err != nil {
		return err
	}
	if err := validateRange("maxIncomingStreams", c.MaxIncomingStreams, 1, maxAllowedIncomingStream); err != nil {
		return err
	}
	if err := validateRange("maxDatagramPayload", c.MaxDatagramPayload, 1, fabric.MaxFramePayload); err != nil {
		return err
	}
	if c.MaxRequestBody < 1 || c.MaxRequestBody > maxAllowedRequestBody {
		return fmt.Errorf("maxRequestBody must be in 1..%d", maxAllowedRequestBody)
	}
	if c.IdleTimeout < time.Second || c.IdleTimeout > maxAllowedIdleTimeout {
		return fmt.Errorf("idleTimeout must be in 1s..%s", maxAllowedIdleTimeout)
	}
	if c.HandshakeIdleTimeout < time.Second || c.HandshakeIdleTimeout > maxAllowedHandshake {
		return fmt.Errorf("handshakeIdleTimeout must be in 1s..%s", maxAllowedHandshake)
	}
	if c.RevalidateInterval < minRevalidateInterval || c.RevalidateInterval > maxRevalidateInterval {
		return fmt.Errorf("revalidateInterval must be in %s..%s", minRevalidateInterval, maxRevalidateInterval)
	}
	return nil
}
