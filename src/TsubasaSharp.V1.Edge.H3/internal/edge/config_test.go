package edge

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"tsubasa.example/v1/edge/h3/internal/fabric"
	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

func validTestConfig() Config {
	key, err := localtrust.NewKey()
	if err != nil {
		panic(err)
	}
	return Config{
		Listen:           "127.0.0.1:0",
		CertFile:         "cert.pem",
		KeyFile:          "key.pem",
		Origin:           "http://127.0.0.1:8080",
		IntrospectionURL: "http://127.0.0.1:8081/introspect",
		FabricAddress:    "127.0.0.1:9000",
		LocalTrustKey:    key,
	}
}

func TestConfigValidateAppliesDefaults(t *testing.T) {
	cfg := validTestConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	want := Config{
		Listen:               cfg.Listen,
		CertFile:             cfg.CertFile,
		KeyFile:              cfg.KeyFile,
		Origin:               cfg.Origin,
		IntrospectionURL:     cfg.IntrospectionURL,
		FabricAddress:        cfg.FabricAddress,
		LocalTrustKey:        cfg.LocalTrustKey,
		MaxConnections:       64,
		MaxProxyRequests:     128,
		MaxAuthRequests:      32,
		MaxLanes:             32,
		MaxIncomingStreams:   64,
		MaxDatagramPayload:   1200,
		MaxRequestBody:       1 << 20,
		IdleTimeout:          30 * time.Second,
		HandshakeIdleTimeout: 5 * time.Second,
		RevalidateInterval:   time.Second,
		Logger:               cfg.Logger,
	}
	if after := cfg; !reflect.DeepEqual(after, want) {
		t.Fatalf("defaults mismatch:\n got %+v\nwant %+v", after, want)
	}
	if cfg.Logger == nil {
		t.Fatal("Logger default was not applied")
	}
	again := cfg
	if err := again.Validate(); err != nil {
		t.Fatalf("second Validate: %v", err)
	}
	if !reflect.DeepEqual(again, cfg) {
		t.Fatal("Validate is not idempotent")
	}
}

func TestConfigValidateAcceptsIPv6AndWildcardListen(t *testing.T) {
	cfg := validTestConfig()
	cfg.Listen = ":0"
	cfg.Origin = "http://[::1]:8080/"
	cfg.IntrospectionURL = "http://[::1]:8081/introspect"
	cfg.FabricAddress = "[::1]:9000"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid IPv6/wildcard config: %v", err)
	}
}

func TestConfigValidateRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty listen", func(c *Config) { c.Listen = "" }},
		{"hostname listen", func(c *Config) { c.Listen = "localhost:4433" }},
		{"listen port out of range", func(c *Config) { c.Listen = "127.0.0.1:65536" }},
		{"listen negative port", func(c *Config) { c.Listen = "127.0.0.1:-1" }},
		{"listen missing port", func(c *Config) { c.Listen = "127.0.0.1" }},
		{"listen zone", func(c *Config) { c.Listen = "[fe80::1%lo]:4433" }},
		{"missing certificate", func(c *Config) { c.CertFile = "" }},
		{"missing key", func(c *Config) { c.KeyFile = "" }},
		{"https origin", func(c *Config) { c.Origin = "https://127.0.0.1:8080" }},
		{"origin hostname", func(c *Config) { c.Origin = "http://localhost:8080" }},
		{"origin non-loopback", func(c *Config) { c.Origin = "http://192.0.2.10:8080" }},
		{"origin base path", func(c *Config) { c.Origin = "http://127.0.0.1:8080/base" }},
		{"origin userinfo", func(c *Config) { c.Origin = "http://user@127.0.0.1:8080" }},
		{"origin query", func(c *Config) { c.Origin = "http://127.0.0.1:8080/?x=1" }},
		{"origin fragment", func(c *Config) { c.Origin = "http://127.0.0.1:8080/#frag" }},
		{"origin port zero", func(c *Config) { c.Origin = "http://127.0.0.1:0" }},
		{"introspection https", func(c *Config) { c.IntrospectionURL = "https://127.0.0.1:8081/introspect" }},
		{"introspection hostname", func(c *Config) { c.IntrospectionURL = "http://localhost:8081/introspect" }},
		{"introspection non-loopback", func(c *Config) { c.IntrospectionURL = "http://192.0.2.10:8081/introspect" }},
		{"introspection missing path", func(c *Config) { c.IntrospectionURL = "http://127.0.0.1:8081" }},
		{"introspection query", func(c *Config) { c.IntrospectionURL = "http://127.0.0.1:8081/introspect?x=1" }},
		{"fabric hostname", func(c *Config) { c.FabricAddress = "localhost:9000" }},
		{"fabric non-loopback", func(c *Config) { c.FabricAddress = "192.0.2.10:9000" }},
		{"fabric port zero", func(c *Config) { c.FabricAddress = "127.0.0.1:0" }},
		{"fabric missing port", func(c *Config) { c.FabricAddress = "127.0.0.1" }},
		{"missing local trust key", func(c *Config) { c.LocalTrustKey = nil }},
		{"short local trust key", func(c *Config) { c.LocalTrustKey = []byte{1, 2, 3} }},
		{"long local trust key", func(c *Config) { c.LocalTrustKey = bytes.Repeat([]byte{1}, localtrust.KeySize+1) }},
		{"all-zero local trust key", func(c *Config) { c.LocalTrustKey = make([]byte, localtrust.KeySize) }},
		{"max connections negative", func(c *Config) { c.MaxConnections = -1 }},
		{"max connections over cap", func(c *Config) { c.MaxConnections = maxAllowedConnections + 1 }},
		{"max proxy requests negative", func(c *Config) { c.MaxProxyRequests = -1 }},
		{"max proxy requests over cap", func(c *Config) { c.MaxProxyRequests = maxAllowedProxyRequests + 1 }},
		{"max auth requests negative", func(c *Config) { c.MaxAuthRequests = -1 }},
		{"max auth requests over cap", func(c *Config) { c.MaxAuthRequests = maxAllowedAuthRequests + 1 }},
		{"max lanes negative", func(c *Config) { c.MaxLanes = -1 }},
		{"max lanes over cap", func(c *Config) { c.MaxLanes = maxAllowedLanes + 1 }},
		{"max incoming streams negative", func(c *Config) { c.MaxIncomingStreams = -1 }},
		{"max incoming streams over cap", func(c *Config) { c.MaxIncomingStreams = maxAllowedIncomingStream + 1 }},
		{"max datagram payload negative", func(c *Config) { c.MaxDatagramPayload = -1 }},
		{"max datagram payload over cap", func(c *Config) { c.MaxDatagramPayload = fabric.MaxFramePayload + 1 }},
		{"max request body negative", func(c *Config) { c.MaxRequestBody = -1 }},
		{"max request body over cap", func(c *Config) { c.MaxRequestBody = maxAllowedRequestBody + 1 }},
		{"idle timeout too short", func(c *Config) { c.IdleTimeout = 500 * time.Millisecond }},
		{"idle timeout over cap", func(c *Config) { c.IdleTimeout = maxAllowedIdleTimeout + time.Second }},
		{"handshake timeout too short", func(c *Config) { c.HandshakeIdleTimeout = 500 * time.Millisecond }},
		{"handshake timeout over cap", func(c *Config) { c.HandshakeIdleTimeout = maxAllowedHandshake + time.Second }},
		{"revalidate interval negative", func(c *Config) { c.RevalidateInterval = -time.Millisecond }},
		{"revalidate interval too short", func(c *Config) { c.RevalidateInterval = minRevalidateInterval - time.Millisecond }},
		{"revalidate interval over cap", func(c *Config) { c.RevalidateInterval = maxRevalidateInterval + time.Millisecond }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted invalid config: %+v", cfg)
			}
		})
	}
}
