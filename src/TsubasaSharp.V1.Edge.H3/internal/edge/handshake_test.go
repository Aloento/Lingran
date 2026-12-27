package edge

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestRealQuicGoHandshakeNegotiatesRFC9297Settings(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)

	if got := c.conn.ConnectionState().TLS.NegotiatedProtocol; got != "h3" {
		t.Fatalf("ALPN = %q, want h3", got)
	}
	s := c.cc.Settings()
	if s == nil {
		t.Fatal("server settings unavailable after ReceivedSettings")
	}
	if !s.EnableDatagrams {
		t.Error("server did not advertise RFC 9297 SETTINGS_H3_DATAGRAM (0x33)")
	}
	if !s.EnableExtendedConnect {
		t.Error("server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (0x8)")
	}
	if len(s.Other) != 0 {
		t.Fatalf("server advertised non-standard settings: %v", s.Other)
	}
	state := c.conn.ConnectionState()
	if !state.SupportsDatagrams.Remote || !state.SupportsDatagrams.Local {
		t.Fatalf("QUIC datagram transport parameters not negotiated: %+v", state.SupportsDatagrams)
	}
	if state.Used0RTT {
		t.Fatal("client used 0-RTT")
	}
	if env.srv.quicConf.Allow0RTT {
		t.Fatal("server quic config permits 0-RTT")
	}
	if !env.srv.tlsConf.SessionTicketsDisabled {
		t.Fatal("server TLS config permits session tickets")
	}
	if len(env.srv.tlsConf.NextProtos) != 1 || env.srv.tlsConf.NextProtos[0] != "h3" {
		t.Fatalf("server ALPN list = %v, want [h3]", env.srv.tlsConf.NextProtos)
	}
	if len(env.srv.h3.AdditionalSettings) != 0 {
		t.Fatalf("server added draft or custom H3 settings: %v", env.srv.h3.AdditionalSettings)
	}
}

func TestHandshakeRejectsWrongALPN(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tlsConf := &tls.Config{RootCAs: env.pool, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13}
	qconf := &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 2 * time.Second}
	c, err := env.dialWithTLS(ctx, tlsConf, qconf, true, nil)
	if err == nil {
		c.close()
		t.Fatal("QUIC handshake succeeded with ALPN h2 only")
	}
}
