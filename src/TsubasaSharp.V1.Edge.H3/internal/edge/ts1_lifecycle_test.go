package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
)

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestTS1ClientStreamBytesFailLaneAndReleaseSlot(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)
	if _, err := rs.Write([]byte("x")); err != nil {
		t.Fatalf("write stream payload on TS1: %v", err)
	}
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err == nil {
		t.Fatalf("TS1 stream payload was accepted (clean body=%q)", body)
	}
	if isTimeoutError(err) {
		t.Fatalf("expected protocol reset after TS1 stream payload, got timeout: %v", err)
	}
	t.Logf("client read error after TS1 stream payload: %v", err)
	_ = resp.Body.Close()

	fr, ferr := lane.recv(3 * time.Second)
	if ferr != nil || fr.Type != fabric.FrameClose {
		t.Fatalf("expected fabric CLOSE after protocol violation: err=%v type=%d", ferr, fr.Type)
	}
	waitFor(t, 3*time.Second, "lane slot release after violation", func() bool {
		return len(env.srv.handler.laneSlot) == 0
	})
	rs2, resp2 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane2 := env.fabric.nextLane(t, 3*time.Second)
	if err := lane2.sendClose(); err != nil {
		t.Fatal(err)
	}
	body2, err := readTS1Body(t, rs2, resp2, 3*time.Second)
	if err != nil || len(body2) != 0 {
		t.Fatalf("lane after violation cleanup: body=%q err=%v", body2, err)
	}
	_ = resp2.Body.Close()
}

func TestTS1SkipsDatagramRejectedByQUICLayer(t *testing.T) {
	// A configured lane limit larger than the QUIC datagram payload size
	// forces http3.Stream.SendDatagram to return *quic.DatagramTooLargeError.
	// The fabric frame is valid for the lane, but that one datagram is
	// skipped as best-effort; the lane stays alive for the next payload.
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxDatagramPayload = fabric.MaxFramePayload })
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)
	if lane.open.MaxDatagramPayload != fabric.MaxFramePayload {
		t.Fatalf("OPEN maxDatagramPayload=%d, want %d", lane.open.MaxDatagramPayload, fabric.MaxFramePayload)
	}
	if err := lane.send(pattern(fabric.MaxFramePayload, 16)); err != nil {
		t.Fatalf("fabric send max-size frame: %v", err)
	}
	sentinel := pattern(1000, 17)
	if err := lane.send(sentinel); err != nil {
		t.Fatalf("fabric send sentinel: %v", err)
	}
	dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
	got, err := rs.ReceiveDatagram(dctx)
	dcancel()
	if err != nil {
		t.Fatalf("ReceiveDatagram after QUIC-too-large datagram: %v", err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("oversize fabric payload was not skipped: got %d bytes, want sentinel %d", len(got), len(sentinel))
	}
	if err := lane.sendClose(); err != nil {
		t.Fatal(err)
	}
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err != nil || len(body) != 0 {
		t.Fatalf("lane after skipped datagram: body=%q err=%v", body, err)
	}
	_ = resp.Body.Close()
}

func TestTS1FabricFrameAboveLaneLimitFailsLane(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)
	if err := lane.send(pattern(1201, 21)); err != nil {
		t.Fatal(err)
	}
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err == nil {
		t.Fatalf("fabric DATA frame above lane limit was accepted (clean body=%q)", body)
	}
	if isTimeoutError(err) {
		t.Fatalf("expected lane reset after oversized fabric frame, got timeout: %v", err)
	}
	t.Logf("client read error after oversized fabric frame: %v", err)
	_ = resp.Body.Close()
	// The server rejects the oversized frame before reading its body, then
	// closes the lane. With unread bytes queued, TCP may deliver a reset
	// instead of the best-effort CLOSE frame, so either end-of-lane signal
	// is acceptable here; a DATA or CLOSE frame alone would not be.
	_, ferr := lane.recv(3 * time.Second)
	if ferr == nil {
		// A CLOSE frame is fine; the next read must then hit EOF/reset.
		if _, next := lane.recv(3 * time.Second); next == nil {
			t.Fatalf("fabric connection stayed open after oversized frame")
		}
	}
	waitFor(t, 3*time.Second, "lane slot release after oversized frame", func() bool {
		return len(env.srv.handler.laneSlot) == 0
	})
	rs2, resp2 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane2 := env.fabric.nextLane(t, 3*time.Second)
	if err := lane2.sendClose(); err != nil {
		t.Fatal(err)
	}
	body2, err := readTS1Body(t, rs2, resp2, 3*time.Second)
	if err != nil || len(body2) != 0 {
		t.Fatalf("lane after oversized frame cleanup: body=%q err=%v", body2, err)
	}
	_ = resp2.Body.Close()
}

func TestTS1LaneSlotLimitReturnsUniform503(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxLanes = 1 })
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rs1, resp1 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane1 := env.fabric.nextLane(t, 3*time.Second)
	rejectTS1(t, c, ctx, http.StatusServiceUnavailable, "service unavailable\n", testValidAuthorization)
	if got := env.intro.calls.Load(); got != 2 {
		t.Fatalf("introspection calls=%d, want 2 (auth happens before lane admission)", got)
	}
	if got := env.fabric.accepted.Load(); got != 1 {
		t.Fatalf("fabric connections=%d, want 1 while lane slot is full", got)
	}

	if err := lane1.sendClose(); err != nil {
		t.Fatal(err)
	}
	body1, err := readTS1Body(t, rs1, resp1, 3*time.Second)
	if err != nil || len(body1) != 0 {
		t.Fatalf("first lane close: body=%q err=%v", body1, err)
	}
	_ = resp1.Body.Close()
	fr, err := lane1.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameClose {
		t.Fatalf("first lane fabric CLOSE: err=%v type=%d", err, fr.Type)
	}

	waitFor(t, 3*time.Second, "lane slot released", func() bool {
		return len(env.srv.handler.laneSlot) == 0
	})
	rs3, resp3 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane3 := env.fabric.nextLane(t, 3*time.Second)
	if err := lane3.sendClose(); err != nil {
		t.Fatal(err)
	}
	body3, err := readTS1Body(t, rs3, resp3, 3*time.Second)
	if err != nil || len(body3) != 0 {
		t.Fatalf("lane after slot release: body=%q err=%v", body3, err)
	}
	_ = resp3.Body.Close()
}

func TestTS1AuthSlotLimitReturnsUniform503(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxAuthRequests = 1 })
	env.intro.delay.Store(int64(700 * time.Millisecond))
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	type openResult struct {
		rs   *http3.RequestStream
		resp *http.Response
		err  error
	}
	firstCh := make(chan openResult, 1)
	go func() {
		rs, resp, err := c.openTS1(ctx, testValidAuthorization)
		firstCh <- openResult{rs: rs, resp: resp, err: err}
	}()
	waitFor(t, 3*time.Second, "first CONNECT entered introspection", func() bool {
		return env.intro.calls.Load() == 1
	})
	rejectTS1(t, c, ctx, http.StatusServiceUnavailable, "service unavailable\n", testValidAuthorization)
	if got := env.intro.calls.Load(); got != 1 {
		t.Fatalf("introspection calls=%d while auth slot full, want 1", got)
	}
	if got := env.fabric.accepted.Load(); got != 0 {
		t.Fatalf("fabric accepted=%d before first auth completed, want 0", got)
	}

	var first openResult
	select {
	case first = <-firstCh:
	case <-time.After(5 * time.Second):
		t.Fatal("first CONNECT did not complete after introspection delay")
	}
	if first.err != nil {
		t.Fatalf("first CONNECT: %v", first.err)
	}
	if first.resp.StatusCode != http.StatusOK {
		body, _ := readTS1Body(t, first.rs, first.resp, 2*time.Second)
		t.Fatalf("first CONNECT status=%d body=%q", first.resp.StatusCode, body)
	}
	lane := env.fabric.nextLane(t, 3*time.Second)
	if err := lane.sendClose(); err != nil {
		t.Fatal(err)
	}
	body, err := readTS1Body(t, first.rs, first.resp, 3*time.Second)
	if err != nil || len(body) != 0 {
		t.Fatalf("first lane after delayed auth: body=%q err=%v", body, err)
	}
	_ = first.resp.Body.Close()
}

type countingSessionCache struct {
	mu       sync.Mutex
	sessions map[string]*tls.ClientSessionState
	puts     atomic.Int64
}

func newCountingSessionCache() *countingSessionCache {
	return &countingSessionCache{sessions: make(map[string]*tls.ClientSessionState)}
}

func (c *countingSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessions[key]
	return s, ok
}

func (c *countingSessionCache) Put(key string, cs *tls.ClientSessionState) {
	c.puts.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[key] = cs
}

func TestZeroRTTAndSessionResumptionUnavailable(t *testing.T) {
	env := newTestEnv(t, nil)
	cache := newCountingSessionCache()
	newTLS := func() *tls.Config {
		return &tls.Config{
			RootCAs:            env.pool,
			NextProtos:         []string{"h3"},
			MinVersion:         tls.VersionTLS13,
			ClientSessionCache: cache,
		}
	}
	newQUIC := func() *quic.Config {
		return &quic.Config{
			EnableDatagrams:      true,
			HandshakeIdleTimeout: 4 * time.Second,
			MaxIdleTimeout:       20 * time.Second,
			Allow0RTT:            true,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	c1, err := env.dialWithTLS(ctx, newTLS(), newQUIC(), true, nil)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer c1.close()
	resp, body, err := c1.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil || resp.StatusCode != http.StatusCreated || string(body) != "created\n" {
		t.Fatalf("first request: status=%v body=%q err=%v", resp, body, err)
	}
	s1 := c1.conn.ConnectionState()
	if s1.Used0RTT || s1.TLS.DidResume || s1.TLS.NegotiatedProtocol != "h3" {
		t.Fatalf("first connection state: Used0RTT=%v DidResume=%v ALPN=%q", s1.Used0RTT, s1.TLS.DidResume, s1.TLS.NegotiatedProtocol)
	}
	c1.close()
	if got := cache.puts.Load(); got != 0 {
		t.Fatalf("client stored %d session ticket(s) even though server disables session tickets", got)
	}

	c2, err := env.dialWithTLS(ctx, newTLS(), newQUIC(), true, nil)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer c2.close()
	s2 := c2.conn.ConnectionState()
	if s2.Used0RTT || s2.TLS.DidResume {
		t.Fatalf("second connection resumed/used 0-RTT: Used0RTT=%v DidResume=%v", s2.Used0RTT, s2.TLS.DidResume)
	}
	resp2, body2, err := c2.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil || resp2.StatusCode != http.StatusCreated || string(body2) != "created\n" {
		t.Fatalf("second request: status=%v body=%q err=%v", resp2, body2, err)
	}
	if got := cache.puts.Load(); got != 0 {
		t.Fatalf("client stored %d session ticket(s) on second connection", got)
	}
	if env.srv.tlsConf.SessionTicketsDisabled != true || env.srv.quicConf.Allow0RTT != false {
		t.Fatal("server 0-RTT/session-ticket configuration regressed")
	}
}

func TestMaxConnectionsAdmissionLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxConnections = 1 })
	c1 := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tlsConf := &tls.Config{
		RootCAs:    env.pool,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
	}
	qconf := &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 4 * time.Second,
		MaxIdleTimeout:       20 * time.Second,
	}
	conn2, err := quic.DialAddr(ctx, env.addr, tlsConf, qconf)
	if err == nil {
		defer conn2.CloseWithError(0, "test cleanup")
		select {
		case <-conn2.Context().Done():
			err = context.Cause(conn2.Context())
		case <-time.After(3 * time.Second):
			t.Fatal("second connection stayed open beyond MaxConnections=1")
		}
	}
	var appErr *quic.ApplicationError
	if !errors.As(err, &appErr) || appErr.ErrorCode != quic.ApplicationErrorCode(h3ExcessiveLoad) {
		t.Fatalf("second connection error=%v, want H3_EXCESSIVE_LOAD (0x%x)", err, uint64(h3ExcessiveLoad))
	}
	resp, body, err := c1.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil || resp.StatusCode != http.StatusCreated || string(body) != "created\n" {
		t.Fatalf("first connection after admitting limit: status=%v body=%q err=%v", resp, body, err)
	}
}

func TestServerCloseEndsActiveLanesAndReleasesUDPPort(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)

	started := time.Now()
	if err := env.srv.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("Close took %v with an active lane; possible blocked reader", took)
	}
	if err := env.srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	select {
	case <-c.conn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("client connection remained open after server Close")
	}

	body, readErr := readTS1Body(t, rs, resp, 3*time.Second)
	if readErr == nil {
		t.Fatalf("active TS1 lane ended cleanly on server Close (body=%d)", len(body))
	}
	if isTimeoutError(readErr) {
		t.Fatalf("expected connection close error, got timeout: %v", readErr)
	}
	t.Logf("client read error after server Close: %v", readErr)
	_ = resp.Body.Close()
	fr, ferr := lane.recv(3 * time.Second)
	if ferr != nil || fr.Type != fabric.FrameClose {
		t.Fatalf("fabric lane not closed on server Close: err=%v type=%d", ferr, fr.Type)
	}

	host, port, err := net.SplitHostPort(env.addr)
	if err != nil {
		t.Fatalf("listen address: %v", err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("UDP port %s was not released by Close: %v", env.addr, err)
	}
	_ = pc.Close()
}
