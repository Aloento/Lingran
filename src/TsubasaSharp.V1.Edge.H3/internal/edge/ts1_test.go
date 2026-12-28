package edge

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
)

// readTS1Body reads the response stream with a deadline so that a protocol
// regression cannot hang the suite indefinitely.
func readTS1Body(t *testing.T, rs *http3.RequestStream, resp *http.Response, timeout time.Duration) ([]byte, error) {
	t.Helper()
	if rs != nil {
		_ = rs.SetReadDeadline(time.Now().Add(timeout))
	}
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(resp.Body)
		ch <- result{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-time.After(timeout + 2*time.Second):
		t.Fatal("timed out reading TS1 response stream")
		return nil, nil
	}
}

func checkUniformRejection(t *testing.T, resp *http.Response, body []byte, wantStatus int, wantBody string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status=%d want=%d body=%q", resp.StatusCode, wantStatus, body)
	}
	if string(body) != wantBody {
		t.Fatalf("body=%q want=%q", body, wantBody)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type=%q", got)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing no-store/nosniff: %v", resp.Header)
	}
	if wantStatus == http.StatusUnauthorized {
		if got := resp.Header.Values("WWW-Authenticate"); len(got) != 1 || got[0] != "Bearer" {
			t.Fatalf("WWW-Authenticate=%v, want one Bearer challenge", got)
		}
	} else if len(resp.Header.Values("WWW-Authenticate")) != 0 {
		t.Fatalf("unexpected WWW-Authenticate on status %d: %v", wantStatus, resp.Header.Values("WWW-Authenticate"))
	}
	if wantStatus == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After=%q on 503", resp.Header.Get("Retry-After"))
	}
}

func rejectTS1(t *testing.T, c *h3Client, ctx context.Context, wantStatus int, wantBody string, authValues ...string) {
	t.Helper()
	rs, resp, err := c.openTS1(ctx, authValues...)
	if err != nil {
		t.Fatalf("open ts1: %v", err)
	}
	body, err := readTS1Body(t, rs, resp, 2*time.Second)
	if err != nil {
		t.Fatalf("read rejection body: %v (body=%q)", err, body)
	}
	checkUniformRejection(t, resp, body, wantStatus, wantBody)
	_ = resp.Body.Close()
}

func TestTS1RequiresClientRFC9297DatagramSetting(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := ctx5s(t)

	// QUIC DATAGRAM transport is negotiated, but the client does not send
	// SETTINGS_H3_DATAGRAM=1. TS1 must not proceed to auth or fabric.
	c := env.mustDial(t, true, false)
	rejectTS1(t, c, ctx, http.StatusNotFound, "not found\n", testValidAuthorization)
	if env.intro.calls.Load() != 0 || env.fabric.accepted.Load() != 0 {
		t.Fatalf("client without 0x33 reached auth/fabric: intro=%d fabric=%d", env.intro.calls.Load(), env.fabric.accepted.Load())
	}

	// Without any QUIC datagram support the same gate applies.
	c2 := env.mustDial(t, false, false)
	rejectTS1(t, c2, ctx, http.StatusNotFound, "not found\n", testValidAuthorization)
	if env.intro.calls.Load() != 0 || env.fabric.accepted.Load() != 0 {
		t.Fatal("client without QUIC datagrams reached auth/fabric")
	}
}

func TestTS1RejectsMalformedAuthorizationWithoutSideEffects(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)
	oversized := "Bearer " + strings.Repeat("A", maxBearerTokenSize+1)
	cases := []struct {
		name   string
		values []string
	}{
		{name: "missing", values: nil},
		{name: "basic scheme", values: []string{"Basic dGVzdA=="}},
		{name: "bearer without token", values: []string{"Bearer"}},
		{name: "bearer space only", values: []string{"Bearer "}},
		{name: "tab separator", values: []string{"Bearer\ttest-valid-token"}},
		{name: "invalid character", values: []string{"Bearer bad!token"}},
		{name: "internal space", values: []string{"Bearer a b"}},
		{name: "padding in the middle", values: []string{"Bearer abc=def"}},
		{name: "oversized token", values: []string{oversized}},
		{name: "duplicate fields", values: []string{testValidAuthorization, "Bearer test-other-token"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", tc.values...)
		})
	}
	if env.intro.calls.Load() != 0 {
		t.Fatalf("syntactically invalid requests called introspection %d times", env.intro.calls.Load())
	}
	if env.fabric.accepted.Load() != 0 {
		t.Fatalf("malformed auth opened %d fabric connections", env.fabric.accepted.Load())
	}
}

func TestTS1DelegatedAuthenticationOutcomesAndUniformErrors(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)

	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer test-unknown-token")
	if env.intro.calls.Load() != 1 {
		t.Fatalf("introspection calls=%d, want 1", env.intro.calls.Load())
	}
	if env.intro.lastAuthorization() != "Bearer test-unknown-token" {
		t.Fatalf("introspection did not receive the exact opaque Authorization value: %q", env.intro.lastAuthorization())
	}
	if env.intro.violations.Load() != 0 {
		t.Fatalf("introspection requests must be cleartext HTTP/2 POST /introspect; violations=%d", env.intro.violations.Load())
	}

	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", testInactiveAuthorization)
	rejectTS1(t, c, ctx, http.StatusServiceUnavailable, "service unavailable\n", testUnavailableAuthorization)
	rejectTS1(t, c, ctx, http.StatusServiceUnavailable, "service unavailable\n", testGarbageAuthorization)
	if env.intro.calls.Load() != 4 {
		t.Fatalf("introspection calls=%d, want 4", env.intro.calls.Load())
	}
	if env.fabric.accepted.Load() != 0 {
		t.Fatalf("failed authentication opened %d fabric connections", env.fabric.accepted.Load())
	}

	// The connection and its HTTP/3 state survive rejected attempts.
	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)
	if lane.open.Subject != "subject-1" || lane.open.TokenID != "token-1" {
		t.Fatalf("OPEN identity=%q/%q", lane.open.Subject, lane.open.TokenID)
	}
	if err := lane.sendClose(); err != nil {
		t.Fatal(err)
	}
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err != nil || len(body) != 0 {
		t.Fatalf("clean close body=%q err=%v", body, err)
	}
	_ = resp.Body.Close()
}

func TestTS1AuthenticatedLaneDatagramRoundTrip(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	if resp.Header.Get("Content-Type") != ts1ContentType {
		t.Fatalf("Content-Type=%q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("TS1 response missing no-store/nosniff: %v", resp.Header)
	}
	if env.intro.calls.Load() != 1 || env.intro.lastAuthorization() != testValidAuthorization {
		t.Fatalf("introspection calls=%d auth=%q", env.intro.calls.Load(), env.intro.lastAuthorization())
	}
	waitFor(t, 3*time.Second, "fabric admission", func() bool {
		return env.fabric.accepted.Load() == 1
	})

	lane := env.fabric.nextLane(t, 3*time.Second)
	if lane.open.Version != fabric.Version || lane.open.Subject != "subject-1" || lane.open.TokenID != "token-1" {
		t.Fatalf("unexpected OPEN: %+v", lane.open)
	}
	if lane.open.MaxDatagramPayload != 1200 {
		t.Fatalf("OPEN MaxDatagramPayload=%d, want default 1200", lane.open.MaxDatagramPayload)
	}
	if len(lane.open.LaneID) != 32 || lane.open.Validate() != nil {
		t.Fatalf("OPEN lane id/validation invalid: %+v", lane.open)
	}

	// Client -> fabric payloads, including the configured 1200-byte limit.
	clientPayloads := [][]byte{pattern(1, 1), pattern(8, 2), pattern(1000, 3), pattern(1100, 4), pattern(1200, 5)}
	for _, p := range clientPayloads {
		if err := rs.SendDatagram(p); err != nil {
			t.Fatalf("client SendDatagram(%d): %v", len(p), err)
		}
	}
	for i, want := range clientPayloads {
		fr, err := lane.recv(3 * time.Second)
		if err != nil {
			t.Fatalf("fabric frame %d: %v", i, err)
		}
		if fr.Type != fabric.FrameData || !bytes.Equal(fr.Payload, want) {
			t.Fatalf("fabric frame %d: type=%d len=%d want=%d", i, fr.Type, len(fr.Payload), len(want))
		}
	}

	// Empty and over-limit HTTP datagrams are dropped, not forwarded and
	// not fatal to the lane. The sentinel must be the next frame observed.
	if err := rs.SendDatagram([]byte{}); err != nil {
		t.Fatalf("empty SendDatagram: %v", err)
	}
	if err := rs.SendDatagram(pattern(1201, 6)); err != nil {
		t.Fatalf("1201-byte SendDatagram: %v", err)
	}
	if fr, err := lane.recv(200 * time.Millisecond); err == nil {
		t.Fatalf("empty/oversize client datagram was forwarded: type=%d len=%d", fr.Type, len(fr.Payload))
	}
	sentinelC := pattern(64, 7)
	if err := rs.SendDatagram(sentinelC); err != nil {
		t.Fatal(err)
	}
	fr, err := lane.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameData || !bytes.Equal(fr.Payload, sentinelC) {
		t.Fatalf("sentinel after dropped datagrams: err=%v type=%d len=%d", err, fr.Type, len(fr.Payload))
	}

	// Fabric -> client payloads, with the same boundary.
	fabricPayloads := [][]byte{pattern(1, 11), pattern(8, 12), pattern(1000, 13), pattern(1100, 14), pattern(1200, 15)}
	for _, p := range fabricPayloads {
		if err := lane.send(p); err != nil {
			t.Fatalf("fabric send(%d): %v", len(p), err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		got, err := rs.ReceiveDatagram(dctx)
		dcancel()
		if err != nil {
			t.Fatalf("client ReceiveDatagram(%d): %v", len(p), err)
		}
		if !bytes.Equal(got, p) {
			t.Fatalf("client datagram mismatch: got %d bytes, want %d", len(got), len(p))
		}
	}

	// Fabric CLOSE ends the lane with a clean client FIN and releases the
	// lane slot; the same QUIC/HTTP3 connection supports another lane.
	if err := lane.sendClose(); err != nil {
		t.Fatal(err)
	}
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err != nil || len(body) != 0 {
		t.Fatalf("clean fabric close: body=%q err=%v", body, err)
	}
	_ = resp.Body.Close()
	fr, err = lane.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameClose || len(fr.Payload) != 0 {
		t.Fatalf("expected fabric CLOSE frame after clean lane end: err=%v type=%d", err, fr.Type)
	}

	rs2, resp2 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane2 := env.fabric.nextLane(t, 3*time.Second)
	if lane2.open.LaneID == lane.open.LaneID {
		t.Fatal("second lane reused first lane id")
	}
	if err := rs2.Close(); err != nil {
		t.Fatalf("client FIN: %v", err)
	}
	fr, err = lane2.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameClose {
		t.Fatalf("fabric did not observe clean client close: err=%v type=%d", err, fr.Type)
	}
	body2, err := readTS1Body(t, rs2, resp2, 3*time.Second)
	if err != nil || len(body2) != 0 {
		t.Fatalf("clean client close body=%q err=%v", body2, err)
	}
	_ = resp2.Body.Close()

	// A third lane proves cleanup released the single slot used above.
	rs3, resp3 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane3 := env.fabric.nextLane(t, 3*time.Second)
	if err := lane3.sendClose(); err != nil {
		t.Fatal(err)
	}
	body3, err := readTS1Body(t, rs3, resp3, 3*time.Second)
	if err != nil || len(body3) != 0 {
		t.Fatalf("third lane body=%q err=%v", body3, err)
	}
	_ = resp3.Body.Close()
}
