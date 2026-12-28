package edge

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
)

func (r *revalidationRegistry) snapshot() (groups int, lanes int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, g := range r.groups {
		groups++
		lanes += len(g.lanes)
	}
	return groups, lanes
}

func echoOnce(t *testing.T, rs *http3.RequestStream, lane *fabricLane, payload []byte) {
	t.Helper()
	if err := rs.SendDatagram(payload); err != nil {
		t.Fatalf("send client datagram: %v", err)
	}
	fr, err := lane.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameData || !bytes.Equal(fr.Payload, payload) {
		t.Fatalf("client to fabric echo: err=%v type=%d len=%d", err, fr.Type, len(fr.Payload))
	}
	if err := lane.send(payload); err != nil {
		t.Fatalf("send fabric datagram: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := rs.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fabric to client echo: err=%v len=%d", err, len(got))
	}
}

// Revocation applies to every already-open lane for the same verified token,
// not only to new admissions. The worker is shared by the token group, while
// every lane is closed independently and its lane slot is released.
func TestRevalidationRevokesEveryTokenLaneAndReleasesSlots(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.RevalidateInterval = 100 * time.Millisecond
		c.MaxLanes = 4
	})
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	type openLane struct {
		rs   *http3.RequestStream
		resp *http.Response
		fl   *fabricLane
	}
	lanes := make([]openLane, 0, 4)
	for i := 0; i < 4; i++ {
		rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
		lanes = append(lanes, openLane{rs: rs, resp: resp, fl: env.fabric.nextLane(t, 3*time.Second)})
	}
	waitFor(t, 3*time.Second, "all lanes registered in one token group", func() bool {
		groups, count := env.srv.handler.revalidation.snapshot()
		return groups == 1 && count == 4
	})

	// Healthy lanes stay usable across several successful revalidations.
	waitFor(t, 3*time.Second, "successful group revalidation", func() bool {
		return env.intro.revalidations.Load() >= 2
	})
	echoOnce(t, lanes[0].rs, lanes[0].fl, pattern(96, 21))
	echoOnce(t, lanes[3].rs, lanes[3].fl, pattern(777, 22))

	env.intro.revoked.Store(true)
	start := env.intro.revalidations.Load()
	waitFor(t, 3*time.Second, "revalidation observing revocation", func() bool {
		return env.intro.revalidations.Load() > start
	})
	waitFor(t, 3*time.Second, "all revoked lanes removed from registry", func() bool {
		groups, count := env.srv.handler.revalidation.snapshot()
		return groups == 0 && count == 0
	})

	for i, lane := range lanes {
		body, err := readTS1Body(t, lane.rs, lane.resp, 3*time.Second)
		if err == nil {
			t.Fatalf("lane %d remained open after revocation: body=%q", i, body)
		}
		_ = lane.resp.Body.Close()
		fr, err := lane.fl.recv(2 * time.Second)
		if err != nil || fr.Type != fabric.FrameClose || len(fr.Payload) != 0 {
			t.Fatalf("lane %d fabric close: err=%v type=%d len=%d", i, err, fr.Type, len(fr.Payload))
		}
		// Datagrams from the now-reset request stream must not reach a new
		// fabric connection or revive the old one. quic-go may reject the
		// send locally; either outcome is acceptable as long as the peer is
		// closed and nothing is delivered.
		_ = lane.rs.SendDatagram(pattern(32, byte(30+i)))
		if fr, err := lane.fl.recv(150 * time.Millisecond); err == nil {
			t.Fatalf("lane %d delivered datagram after revocation: type=%d len=%d", i, fr.Type, len(fr.Payload))
		}
	}
	if env.fabric.opened.Load() != 4 {
		t.Fatalf("post-revocation datagrams opened fabric connections: opened=%d", env.fabric.opened.Load())
	}

	// A new admission through the same h3 connection is denied by the
	// delegated check while the token is revoked.
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", testValidAuthorization)
	if env.fabric.accepted.Load() != 4 {
		t.Fatalf("revoked admission reached fabric: accepted=%d", env.fabric.accepted.Load())
	}

	// Simulate the service reporting the token valid again only to prove
	// that all four bounded lane slots were released; this is not a claim
	// that a revoked bearer can be restored in production.
	env.intro.revoked.Store(false)
	replacement := make([]openLane, 0, 4)
	for i := 0; i < 4; i++ {
		rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
		replacement = append(replacement, openLane{rs: rs, resp: resp, fl: env.fabric.nextLane(t, 3*time.Second)})
	}
	for i, lane := range replacement {
		if err := lane.fl.sendClose(); err != nil {
			t.Fatalf("replacement lane %d close: %v", i, err)
		}
		body, err := readTS1Body(t, lane.rs, lane.resp, 3*time.Second)
		if err != nil || len(body) != 0 {
			t.Fatalf("replacement lane %d body=%q err=%v", i, body, err)
		}
		_ = lane.resp.Body.Close()
	}
	waitFor(t, 3*time.Second, "revalidation registry cleanup", func() bool {
		groups, count := env.srv.handler.revalidation.snapshot()
		return groups == 0 && count == 0
	})
}

// An unavailable introspection service cannot confirm the bearer, so it is
// treated exactly like a rejection for already-open lanes (fail closed).
func TestRevalidationOutageClosesLane(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.RevalidateInterval = 50 * time.Millisecond })
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rs, resp := c.openTS1OK(t, ctx, testValidAuthorization)
	lane := env.fabric.nextLane(t, 3*time.Second)
	echoOnce(t, rs, lane, pattern(32, 41))

	env.intro.outage.Store(true)
	env.intro.delay.Store(int64(40 * time.Millisecond))
	start := env.intro.revalidations.Load()
	waitFor(t, 3*time.Second, "revalidation hitting outage", func() bool {
		return env.intro.revalidations.Load() > start
	})
	body, err := readTS1Body(t, rs, resp, 3*time.Second)
	if err == nil {
		t.Fatalf("lane survived introspection outage: body=%q", body)
	}
	_ = resp.Body.Close()
	fr, err := lane.recv(2 * time.Second)
	if err != nil || fr.Type != fabric.FrameClose || len(fr.Payload) != 0 {
		t.Fatalf("fabric close after outage: err=%v type=%d len=%d", err, fr.Type, len(fr.Payload))
	}
}

// A stalled introspection exchange is an infrastructure failure, not a
// token-specific rejection. Other verified groups queued behind it must not
// stay usable for another full timeout each: one failure fences every group.
func TestRevalidationInfrastructureFailureInvalidatesAllTokenGroups(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.RevalidateInterval = 50 * time.Millisecond
		c.MaxLanes = 4
	})
	c := env.mustDial(t, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rs1, resp1 := c.openTS1OK(t, ctx, testValidAuthorization)
	lane1 := env.fabric.nextLane(t, 3*time.Second)
	rs2, resp2 := c.openTS1OK(t, ctx, testSecondAuthorization)
	lane2 := env.fabric.nextLane(t, 3*time.Second)
	waitFor(t, 3*time.Second, "two independent token groups", func() bool {
		groups, lanes := env.srv.handler.revalidation.snapshot()
		return groups == 2 && lanes == 2
	})
	waitFor(t, 3*time.Second, "both groups pass a healthy revalidation", func() bool {
		return env.intro.revalidations.Load() >= 2
	})
	echoOnce(t, rs1, lane1, pattern(48, 51))
	echoOnce(t, rs2, lane2, pattern(64, 52))

	env.intro.delay.Store(int64(1200 * time.Millisecond))
	env.intro.outage.Store(true)
	start := env.intro.revalidations.Load()
	started := time.Now()
	waitFor(t, 3*time.Second, "revalidation reaching the stalled endpoint", func() bool {
		return env.intro.revalidations.Load() > start
	})
	for i, lane := range []struct {
		rs   *http3.RequestStream
		resp *http.Response
	}{{rs1, resp1}, {rs2, resp2}} {
		body, err := readTS1Body(t, lane.rs, lane.resp, 3*time.Second)
		if err == nil {
			t.Fatalf("group lane %d survived introspection outage: body=%q", i, body)
		}
		_ = lane.resp.Body.Close()
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("both groups took %s to close; queued group was not cancelled after the first failure", elapsed)
	}
	for i, lane := range []*fabricLane{lane1, lane2} {
		fr, err := lane.recv(2 * time.Second)
		if err != nil || fr.Type != fabric.FrameClose || len(fr.Payload) != 0 {
			t.Fatalf("group lane %d fabric close: err=%v type=%d len=%d", i, err, fr.Type, len(fr.Payload))
		}
	}
	waitFor(t, 3*time.Second, "all failed groups removed", func() bool {
		groups, lanes := env.srv.handler.revalidation.snapshot()
		return groups == 0 && lanes == 0
	})
}
