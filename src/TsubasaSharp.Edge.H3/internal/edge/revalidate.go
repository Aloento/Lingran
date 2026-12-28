package edge

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
	"tsubasa.example/v1/edge/h3/internal/introspect"
)

// A lane is invalidated by its token group's worker after a failed or
// mismatching revalidation. The read lock serializes a datagram send decision
// with invalidation: once invalidate returns, no send can begin or remain in
// flight. Datagrams already handed to the network are outside that fence.
type laneSession struct {
	invalid atomic.Bool
	gate    sync.RWMutex
	cancel  context.CancelFunc
}

var errLaneInvalidated = errors.New("lane invalidated")

func (l *laneSession) invalidate() {
	if !l.invalid.Swap(true) {
		l.cancel()
	}
	// Wait for a sender that already passed the validity check. The
	// fabric writer is bounded by its per-DATA write deadline, so a peer
	// that stops reading cannot hold this fence forever.
	l.gate.Lock()
	l.gate.Unlock()
}

func (l *laneSession) sendFabric(fc *fabric.Conn, payload []byte) error {
	l.gate.RLock()
	defer l.gate.RUnlock()
	if l.invalid.Load() {
		return errLaneInvalidated
	}
	return fc.Send(payload)
}

func (l *laneSession) sendClient(str *http3.Stream, payload []byte) error {
	l.gate.RLock()
	defer l.gate.RUnlock()
	if l.invalid.Load() {
		return errLaneInvalidated
	}
	return str.SendDatagram(payload)
}

type tokenGroupKey struct {
	subject string
	tokenID string
}

// tokenGroup shares one revalidation stream and revocation decision between
// every active lane for the same verified (subject, token). Keeping the
// Authorization value here, rather than per lane or per datagram, bounds
// retention by MaxLanes and stops a group of lanes from multiplying load on
// the serialized h2c introspection connection.
type tokenGroup struct {
	key           tokenGroupKey
	authorization string
	ctx           context.Context
	cancel        context.CancelFunc
	lanes         map[*laneSession]struct{}
}

// revalidationRegistry owns at most one goroutine per active token group.
// All of them share introspect.Client's serial gate. Revalidation results are
// fail-closed: an inactive response or a verified ErrUnauthorized invalidates
// every lane in that token's group. A transport/protocol failure means the
// shared introspection path cannot confirm any group, so it invalidates all
// groups. This also lets queued workers stop promptly instead of waiting up
// to one request timeout per token behind a stalled endpoint.
type revalidationRegistry struct {
	mu       sync.Mutex
	groups   map[tokenGroupKey]*tokenGroup
	client   *introspect.Client
	interval time.Duration
	closed   bool
	wg       sync.WaitGroup
}

func newRevalidationRegistry(client *introspect.Client, interval time.Duration) *revalidationRegistry {
	return &revalidationRegistry{groups: make(map[tokenGroupKey]*tokenGroup), client: client, interval: interval}
}

func (r *revalidationRegistry) register(principal introspect.Principal, authorization string, lane *laneSession) bool {
	key := tokenGroupKey{subject: principal.Subject, tokenID: principal.TokenID}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || authorization == "" {
		return false
	}
	g := r.groups[key]
	if g == nil {
		ctx, cancel := context.WithCancel(context.Background())
		g = &tokenGroup{key: key, authorization: authorization, ctx: ctx, cancel: cancel, lanes: make(map[*laneSession]struct{})}
		r.groups[key] = g
		r.wg.Add(1)
		go r.run(g)
	}
	g.lanes[lane] = struct{}{}
	return true
}

func (r *revalidationRegistry) unregister(principal introspect.Principal, lane *laneSession) {
	key := tokenGroupKey{subject: principal.Subject, tokenID: principal.TokenID}
	r.mu.Lock()
	g := r.groups[key]
	if g == nil {
		r.mu.Unlock()
		return
	}
	delete(g.lanes, lane)
	if len(g.lanes) == 0 {
		delete(r.groups, key)
		g.authorization = ""
		g.cancel()
	}
	r.mu.Unlock()
}

func (r *revalidationRegistry) run(g *tokenGroup) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		if r.closed || len(g.lanes) == 0 {
			r.mu.Unlock()
			return
		}
		authorization := g.authorization
		r.mu.Unlock()
		principal, err := r.client.Revalidate(g.ctx, authorization)
		valid := err == nil && principal.Subject == g.key.subject && principal.TokenID == g.key.tokenID && len(principal.Capability) == 0
		if valid {
			continue
		}
		if g.ctx.Err() != nil {
			return
		}
		if errors.Is(err, introspect.ErrUnauthorized) {
			r.invalidateGroup(g)
		} else {
			r.invalidateAll()
		}
		return
	}
}

func (r *revalidationRegistry) invalidateGroup(g *tokenGroup) {
	r.mu.Lock()
	if r.groups[g.key] != g {
		r.mu.Unlock()
		return
	}
	delete(r.groups, g.key)
	g.authorization = ""
	lanes := make([]*laneSession, 0, len(g.lanes))
	for lane := range g.lanes {
		lanes = append(lanes, lane)
	}
	g.lanes = nil
	g.cancel()
	r.mu.Unlock()
	for _, lane := range lanes {
		lane.invalidate()
	}
}

// invalidateAll removes and cancels every group, then fences every lane.
// The caller's group is included; a concurrent unregister/close is safe
// because ownership is decided under mu.
func (r *revalidationRegistry) invalidateAll() {
	type laneBatch []*laneSession
	r.mu.Lock()
	var batches []laneBatch
	for key, g := range r.groups {
		delete(r.groups, key)
		g.authorization = ""
		g.cancel()
		batch := make(laneBatch, 0, len(g.lanes))
		for lane := range g.lanes {
			batch = append(batch, lane)
		}
		g.lanes = nil
		batches = append(batches, batch)
	}
	r.mu.Unlock()
	for _, batch := range batches {
		for _, lane := range batch {
			lane.invalidate()
		}
	}
}

// close stops all workers and waits for in-flight h2c revalidation requests
// to be cancelled. It does not close QUIC connections; Server.Close does that.
func (r *revalidationRegistry) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	for key, g := range r.groups {
		g.cancel()
		g.authorization = ""
		delete(r.groups, key)
	}
	r.mu.Unlock()
	r.wg.Wait()
}
