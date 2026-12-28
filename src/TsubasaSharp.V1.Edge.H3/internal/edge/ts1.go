package edge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
	"tsubasa.example/v1/edge/h3/internal/introspect"
)

const (
	h3NoError          = http3.ErrCodeNoError
	h3RequestCanceled  = http3.ErrCodeRequestCanceled
	h3ExcessiveLoad    = http3.ErrCodeExcessiveLoad
	maxBearerTokenSize = 8 << 10
)

// validBearerHeader checks only the standards syntax and size of the
// Authorization field. It never decodes, compares or logs token contents;
// the complete original field value is delegated verbatim to
// introspection.
func validBearerHeader(v string) bool {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	rest = strings.TrimLeft(rest, " ")
	if len(rest) == 0 || len(rest) > maxBearerTokenSize {
		return false
	}
	seenPad := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/':
		case c == '=':
			seenPad = true
		default:
			return false
		}
		if seenPad && c != '=' {
			return false
		}
	}
	return true
}

// peerSettings waits for the client's HTTP/3 SETTINGS and returns them. The
// quic-go ResponseWriter implements http3.Settingser on the server side; the
// settings object is only inspected after ReceivedSettings is closed, as its
// contract requires.
func peerSettings(ctx context.Context, w http.ResponseWriter) (*http3.Settings, bool) {
	st, ok := w.(http3.Settingser)
	if !ok {
		return nil, false
	}
	select {
	case <-st.ReceivedSettings():
	case <-ctx.Done():
		return nil, false
	}
	s := st.Settings()
	if s == nil {
		return nil, false
	}
	return s, true
}

// serveTS1 handles extended CONNECT :protocol=ts1. Ordering matters: the
// client must have advertised RFC 9297 SETTINGS_H3_DATAGRAM=1, then present a
// syntactically valid Bearer field, then pass the delegated introspection
// check, and only then is a fabric lane opened. No response bytes, stream
// takeover or fabric state exist before those checks pass.
func (s *handler) serveTS1(w http.ResponseWriter, r *http.Request) {
	settings, ok := peerSettings(r.Context(), w)
	if !ok {
		return
	}
	if !settings.EnableDatagrams {
		// RFC 9297 requires SETTINGS_H3_DATAGRAM=1 from the client before
		// HTTP Datagrams are used. Treat the request as unsupported.
		writeStatus(w, http.StatusNotFound)
		return
	}
	authValues := r.Header.Values("Authorization")
	if len(authValues) != 1 || !validBearerHeader(authValues[0]) {
		writeStatus(w, http.StatusUnauthorized)
		return
	}
	if !tryAcquire(s.authSlot) {
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	principal, err := s.introspection.Authenticate(r.Context(), authValues[0])
	release(s.authSlot)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		if errors.Is(err, introspect.ErrUnauthorized) {
			writeStatus(w, http.StatusUnauthorized)
			return
		}
		s.logger.Warn("bearer introspection unavailable")
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	if !tryAcquire(s.laneSlot) {
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	defer release(s.laneSlot)

	open, err := fabric.NewOpen(principal.Subject, principal.TokenID, s.cfg.MaxDatagramPayload)
	if err != nil {
		s.logger.Warn("lane open validation failed")
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	fc, err := fabric.Dial(r.Context(), s.cfg.FabricAddress, open, s.cfg.MaxDatagramPayload, s.localTrustKey, principal.Capability)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.logger.Warn("fabric unavailable", "lane", open.LaneID)
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	// Close is idempotent and sends a best-effort CLOSE frame if the
	// connection has not already been closed by the lane coordinator.
	defer fc.Close()

	hdr := w.Header()
	hdr.Set("Content-Type", ts1ContentType)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	hs, ok := w.(http3.HTTPStreamer)
	if !ok {
		return
	}
	str := hs.HTTPStream()
	s.logger.Debug("ts1 lane opened", "lane", open.LaneID)
	s.runLane(r.Context(), str, fc, open.LaneID, principal, authValues[0])
}

type laneOutcome int

const (
	laneFailed laneOutcome = iota + 1
	laneClosedByFabric
	laneClosedByClient
)

func (o laneOutcome) String() string {
	switch o {
	case laneClosedByFabric:
		return "fabric_closed"
	case laneClosedByClient:
		return "client_closed"
	default:
		return "failed"
	}
}

// runLane joins stream/datagram state with one fabric lane. Three small
// readers report the first terminal event. The coordinator cancels lane
// reads, closes the stream and fabric, and waits for every reader to exit.
func (s *handler) runLane(parent context.Context, str *http3.Stream, fc *fabric.Conn, laneID string, principal introspect.Principal, authorization string) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	lane := &laneSession{cancel: cancel}
	if !s.revalidation.register(principal, authorization, lane) {
		_ = str.Close()
		str.CancelRead(quic.StreamErrorCode(h3NoError))
		return
	}
	defer s.revalidation.unregister(principal, lane)
	events := make(chan laneOutcome, 3)
	report := func(o laneOutcome) {
		select {
		case events <- o:
		default:
		}
	}
	var wg sync.WaitGroup
	wg.Add(3)

	// Fabric -> client application payloads. quic-go adds the RFC 9297
	// quarter-stream-id prefix; the fabric frame carries only opaque bytes.
	go func() {
		defer wg.Done()
		for {
			payload, err := fc.Recv()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, io.EOF) {
					report(laneClosedByFabric)
				} else {
					report(laneFailed)
				}
				return
			}
			if err := lane.sendClient(str, payload); err != nil {
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) {
					continue // datagrams are best-effort; skip oversized
				}
				if ctx.Err() != nil || errors.Is(err, errLaneInvalidated) {
					return
				}
				report(laneFailed)
				return
			}
		}
	}()

	// Client -> fabric payloads. Empty or over-limit datagrams are dropped.
	go func() {
		defer wg.Done()
		for {
			payload, err := str.ReceiveDatagram(ctx)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, context.Canceled) {
					return
				}
				report(laneFailed)
				return
			}
			if len(payload) == 0 || len(payload) > s.cfg.MaxDatagramPayload {
				continue
			}
			if err := lane.sendFabric(fc, payload); err != nil {
				if ctx.Err() != nil || errors.Is(err, errLaneInvalidated) {
					return
				}
				report(laneFailed)
				return
			}
		}
	}()

	// A client closes its half cleanly by ending the request stream. Any
	// bytes sent on the TS1 stream itself are a protocol violation because
	// TS1 carries no stream payload.
	go func() {
		defer wg.Done()
		buf := make([]byte, 1)
		for {
			n, err := str.Read(buf)
			if n > 0 {
				report(laneFailed)
				return
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, io.EOF) {
					report(laneClosedByClient)
				} else {
					report(laneFailed)
				}
				return
			}
		}
	}()

	var outcome laneOutcome
	select {
	case <-ctx.Done():
		outcome = laneFailed
	case outcome = <-events:
	}
	cancel()
	switch outcome {
	case laneClosedByFabric:
		_ = str.Close() // FIN to the client
		str.CancelRead(quic.StreamErrorCode(h3NoError))
	case laneClosedByClient:
		_ = str.Close() // FIN after the client already sent FIN
	default:
		str.CancelWrite(quic.StreamErrorCode(h3RequestCanceled))
		str.CancelRead(quic.StreamErrorCode(h3RequestCanceled))
	}
	_ = fc.Close()
	wg.Wait()
	s.logger.Debug("ts1 lane closed", "lane", laneID, "outcome", outcome.String())
}
