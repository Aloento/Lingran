package edge

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"time"

	"tsubasa.example/v1/edge/h3/internal/introspect"
	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

const (
	alpnH3            = "h3"
	ts1Protocol       = "ts1"
	ts1ContentType    = "application/ts1"
	introspectTimeout = 3 * time.Second
)

// handler owns all connection-level policy: routing, admission, auth and
// the authenticated lane. It is the only http.Handler attached to the
// HTTP/3 server (and therefore the only path from UDP to either origin or
// fabric).
type handler struct {
	cfg           Config
	logger        *slog.Logger
	proxy         *httputil.ReverseProxy
	introspection *introspect.Client
	revalidation  *revalidationRegistry
	localTrustKey []byte
	proxySlot     chan struct{}
	authSlot      chan struct{}
	laneSlot      chan struct{}
}

func newHandler(cfg Config) (*handler, error) {
	origin, err := parseLoopbackOrigin(cfg.Origin)
	if err != nil {
		return nil, err
	}
	if !localtrust.ValidKey(cfg.LocalTrustKey) {
		return nil, fmt.Errorf("invalid local trust key")
	}
	localTrustKey := append([]byte(nil), cfg.LocalTrustKey...)
	ic, err := introspect.NewClient(cfg.IntrospectionURL, introspectTimeout, localTrustKey)
	if err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	h := &handler{
		cfg:           cfg,
		logger:        logger,
		introspection: ic,
		revalidation:  newRevalidationRegistry(ic, cfg.RevalidateInterval),
		localTrustKey: localTrustKey,
		proxySlot:     make(chan struct{}, cfg.MaxProxyRequests),
		authSlot:      make(chan struct{}, cfg.MaxAuthRequests),
		laneSlot:      make(chan struct{}, cfg.MaxLanes),
	}
	h.proxy = buildProxy(cfg, origin, logger)
	return h, nil
}

func (h *handler) close() {
	h.revalidation.close()
	h.introspection.CloseIdleConnections()
	if tr, ok := h.proxy.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

// ServeHTTP routes exclusively by HTTP/3 method and protocol. Ordinary
// requests can only reach the reverse proxy. Only an extended CONNECT with
// :protocol=ts1 can enter the lane path, and only after SETTINGS, bearer
// authentication and fabric admission all succeed.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 3 {
		writeStatus(w, http.StatusNotFound)
		return
	}
	if r.Method == http.MethodConnect {
		if r.Proto == ts1Protocol {
			h.serveTS1(w, r)
			return
		}
		writeStatus(w, http.StatusNotFound)
		return
	}
	if r.Proto != "HTTP/3.0" {
		writeStatus(w, http.StatusNotFound)
		return
	}
	h.serveProxy(w, r)
}

func tryAcquire(ch chan struct{}) bool {
	select {
	case ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(ch chan struct{}) { <-ch }
