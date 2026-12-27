package edge

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// originResponseHeaderTimeout bounds waiting for the fixed origin to start a response.
// It is a variable so integration tests can lower it; production keeps 10s.
var originResponseHeaderTimeout = 10 * time.Second

// bodyLimitKey carries a per-request flag from serveProxy to the proxy
// transport ErrorHandler. The outbound request keeps the inbound context.
type bodyLimitKey struct{}

type bodyLimit struct {
	hit atomic.Bool
}

// limitedBody observes MaxBytesReader failures without altering them.
type limitedBody struct {
	rc   io.ReadCloser
	flag *bodyLimit
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			b.flag.hit.Store(true)
		}
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

// buildProxy constructs the fixed-origin reverse proxy. The client controls
// only the path, query, method, body and end-to-end headers. It cannot select
// an upstream authority, scheme, port or base path.
func buildProxy(cfg Config, origin *url.URL, logger *slog.Logger) *httputil.ReverseProxy {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		Protocols:              &protocols,
		MaxIdleConns:           64,
		MaxIdleConnsPerHost:    32,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  originResponseHeaderTimeout,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     true,
		ExpectContinueTimeout:  time.Second,
	}
	target := *origin
	target.Path = ""
	target.RawPath = ""
	p := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		// Never let the stock proxy logger emit request URLs or headers.
		ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if limit, ok := req.Context().Value(bodyLimitKey{}).(*bodyLimit); ok && limit.hit.Load() {
				writeStatus(w, http.StatusRequestEntityTooLarge)
				return
			}
			var netErr net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
				logger.Debug("http3 origin timeout")
				writeStatus(w, http.StatusGatewayTimeout)
				return
			}
			logger.Debug("http3 origin failure")
			writeStatus(w, http.StatusBadGateway)
		},
	}
	return p
}

// serveProxy handles ordinary HTTP/3 requests. Extended CONNECT and plain
// CONNECT requests never reach the reverse proxy.
func (s *handler) serveProxy(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 3 || r.Proto != "HTTP/3.0" || r.Method == http.MethodConnect {
		writeStatus(w, http.StatusNotFound)
		return
	}
	if r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") {
		writeStatus(w, http.StatusBadRequest)
		return
	}
	if r.ContentLength > s.cfg.MaxRequestBody {
		writeStatus(w, http.StatusRequestEntityTooLarge)
		return
	}
	if !tryAcquire(s.proxySlot) {
		writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	defer release(s.proxySlot)

	limit := &bodyLimit{}
	ctx := context.WithValue(r.Context(), bodyLimitKey{}, limit)
	r = r.WithContext(ctx)
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &limitedBody{rc: http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBody), flag: limit}
	}
	s.proxy.ServeHTTP(w, r)
}
