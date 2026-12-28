package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	maxHeaderBytes   = 16 << 10
	readHeaderWindow = 10 * time.Second
)

// Server owns exactly one UDP socket. The same HTTP/3 handler serves the
// ordinary reverse proxy and TS1 extended CONNECT lanes; there is no second
// listener or alternate ALPN.
type Server struct {
	cfg      Config
	logger   *slog.Logger
	handler  *handler
	h3       *http3.Server
	tlsConf  *tls.Config
	quicConf *quic.Config

	mu           sync.Mutex
	pc           *net.UDPConn
	ln           *quic.Listener
	acceptCancel context.CancelFunc
	acceptDone   chan struct{}
	conns        map[*quic.Conn]struct{}
	started      bool
	closing      bool
	addr         net.Addr
	wg           sync.WaitGroup

	closeOnce sync.Once
	closeErr  error
}

// New validates cfg, loads the configured TLS 1.3 certificate and builds the
// handler and QUIC configuration. It does not bind a socket.
func New(cfg Config) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate and key: %w", err)
	}
	tlsConf := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{alpnH3},
		SessionTicketsDisabled: true,
	}
	h, err := newHandler(cfg)
	if err != nil {
		return nil, err
	}
	qconf := &quic.Config{
		HandshakeIdleTimeout:           cfg.HandshakeIdleTimeout,
		MaxIdleTimeout:                 cfg.IdleTimeout,
		MaxIncomingStreams:             int64(cfg.MaxIncomingStreams),
		MaxIncomingUniStreams:          16,
		InitialStreamReceiveWindow:     64 << 10,
		MaxStreamReceiveWindow:         256 << 10,
		InitialConnectionReceiveWindow: 256 << 10,
		MaxConnectionReceiveWindow:     1 << 20,
		Allow0RTT:                      false,
		EnableDatagrams:                true,
	}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	h3s := &http3.Server{
		Handler:            h,
		EnableDatagrams:    true,
		AdditionalSettings: nil, // no draft or non-standard SETTINGS
		MaxHeaderBytes:     maxHeaderBytes,
		ReadHeaderTimeout:  readHeaderWindow,
		IdleTimeout:        cfg.IdleTimeout,
		Logger:             discard,
	}
	s := &Server{
		cfg:      cfg,
		logger:   cfg.Logger,
		handler:  h,
		h3:       h3s,
		tlsConf:  tlsConf,
		quicConf: qconf,
		conns:    make(map[*quic.Conn]struct{}),
	}
	return s, nil
}

// Start binds the single UDP socket and starts accepting QUIC connections. It
// returns once the socket is bound; connection serving happens in background
// goroutines joined by Close.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("h3 edge already started")
	}
	if s.closing {
		return errors.New("h3 edge is closed")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("resolve listen address: %w", err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listen UDP: %w", err)
	}
	ln, err := quic.Listen(pc, s.tlsConf, s.quicConf)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("start QUIC listener: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.pc = pc
	s.ln = ln
	s.acceptCancel = cancel
	s.acceptDone = done
	s.addr = pc.LocalAddr()
	s.started = true
	s.wg.Add(1)
	go s.acceptLoop(ctx, ln, done)
	return nil
}

func (s *Server) acceptLoop(ctx context.Context, ln *quic.Listener, done chan struct{}) {
	defer s.wg.Done()
	defer close(done)
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		s.admit(conn)
	}
}

// admit enforces MaxConnections before starting HTTP/3 serving for conn.
func (s *Server) admit(conn *quic.Conn) {
	s.mu.Lock()
	if s.closing || len(s.conns) >= s.cfg.MaxConnections {
		closing := s.closing
		s.mu.Unlock()
		code := http3.ErrCodeExcessiveLoad
		if closing {
			code = h3NoError
		}
		_ = conn.CloseWithError(quic.ApplicationErrorCode(code), "connection limit")
		return
	}
	s.conns[conn] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	go s.serveConn(conn)
}

func (s *Server) serveConn(conn *quic.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	err := s.h3.ServeQUICConn(conn)
	_ = conn.CloseWithError(quic.ApplicationErrorCode(h3NoError), "connection closed")
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
		s.logger.Debug("http3 connection ended")
	}
}

// Addr reports the bound UDP address, or nil before Start.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Close stops accepting, closes every accepted QUIC connection with
// H3_NO_ERROR, waits for every handler and reader to exit, closes the HTTP/3
// server and releases the UDP socket and idle outbound connections. It is
// idempotent and safe to call when Start was never called.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		if !s.started {
			s.mu.Unlock()
			s.handler.close()
			return
		}
		cancel := s.acceptCancel
		ln := s.ln
		pc := s.pc
		conns := make([]*quic.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()

		cancel()
		if err := ln.Close(); err != nil && !errors.Is(err, quic.ErrServerClosed) {
			s.closeErr = err
		}
		for _, c := range conns {
			_ = c.CloseWithError(quic.ApplicationErrorCode(h3NoError), "server closing")
		}
		s.wg.Wait()
		if err := s.h3.Close(); err != nil && s.closeErr == nil {
			s.closeErr = err
		}
		if err := pc.Close(); err != nil && s.closeErr == nil {
			s.closeErr = err
		}
		s.handler.close()
	})
	return s.closeErr
}
