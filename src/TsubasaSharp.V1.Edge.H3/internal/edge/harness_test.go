package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"tsubasa.example/v1/edge/h3/internal/fabric"
	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

const (
	testValidAuthorization       = "Bearer test-valid-token"
	testValidLowerAuthorization  = "bearer test-valid-token"
	testSecondAuthorization      = "Bearer test-valid-token-two"
	testInactiveAuthorization    = "Bearer test-inactive-token"
	testUnavailableAuthorization = "Bearer test-unavailable-token"
	testGarbageAuthorization     = "Bearer test-garbage-token"
)

// syncBuffer is a concurrency-safe log sink for the sidecar logger.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newTestCert issues an ephemeral self-signed test certificate for loopback.
func newTestCert(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate test serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "h3-edge test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	return certFile, keyFile, pool
}

type fabricLane struct {
	conn net.Conn
	open fabric.Open
}

func (l *fabricLane) writeFrame(ft fabric.FrameType, payload []byte) error {
	_ = l.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	return fabric.WriteFrame(l.conn, fabric.Frame{Type: ft, Payload: payload})
}

func (l *fabricLane) send(p []byte) error { return l.writeFrame(fabric.FrameData, p) }

func (l *fabricLane) sendClose() error { return l.writeFrame(fabric.FrameClose, nil) }

// recv returns the next fabric frame, or a net timeout when idle.
func (l *fabricLane) recv(timeout time.Duration) (fabric.Frame, error) {
	_ = l.conn.SetReadDeadline(time.Now().Add(timeout))
	return fabric.ReadFrame(l.conn, fabric.MaxFramePayload)
}

// fabricHarness is a synthetic fabric implementation of the authenticated
// handshake and one-time capability redemption. It is a test double, not the
// .NET bridge.
type fabricHarness struct {
	t        *testing.T
	ln       net.Listener
	lanes    chan *fabricLane
	accepted atomic.Int64
	opened   atomic.Int64
	rejected atomic.Int64
	key      []byte
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	issued   map[string]fabricCapability
}

type fabricCapability struct {
	subject string
	tokenID string
	expires time.Time
}

func newFabricHarness(t *testing.T) *fabricHarness {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fabric: %v", err)
	}
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatalf("generate fabric test key: %v", err)
	}
	f := &fabricHarness{t: t, ln: ln, lanes: make(chan *fabricLane, 64), key: key, conns: make(map[net.Conn]struct{}), issued: make(map[string]fabricCapability)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.accepted.Add(1)
			go f.readOpen(c)
		}
	}()
	return f
}

// issueCapability mimics the .NET bridge issuing a short-lived, subject-bound
// capability after delegated bearer authentication succeeds.
func (f *fabricHarness) issueCapability(subject, tokenID string) (string, error) {
	raw, err := localtrust.Random(localtrust.CapabilitySize)
	if err != nil {
		return "", err
	}
	capability := localtrust.Encode(raw)
	f.mu.Lock()
	f.issued[capability] = fabricCapability{subject: subject, tokenID: tokenID, expires: time.Now().Add(30 * time.Second)}
	f.mu.Unlock()
	return capability, nil
}

// redeemCapability removes a capability before checking its binding, modeling
// the bridge's single-use semantics even when the binding does not match.
func (f *fabricHarness) redeemCapability(capability []byte, open fabric.Open) bool {
	if len(capability) != localtrust.CapabilitySize {
		return false
	}
	f.mu.Lock()
	text := localtrust.Encode(capability)
	issued, ok := f.issued[text]
	delete(f.issued, text)
	f.mu.Unlock()
	return ok && time.Now().Before(issued.expires) && open.Subject == issued.subject && open.TokenID == issued.tokenID
}

func (f *fabricHarness) readOpen(c net.Conn) {
	fail := func() {
		f.rejected.Add(1)
		_ = c.Close()
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	hello, err := fabric.ReadFrame(c, fabric.MaxFramePayload)
	if err != nil || hello.Type != fabric.FrameHello || len(hello.Payload) != fabric.HandshakePayload {
		fail()
		return
	}
	clientNonce := hello.Payload[:localtrust.NonceSize]
	clientProof := hello.Payload[localtrust.NonceSize:]
	if !localtrust.Equal(clientProof, localtrust.FabricHello(f.key, clientNonce)) {
		fail()
		return
	}
	serverNonce, err := localtrust.Random(localtrust.NonceSize)
	if err != nil {
		fail()
		return
	}
	challenge := append(append([]byte{}, serverNonce...), localtrust.FabricChallenge(f.key, clientNonce, serverNonce)...)
	if err := fabric.WriteFrame(c, fabric.Frame{Type: fabric.FrameChallenge, Payload: challenge}); err != nil {
		fail()
		return
	}
	fr, err := fabric.ReadFrame(c, fabric.MaxFramePayload)
	if err != nil || fr.Type != fabric.FrameOpen || len(fr.Payload) < localtrust.CapabilitySize+1 || len(fr.Payload) > localtrust.CapabilitySize+fabric.MaxOpenPayload {
		fail()
		return
	}
	open, err := fabric.ParseOpen(fr.Payload[localtrust.CapabilitySize:])
	if err != nil || !f.redeemCapability(fr.Payload[:localtrust.CapabilitySize], open) {
		fail()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	f.mu.Lock()
	f.conns[c] = struct{}{}
	f.mu.Unlock()
	f.opened.Add(1)
	f.lanes <- &fabricLane{conn: c, open: open}
}

func (f *fabricHarness) nextLane(t *testing.T, timeout time.Duration) *fabricLane {
	t.Helper()
	select {
	case l := <-f.lanes:
		return l
	case <-time.After(timeout):
		t.Fatal("timed out waiting for a fabric lane")
		return nil
	}
}

func (f *fabricHarness) close() {
	_ = f.ln.Close()
	f.mu.Lock()
	for c := range f.conns {
		_ = c.Close()
	}
	f.mu.Unlock()
}

// introspectionServer is an h2c-only mock of the delegated .NET check.
type introspectionServer struct {
	t             *testing.T
	ln            net.Listener
	srv           *http.Server
	fabric        *fabricHarness
	key           []byte
	calls         atomic.Int64
	revalidations atomic.Int64
	challenges    atomic.Int64
	localReject   atomic.Int64
	violations    atomic.Int64
	delay         atomic.Int64
	mu            sync.Mutex
	lastAuth      string
	revoked       atomic.Bool
	outage        atomic.Bool
	pending       map[string]introspectionChallenge
}

type introspectionChallenge struct {
	clientNonce []byte
	serverNonce []byte
	expires     time.Time
}

func newIntrospectionServer(t *testing.T, f *fabricHarness) *introspectionServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen introspection: %v", err)
	}
	s := &introspectionServer{t: t, ln: ln, fabric: f, key: append([]byte(nil), f.key...), pending: make(map[string]introspectionChallenge)}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	s.srv = &http.Server{Handler: http.HandlerFunc(s.handle), Protocols: &protocols, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s
}

func (s *introspectionServer) url() string {
	return "http://" + s.ln.Addr().String() + "/introspect"
}

func (s *introspectionServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.srv.Shutdown(ctx); err != nil {
		_ = s.srv.Close()
	}
}

func (s *introspectionServer) lastAuthorization() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuth
}

func (s *introspectionServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 || r.TLS != nil || r.Method != http.MethodPost || r.URL.Path != "/introspect" {
		s.violations.Add(1)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1024))
	rejectLocal := func() {
		s.localReject.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
	}
	single := func(name string) (string, bool) {
		values := r.Header.Values(name)
		if len(values) != 1 {
			return "", false
		}
		return values[0], true
	}
	decode := func(name string) ([]byte, bool) {
		text, ok := single(name)
		if !ok {
			return nil, false
		}
		value, err := localtrust.DecodeExact(text, localtrust.NonceSize)
		return value, err == nil
	}
	phase, ok := single(localtrust.HeaderPhase)
	if !ok {
		rejectLocal()
		return
	}
	switch phase {
	case localtrust.PhaseChallenge:
		clientNonce, hasNonce := decode(localtrust.HeaderNonce)
		proofText, hasProof := single(localtrust.HeaderProof)
		if !hasNonce || !hasProof || len(r.Header.Values("Authorization")) != 0 || string(proofText) == "" {
			rejectLocal()
			return
		}
		proof, err := localtrust.DecodeExact(proofText, localtrust.ProofSize)
		if err != nil || !localtrust.Equal(proof, localtrust.IntrospectChallengeRequest(s.key, "/introspect", clientNonce)) {
			rejectLocal()
			return
		}
		serverNonce, err := localtrust.Random(localtrust.NonceSize)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		s.pending[r.RemoteAddr] = introspectionChallenge{clientNonce: clientNonce, serverNonce: serverNonce, expires: time.Now().Add(time.Duration(localtrust.ChallengeTTL) * time.Second)}
		s.mu.Unlock()
		s.challenges.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(localtrust.HeaderServerNonce, localtrust.Encode(serverNonce))
		w.Header().Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectChallengeReply(s.key, "/introspect", clientNonce, serverNonce)))
		w.WriteHeader(http.StatusOK)
		return
	case localtrust.PhaseAuthenticate:
		auth, hasAuth := single("Authorization")
		authNonceText, hasAuthNonce := single(localtrust.HeaderNonce)
		serverNonceText, hasServerNonce := single(localtrust.HeaderServerNonce)
		proofText, hasProof := single(localtrust.HeaderProof)
		s.mu.Lock()
		pending, exists := s.pending[r.RemoteAddr]
		delete(s.pending, r.RemoteAddr)
		s.mu.Unlock()
		if !hasAuth || !hasAuthNonce || !hasServerNonce || !hasProof || !exists || time.Now().After(pending.expires) {
			rejectLocal()
			return
		}
		authNonce, authNonceErr := localtrust.DecodeExact(authNonceText, localtrust.NonceSize)
		serverNonce, serverNonceErr := localtrust.DecodeExact(serverNonceText, localtrust.NonceSize)
		proof, proofErr := localtrust.DecodeExact(proofText, localtrust.ProofSize)
		if authNonceErr != nil || serverNonceErr != nil || proofErr != nil || !localtrust.Equal(serverNonce, pending.serverNonce) {
			rejectLocal()
			return
		}
		want := localtrust.IntrospectAuthenticateRequest(s.key, "/introspect", pending.clientNonce, pending.serverNonce, authNonce, auth)
		if !localtrust.Equal(proof, want) {
			rejectLocal()
			return
		}
		s.calls.Add(1)
		s.mu.Lock()
		s.lastAuth = auth
		s.mu.Unlock()
		if d := s.delay.Load(); d > 0 {
			select {
			case <-time.After(time.Duration(d)):
			case <-r.Context().Done():
				return
			}
		}
		signedJSON := func(body []byte) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectResponse(s.key, "/introspect", pending.clientNonce, pending.serverNonce, authNonce, body)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}
		switch auth {
		case testValidAuthorization, testValidLowerAuthorization, testSecondAuthorization:
			if s.revoked.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if s.outage.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			sub, jti := "subject-1", "token-1"
			if auth == testSecondAuthorization {
				sub, jti = "subject-2", "token-2"
			}
			capability, err := s.fabric.issueCapability(sub, jti)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			signedJSON([]byte(fmt.Sprintf("{\"active\":true,\"sub\":%q,\"jti\":%q,\"fabricCapability\":%q}", sub, jti, capability)))
		case testGarbageAuthorization:
			signedJSON([]byte("not json"))
		case testUnavailableAuthorization:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
		return
	case localtrust.PhaseRevalidate:
		auth, hasAuth := single("Authorization")
		authNonceText, hasAuthNonce := single(localtrust.HeaderNonce)
		serverNonceText, hasServerNonce := single(localtrust.HeaderServerNonce)
		proofText, hasProof := single(localtrust.HeaderProof)
		s.mu.Lock()
		pending, exists := s.pending[r.RemoteAddr]
		delete(s.pending, r.RemoteAddr)
		s.mu.Unlock()
		if !hasAuth || !hasAuthNonce || !hasServerNonce || !hasProof || !exists || time.Now().After(pending.expires) {
			rejectLocal()
			return
		}
		authNonce, authNonceErr := localtrust.DecodeExact(authNonceText, localtrust.NonceSize)
		serverNonce, serverNonceErr := localtrust.DecodeExact(serverNonceText, localtrust.NonceSize)
		proof, proofErr := localtrust.DecodeExact(proofText, localtrust.ProofSize)
		if authNonceErr != nil || serverNonceErr != nil || proofErr != nil || !localtrust.Equal(serverNonce, pending.serverNonce) {
			rejectLocal()
			return
		}
		want := localtrust.IntrospectRevalidateRequest(s.key, "/introspect", pending.clientNonce, pending.serverNonce, authNonce, auth)
		if !localtrust.Equal(proof, want) {
			rejectLocal()
			return
		}
		s.revalidations.Add(1)
		if d := s.delay.Load(); d > 0 {
			select {
			case <-time.After(time.Duration(d)):
			case <-r.Context().Done():
				return
			}
		}
		if s.outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if s.revoked.Load() || (auth != testValidAuthorization && auth != testValidLowerAuthorization && auth != testSecondAuthorization) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sub, jti := "subject-1", "token-1"
		if auth == testSecondAuthorization {
			sub, jti = "subject-2", "token-2"
		}
		body := []byte(fmt.Sprintf("{\"active\":true,\"sub\":%q,\"jti\":%q}", sub, jti))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(localtrust.HeaderProof, localtrust.Encode(localtrust.IntrospectRevalidateResponse(s.key, "/introspect", pending.clientNonce, pending.serverNonce, authNonce, body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	default:
		rejectLocal()
		return
	}
}

type echoResponse struct {
	Method     string
	RequestURI string
	Host       string
	Header     http.Header
	Body       []byte
}

type testEnv struct {
	t           *testing.T
	srv         *Server
	cfg         Config
	addr        string
	pool        *x509.CertPool
	fabric      *fabricHarness
	intro       *introspectionServer
	origin      *httptest.Server
	logBuf      *syncBuffer
	originHits  atomic.Int64
	echoCalls   atomic.Int64
	echoBytes   atomic.Int64
	streamFirst chan struct{}
	streamOnce  sync.Once
	streamDone  chan struct{}
	releaseOnce sync.Once
}

func (e *testEnv) releaseStream() {
	e.releaseOnce.Do(func() { close(e.streamDone) })
}

func (e *testEnv) handleEcho(w http.ResponseWriter, r *http.Request) {
	e.originHits.Add(1)
	var buf bytes.Buffer
	n, err := io.Copy(&buf, r.Body)
	e.echoBytes.Store(n)
	if err != nil {
		http.Error(w, "body read failed", http.StatusBadRequest)
		return
	}
	e.echoCalls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(echoResponse{Method: r.Method, RequestURI: r.RequestURI, Host: r.Host, Header: r.Header.Clone(), Body: buf.Bytes()})
}

func (e *testEnv) handleRespond(w http.ResponseWriter, r *http.Request) {
	e.originHits.Add(1)
	w.Header().Set("X-Origin", "yes")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, "created\n")
}

func (e *testEnv) handleStream(w http.ResponseWriter, r *http.Request) {
	e.originHits.Add(1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "first\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	e.streamOnce.Do(func() { close(e.streamFirst) })
	select {
	case <-e.streamDone:
	case <-r.Context().Done():
		return
	}
	_, _ = io.WriteString(w, "second\n")
}

func (e *testEnv) handleSlow(w http.ResponseWriter, r *http.Request) {
	e.originHits.Add(1)
	<-r.Context().Done()
}

func newTestEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	certFile, keyFile, pool := newTestCert(t)
	e := &testEnv{
		t:           t,
		pool:        pool,
		streamFirst: make(chan struct{}),
		streamDone:  make(chan struct{}),
	}
	e.fabric = newFabricHarness(t)
	t.Cleanup(e.fabric.close)
	e.intro = newIntrospectionServer(t, e.fabric)
	t.Cleanup(e.intro.close)
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", e.handleEcho)
	mux.HandleFunc("/respond", e.handleRespond)
	mux.HandleFunc("/stream", e.handleStream)
	mux.HandleFunc("/slow", e.handleSlow)
	e.origin = httptest.NewServer(mux)
	t.Cleanup(e.origin.Close)
	t.Cleanup(e.releaseStream)
	e.logBuf = &syncBuffer{}
	cfg := Config{
		Listen:           "127.0.0.1:0",
		CertFile:         certFile,
		KeyFile:          keyFile,
		Origin:           e.origin.URL,
		IntrospectionURL: e.intro.url(),
		FabricAddress:    e.fabric.ln.Addr().String(),
		LocalTrustKey:    append([]byte(nil), e.fabric.key...),
		Logger:           slog.New(slog.NewTextHandler(e.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	e.cfg = srv.cfg
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	e.addr = srv.Addr().String()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return e
}

type h3Client struct {
	env       *testEnv
	conn      *quic.Conn
	tr        *http3.Transport
	cc        *http3.ClientConn
	closeOnce sync.Once
}

func (c *h3Client) close() {
	c.closeOnce.Do(func() {
		_ = c.conn.CloseWithError(quic.ApplicationErrorCode(h3NoError), "test done")
		_ = c.tr.Close()
	})
}

// dialWithTLS performs a real QUIC v1 TLS 1.3 handshake and HTTP/3 setup
// using quic-go as an independent client stack.
func (e *testEnv) dialWithTLS(ctx context.Context, tlsConf *tls.Config, qconf *quic.Config, h3Datagrams bool, additional map[uint64]uint64) (*h3Client, error) {
	conn, err := quic.DialAddr(ctx, e.addr, tlsConf, qconf)
	if err != nil {
		return nil, err
	}
	tr := &http3.Transport{EnableDatagrams: h3Datagrams, AdditionalSettings: additional}
	cc := tr.NewClientConn(conn)
	c := &h3Client{env: e, conn: conn, tr: tr, cc: cc}
	select {
	case <-cc.ReceivedSettings():
		return c, nil
	case <-ctx.Done():
		c.close()
		return nil, ctx.Err()
	}
}

func (e *testEnv) dial(ctx context.Context, quicDatagrams, h3Datagrams bool, additional map[uint64]uint64) (*h3Client, error) {
	tlsConf := &tls.Config{RootCAs: e.pool, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}
	qconf := &quic.Config{
		EnableDatagrams:      quicDatagrams,
		HandshakeIdleTimeout: 4 * time.Second,
		MaxIdleTimeout:       20 * time.Second,
	}
	return e.dialWithTLS(ctx, tlsConf, qconf, h3Datagrams, additional)
}

func (e *testEnv) mustDial(t *testing.T, quicDatagrams, h3Datagrams bool) *h3Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := e.dial(ctx, quicDatagrams, h3Datagrams, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", e.addr, err)
	}
	t.Cleanup(c.close)
	return c
}

func (c *h3Client) do(req *http.Request) (*http.Response, []byte, error) {
	resp, err := c.cc.RoundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp, body, err
}

func (c *h3Client) request(ctx context.Context, method, path string, body []byte, headers map[string]string) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.env.addr+path, rd)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.do(req)
}

// openTS1 sends an extended CONNECT with :protocol=ts1 and the given
// Authorization fields, exactly as supplied (including zero or duplicates).
func (c *h3Client) openTS1(ctx context.Context, authValues ...string) (*http3.RequestStream, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+c.env.addr+"/ts1", nil)
	if err != nil {
		return nil, nil, err
	}
	req.Proto = "ts1"
	req.Header["Authorization"] = authValues
	rs, err := c.cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := rs.SendRequestHeader(req); err != nil {
		rs.CancelRead(quic.StreamErrorCode(h3RequestCanceled))
		rs.CancelWrite(quic.StreamErrorCode(h3RequestCanceled))
		return nil, nil, err
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		return rs, nil, err
	}
	return rs, resp, nil
}

func (c *h3Client) openTS1OK(t *testing.T, ctx context.Context, authValues ...string) (*http3.RequestStream, *http.Response) {
	t.Helper()
	rs, resp, err := c.openTS1(ctx, authValues...)
	if err != nil {
		t.Fatalf("open ts1: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("open ts1: status=%d body=%q", resp.StatusCode, string(body))
	}
	return rs, resp
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i%31)
	}
	return b
}

func ctx5s(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

var _ = fmt.Sprintf
