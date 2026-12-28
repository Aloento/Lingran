package introspect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

func TestValidateURL(t *testing.T) {
	good := []string{
		"http://127.0.0.1:8080/introspect",
		"http://127.42.0.1/introspect",
		"http://[::1]:8080/introspect",
		"http://127.0.0.1:8080/",
	}
	for _, raw := range good {
		if err := ValidateURL(raw); err != nil {
			t.Fatalf("ValidateURL(%q): %v", raw, err)
		}
	}
	bad := []string{
		"",
		"https://127.0.0.1:8080/introspect",
		"http://localhost:8080/introspect",
		"http://192.0.2.1:8080/introspect",
		"http://10.0.0.1:8080/introspect",
		"http://127.0.0.1:8080",
		"http://127.0.0.1:8080/introspect?x=1",
		"http://127.0.0.1:8080/introspect#frag",
		"http://user:pass@127.0.0.1:8080/introspect",
		"http://127.0.0.1:0/introspect",
		"http://127.0.0.1:70000/introspect",
		"http://127.0.0.1:abc/introspect",
		"http://127.0.0.1:8080/introspect%00",
	}
	for _, raw := range bad {
		if err := ValidateURL(raw); err == nil {
			t.Fatalf("ValidateURL(%q): want error", raw)
		}
	}
}

const (
	goodAuthorization        = "Bearer synthetic-one"
	secondGoodAuthorization  = "bearer synthetic-two"
	inactiveAuthorization    = "Bearer synthetic-inactive"
	malformedAuthorization   = "Bearer synthetic-malformed"
	missingFieldsAuth        = "Bearer synthetic-missing-fields"
	oversizedAuthorization   = "Bearer synthetic-oversized"
	serverErrorAuthorization = "Bearer synthetic-server-error"
	badProofAuthorization    = "Bearer synthetic-bad-proof"
	missingProofAuth         = "Bearer synthetic-missing-proof"
	trailingJSONAuth         = "Bearer synthetic-trailing-json"
	unknownFieldAuth         = "Bearer synthetic-unknown-field"
	redirectAuthorization    = "Bearer synthetic-redirect"
)

type syntheticPending struct {
	clientNonce []byte
	serverNonce []byte
	expires     time.Time
}

// syntheticIntrospectionServer implements the same two-request proof exchange
// and single-use capability issuance as the .NET bridge for client unit tests.
type syntheticIntrospectionServer struct {
	ln         net.Listener
	srv        *http.Server
	key        []byte
	mu         sync.Mutex
	pending    map[string]syntheticPending
	lastAuth   string
	issued     [][]byte
	calls      atomic.Int64
	challenges atomic.Int64
	rejects    atomic.Int64
	authSeen   atomic.Int64
	redirected atomic.Int64
	inFlight   atomic.Int64
	maxFlight  atomic.Int64
	delay      atomic.Int64
	tamper     atomic.Bool
}

func newSyntheticIntrospectionServer(t *testing.T, key []byte) *syntheticIntrospectionServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &syntheticIntrospectionServer{ln: ln, key: append([]byte(nil), key...), pending: make(map[string]syntheticPending)}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	s.srv = &http.Server{Handler: http.HandlerFunc(s.handle), Protocols: &protocols, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

func (s *syntheticIntrospectionServer) url() string {
	return "http://" + s.ln.Addr().String() + "/introspect"
}

func (s *syntheticIntrospectionServer) lastAuthorization() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuth
}

func singleTestValue(h http.Header, name string) (string, bool) {
	values := h.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return values[0], true
}

func decodeTestValue(h http.Header, name string, n int) ([]byte, bool) {
	text, ok := singleTestValue(h, name)
	if !ok {
		return nil, false
	}
	value, err := localtrust.DecodeExact(text, n)
	return value, err == nil
}

func (s *syntheticIntrospectionServer) reject(w http.ResponseWriter) {
	s.rejects.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
}

func (s *syntheticIntrospectionServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/redirect-target" {
		s.redirected.Add(1)
		http.NotFound(w, r)
		return
	}
	if r.ProtoMajor != 2 || r.TLS != nil || r.Method != http.MethodPost || r.URL.Path != "/introspect" {
		http.NotFound(w, r)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1024))
	if len(r.Header.Values("Authorization")) != 0 {
		s.authSeen.Add(1)
	}
	phase, ok := singleTestValue(r.Header, localtrust.HeaderPhase)
	if !ok {
		s.reject(w)
		return
	}
	switch phase {
	case localtrust.PhaseChallenge:
		clientNonce, nonceOK := decodeTestValue(r.Header, localtrust.HeaderNonce, localtrust.NonceSize)
		proof, proofOK := decodeTestValue(r.Header, localtrust.HeaderProof, localtrust.ProofSize)
		if !nonceOK || !proofOK || len(r.Header.Values("Authorization")) != 0 ||
			!localtrust.Equal(proof, localtrust.IntrospectChallengeRequest(s.key, r.URL.Path, clientNonce)) {
			s.reject(w)
			return
		}
		serverNonce, err := localtrust.Random(localtrust.NonceSize)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		s.pending[r.RemoteAddr] = syntheticPending{clientNonce: clientNonce, serverNonce: serverNonce, expires: time.Now().Add(time.Duration(localtrust.ChallengeTTL) * time.Second)}
		s.mu.Unlock()
		s.challenges.Add(1)
		reply := localtrust.IntrospectChallengeReply(s.key, r.URL.Path, clientNonce, serverNonce)
		if s.tamper.Load() {
			reply[0] ^= 0x01
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", "0")
		w.Header().Set(localtrust.HeaderServerNonce, localtrust.Encode(serverNonce))
		w.Header().Set(localtrust.HeaderProof, localtrust.Encode(reply))
		w.WriteHeader(http.StatusOK)
	case localtrust.PhaseAuthenticate:
		auth, authOK := singleTestValue(r.Header, "Authorization")
		authNonce, authNonceOK := decodeTestValue(r.Header, localtrust.HeaderNonce, localtrust.NonceSize)
		serverNonce, serverNonceOK := decodeTestValue(r.Header, localtrust.HeaderServerNonce, localtrust.NonceSize)
		proof, proofOK := decodeTestValue(r.Header, localtrust.HeaderProof, localtrust.ProofSize)
		s.mu.Lock()
		pending, exists := s.pending[r.RemoteAddr]
		delete(s.pending, r.RemoteAddr)
		s.mu.Unlock()
		if !authOK || !authNonceOK || !serverNonceOK || !proofOK || !exists || time.Now().After(pending.expires) ||
			!localtrust.Equal(serverNonce, pending.serverNonce) ||
			!localtrust.Equal(proof, localtrust.IntrospectAuthenticateRequest(s.key, r.URL.Path, pending.clientNonce, serverNonce, authNonce, auth)) {
			s.reject(w)
			return
		}
		s.calls.Add(1)
		s.mu.Lock()
		s.lastAuth = auth
		s.mu.Unlock()
		inFlight := s.inFlight.Add(1)
		defer s.inFlight.Add(-1)
		for {
			previous := s.maxFlight.Load()
			if inFlight <= previous || s.maxFlight.CompareAndSwap(previous, inFlight) {
				break
			}
		}
		if d := s.delay.Load(); d > 0 {
			select {
			case <-time.After(time.Duration(d)):
			case <-r.Context().Done():
				return
			}
		}
		signed := func(status int, body []byte, includeProof bool) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
			if includeProof {
				responseProof := localtrust.IntrospectResponse(s.key, r.URL.Path, pending.clientNonce, pending.serverNonce, authNonce, body)
				if auth == badProofAuthorization {
					responseProof[0] ^= 0x01
				}
				w.Header().Set(localtrust.HeaderProof, localtrust.Encode(responseProof))
			}
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}
		switch auth {
		case goodAuthorization, secondGoodAuthorization:
			capability, err := localtrust.Random(localtrust.CapabilitySize)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			s.mu.Lock()
			s.issued = append(s.issued, append([]byte(nil), capability...))
			s.mu.Unlock()
			signed(http.StatusOK, []byte(fmt.Sprintf("{\"active\":true,\"sub\":\"sub-1\",\"jti\":\"tok-1\",\"fabricCapability\":%q}", localtrust.Encode(capability))), true)
		case inactiveAuthorization:
			w.WriteHeader(http.StatusUnauthorized)
		case malformedAuthorization:
			signed(http.StatusOK, []byte("{not-json"), true)
		case missingFieldsAuth:
			signed(http.StatusOK, []byte(`{"active":true,"sub":"only-sub"}`), true)
		case unknownFieldAuth:
			signed(http.StatusOK, []byte(`{"active":true,"sub":"sub-1","jti":"tok-1","fabricCapability":"`+localtrust.Encode(make([]byte, localtrust.CapabilitySize))+`","extra":1}`), true)
		case oversizedAuthorization:
			signed(http.StatusOK, []byte(strings.Repeat("x", maxResponseBytes+10)), false)
		case serverErrorAuthorization:
			w.WriteHeader(http.StatusServiceUnavailable)
		case badProofAuthorization:
			signed(http.StatusOK, validSyntheticBody("sub-1", "tok-1"), true)
		case missingProofAuth:
			signed(http.StatusOK, validSyntheticBody("sub-1", "tok-1"), false)
		case trailingJSONAuth:
			signed(http.StatusOK, append(validSyntheticBody("sub-1", "tok-1"), []byte(` {}`)...), true)
		case redirectAuthorization:
			w.Header().Set("Location", "http://"+s.ln.Addr().String()+"/redirect-target")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	default:
		s.reject(w)
	}
}

func validSyntheticBody(subject, tokenID string) []byte {
	capability := make([]byte, localtrust.CapabilitySize)
	return []byte(fmt.Sprintf("{\"active\":true,\"sub\":%q,\"jti\":%q,\"fabricCapability\":%q}", subject, tokenID, localtrust.Encode(capability)))
}

func newTestClient(t *testing.T, endpoint string, key []byte) *Client {
	t.Helper()
	c, err := NewClient(endpoint, 3*time.Second, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestNewClientRequiresValidKey(t *testing.T) {
	for i, key := range [][]byte{nil, []byte{1}, make([]byte, localtrust.KeySize), make([]byte, localtrust.KeySize+1)} {
		if _, err := NewClient("http://127.0.0.1:1/introspect", time.Second, key); err == nil {
			t.Fatalf("case %d: NewClient accepted invalid key", i)
		}
	}
}

func TestAuthenticate(t *testing.T) {
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := newSyntheticIntrospectionServer(t, key)
	c := newTestClient(t, srv.url(), key)
	p, err := c.Authenticate(context.Background(), goodAuthorization)
	if err != nil || p.Subject != "sub-1" || p.TokenID != "tok-1" || len(p.Capability) != localtrust.CapabilitySize {
		t.Fatalf("valid token: %+v %v", p, err)
	}
	if srv.lastAuthorization() != goodAuthorization || srv.calls.Load() != 1 {
		t.Fatalf("authorization not forwarded verbatim or calls=%d", srv.calls.Load())
	}
	p2, err := c.Authenticate(context.Background(), secondGoodAuthorization)
	if err != nil || p2.TokenID != "tok-1" {
		t.Fatalf("second valid token: %+v %v", p2, err)
	}
	if string(p.Capability) == string(p2.Capability) {
		t.Fatal("capabilities were not unique per successful authentication")
	}
	// Empty, unknown, basic-scheme, and inactive values are uniformly rejected.
	// The empty value fails locally; the non-empty values complete the local
	// handshake and are rejected by the synthetic endpoint.
	callsBefore := srv.calls.Load()
	for _, hdr := range []string{"", "Bearer wrong", "Basic abc", inactiveAuthorization} {
		if _, err := c.Authenticate(context.Background(), hdr); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("hdr %q: want ErrUnauthorized, got %v", hdr, err)
		}
	}
	if srv.calls.Load() != callsBefore+3 {
		t.Fatalf("expected three authenticated POSTs for the non-empty rejected token values, got %d", srv.calls.Load()-callsBefore)
	}
	// Non-2xx, malformed, partial, oversized, replayed/tampered and redirected
	// responses all fail closed with an error other than ErrUnauthorized.
	for _, hdr := range []string{malformedAuthorization, missingFieldsAuth, unknownFieldAuth, oversizedAuthorization, serverErrorAuthorization, badProofAuthorization, missingProofAuth, trailingJSONAuth, redirectAuthorization} {
		_, err := c.Authenticate(context.Background(), hdr)
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("hdr %q: want fail-closed error, got %v", hdr, err)
		}
	}
	if srv.redirected.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", srv.redirected.Load())
	}
	if srv.authSeen.Load() != srv.calls.Load() {
		t.Fatalf("Authorization was sent on non-authenticate requests: seen=%d calls=%d", srv.authSeen.Load(), srv.calls.Load())
	}
}

func TestAuthenticateWrongKeyDoesNotSendCredential(t *testing.T) {
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := newSyntheticIntrospectionServer(t, key)
	c := newTestClient(t, srv.url(), otherKey)
	_, err = c.Authenticate(context.Background(), goodAuthorization)
	if err == nil {
		t.Fatal("Authenticate succeeded with the wrong local key")
	}
	if srv.challenges.Load() != 0 || srv.calls.Load() != 0 {
		t.Fatalf("wrong key was not rejected in the challenge phase: challenges=%d calls=%d", srv.challenges.Load(), srv.calls.Load())
	}
	if srv.authSeen.Load() != 0 {
		t.Fatal("the Authorization field was sent before endpoint authentication")
	}
	if strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), localtrust.Encode(otherKey)) {
		t.Fatalf("error leaked credential or key: %v", err)
	}
}

func TestAuthenticateRejectsTamperedServerChallenge(t *testing.T) {
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := newSyntheticIntrospectionServer(t, key)
	srv.tamper.Store(true)
	c := newTestClient(t, srv.url(), key)
	if _, err := c.Authenticate(context.Background(), goodAuthorization); err == nil {
		t.Fatal("Authenticate accepted a tampered server proof")
	}
	if srv.challenges.Load() != 1 || srv.authSeen.Load() != 0 || srv.calls.Load() != 0 {
		t.Fatalf("tampered challenge proceeded: challenges=%d authSeen=%d calls=%d", srv.challenges.Load(), srv.authSeen.Load(), srv.calls.Load())
	}
}

func TestAuthenticateFailureDoesNotLeakCredential(t *testing.T) {
	// A server that immediately closes connections exercises transport errors.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient("http://"+ln.Addr().String()+"/introspect", 500*time.Millisecond, key)
	if err != nil {
		t.Fatal(err)
	}
	syntheticInput := "runtime-" + strings.Repeat("q", 43)
	_, err = c.Authenticate(context.Background(), "Bearer "+syntheticInput)
	if err == nil {
		t.Fatal("want transport error")
	}
	if strings.Contains(err.Error(), syntheticInput) || strings.Contains(err.Error(), "runtime-") {
		t.Fatalf("credential leaked into error: %v", err)
	}
}

func TestAuthenticateConcurrentCallsAreSerialized(t *testing.T) {
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := newSyntheticIntrospectionServer(t, key)
	srv.delay.Store(int64(25 * time.Millisecond))
	c := newTestClient(t, srv.url(), key)
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	caps := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := c.Authenticate(context.Background(), goodAuthorization)
			if err != nil {
				errs <- err
				return
			}
			caps <- localtrust.Encode(p.Capability)
		}()
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent Authenticate calls did not complete")
	}
	close(errs)
	close(caps)
	for err := range errs {
		t.Fatalf("concurrent Authenticate: %v", err)
	}
	unique := make(map[string]bool)
	for capability := range caps {
		if unique[capability] {
			t.Fatal("concurrent calls returned a duplicate capability")
		}
		unique[capability] = true
	}
	if len(unique) != workers || srv.calls.Load() != workers || srv.challenges.Load() != workers {
		t.Fatalf("completed=%d calls=%d challenges=%d, want %d each", len(unique), srv.calls.Load(), srv.challenges.Load(), workers)
	}
	if srv.maxFlight.Load() != 1 {
		t.Fatalf("h2c exchanges interleaved: max in-flight calls=%d", srv.maxFlight.Load())
	}
}
