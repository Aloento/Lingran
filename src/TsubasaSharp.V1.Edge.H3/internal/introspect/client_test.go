package introspect

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startH2C(t *testing.T, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: handler, Protocols: protocols, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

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

func TestAuthenticate(t *testing.T) {
	const good = "test-secret-one"
	const inactive = "test-secret-two"
	const redirectTarget = "test-secret-three"
	var redirectHits atomic.Int32
	redirectBase := startH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	var lastAuthorization string
	base := startH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.ProtoMinor != 0 || r.TLS != nil {
			t.Errorf("want cleartext HTTP/2, got proto=%s tls=%v", r.Proto, r.TLS != nil)
		}
		if r.Method != http.MethodPost {
			t.Errorf("want POST, got %s", r.Method)
		}
		if r.URL.Path != "/introspect" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		lastAuthorization = r.Header.Get("Authorization")
		switch r.Header.Get("Authorization") {
		case "Bearer " + good:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"active":true,"sub":"sub-1","jti":"tok-1"}`))
		case "Bearer " + inactive:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"active":false}`))
		case "Bearer " + redirectTarget:
			w.Header().Set("Location", redirectBase+"/introspect")
			w.WriteHeader(http.StatusFound)
		case "Bearer redirect-location":
			w.Header().Set("Location", redirectBase+"/introspect")
			w.WriteHeader(http.StatusFound)
		case "Bearer malformed":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{not-json`))
		case "Bearer missing-fields":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"active":true,"sub":"only-sub"}`))
		case "Bearer oversized-body":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", maxResponseBytes+10)))
		case "Bearer server-error":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"tsubasa\"")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	c, err := NewClient(base+"/introspect", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	p, err := c.Authenticate(context.Background(), "Bearer "+good)
	if err != nil || p.Subject != "sub-1" || p.TokenID != "tok-1" {
		t.Fatalf("valid token: %+v %v", p, err)
	}
	if lastAuthorization != "Bearer "+good {
		t.Fatalf("authorization header was not forwarded verbatim")
	}
	// Wrong-length and unknown tokens are both ErrUnauthorized.
	for _, hdr := range []string{"", "Bearer wrong", "Basic abc", "Bearer " + inactive} {
		if _, err := c.Authenticate(context.Background(), hdr); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("hdr %q: want ErrUnauthorized, got %v", hdr, err)
		}
	}
	// Non-2xx, malformed, partial and oversized responses fail closed with a
	// non-ErrUnauthorized error.
	for _, hdr := range []string{"Bearer malformed", "Bearer missing-fields", "Bearer oversized-body", "Bearer server-error"} {
		_, err := c.Authenticate(context.Background(), hdr)
		if err == nil || errors.Is(err, ErrUnauthorized) {
			t.Fatalf("hdr %q: want fail-closed error, got %v", hdr, err)
		}
	}
	// A redirect is not followed and is an error, not an authenticated result.
	for _, hdr := range []string{"Bearer " + redirectTarget, "Bearer redirect-location"} {
		if _, err := c.Authenticate(context.Background(), hdr); err == nil {
			t.Fatalf("hdr %q: redirect must fail", hdr)
		}
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", redirectHits.Load())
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
	c, err := NewClient("http://"+ln.Addr().String()+"/introspect", 500*time.Millisecond)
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
