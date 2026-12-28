package edge

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestProxyForwardsOrdinaryHTTP3Requests(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)

	// The client cannot select an origin: the authority header is forwarded
	// as Host, but the network destination stays the configured origin.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+env.addr+"/echo?x=1&y=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "edge.example"
	req.Header.Set("X-Test", "value-1")
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-Forwarded-Host", "spoofed.example")
	req.Header.Set("Forwarded", "for=198.51.100.2")
	resp, body, err := c.do(req)
	if err != nil {
		t.Fatalf("GET /echo: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /echo status=%d body=%q", resp.StatusCode, body)
	}
	var echo echoResponse
	if err := json.Unmarshal(body, &echo); err != nil {
		t.Fatalf("decode echo: %v (%q)", err, body)
	}
	if echo.Method != http.MethodGet || echo.RequestURI != "/echo?x=1&y=2" {
		t.Fatalf("origin saw method=%q uri=%q", echo.Method, echo.RequestURI)
	}
	if echo.Host != "edge.example" {
		t.Fatalf("origin Host=%q, want edge.example", echo.Host)
	}
	if got := echo.Header.Get("X-Test"); got != "value-1" {
		t.Fatalf("X-Test=%q", got)
	}
	if got := echo.Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Fatalf("X-Forwarded-For=%q, want only 127.0.0.1", got)
	}
	if got := echo.Header.Get("X-Forwarded-Host"); got != "edge.example" {
		t.Fatalf("X-Forwarded-Host=%q", got)
	}
	if got := echo.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto=%q", got)
	}
	if got := echo.Header.Get("Forwarded"); got != "" {
		t.Fatalf("client Forwarded header was not stripped: %q", got)
	}

	payload := pattern(2048, 7)
	resp, body, err = c.request(ctx, http.MethodPost, "/echo", payload, map[string]string{"Content-Type": "application/octet-stream"})
	if err != nil {
		t.Fatalf("POST /echo: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /echo status=%d body=%q", resp.StatusCode, body)
	}
	echo = echoResponse{}
	if err := json.Unmarshal(body, &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Method != http.MethodPost || !bytes.Equal(echo.Body, payload) {
		t.Fatalf("POST body was not preserved: method=%s bytes=%d", echo.Method, len(echo.Body))
	}
	if got := echo.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type=%q", got)
	}

	resp, body, err = c.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil {
		t.Fatalf("GET /respond: %v", err)
	}
	if resp.StatusCode != http.StatusCreated || string(body) != "created\n" {
		t.Fatalf("origin response status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Origin") != "yes" || resp.Header.Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("origin response headers were not preserved: %v", resp.Header)
	}

	resp, body, err = c.request(ctx, http.MethodGet, "/missing", nil, nil)
	if err != nil {
		t.Fatalf("GET /missing: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("origin 404 not forwarded: status=%d", resp.StatusCode)
	}

	if env.fabric.accepted.Load() != 0 || env.intro.calls.Load() != 0 {
		t.Fatalf("ordinary requests touched auth/fabric: fabric=%d intro=%d", env.fabric.accepted.Load(), env.intro.calls.Load())
	}
}

func TestProxyStreamingResponseIsFlushedBeforeOriginCompletes(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+env.addr+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	type rtResult struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtResult, 1)
	go func() {
		resp, err := c.cc.RoundTrip(req)
		ch <- rtResult{resp, err}
	}()
	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("GET /stream: %v", r.err)
		}
		resp = r.resp
	case <-time.After(2 * time.Second):
		t.Fatal("response headers were not flushed while the origin was still streaming")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	first := make([]byte, len("first\n"))
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, first)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("read first chunk: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first chunk not delivered before origin completion")
	}
	if string(first) != "first\n" {
		t.Fatalf("first chunk=%q", first)
	}
	env.releaseStream()
	rest, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if string(rest) != "second\n" {
		t.Fatalf("rest=%q", rest)
	}
}

func TestProxyRequestBodyLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxRequestBody = 1024 })
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)

	// Known oversized Content-Length is rejected before any origin connect.
	resp, body, err := c.request(ctx, http.MethodPost, "/echo", pattern(2048, 3), nil)
	if err != nil {
		t.Fatalf("oversized POST: %v", err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge || string(body) != "content too large\n" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing no-store/nosniff on 413: %v", resp.Header)
	}
	if env.originHits.Load() != 0 {
		t.Fatalf("origin was contacted for a known oversized request: hits=%d", env.originHits.Load())
	}

	// Exactly at the limit is accepted and forwarded intact.
	payload := pattern(1024, 9)
	resp, body, err = c.request(ctx, http.MethodPost, "/echo", payload, nil)
	if err != nil {
		t.Fatalf("limit POST: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit POST status=%d body=%q", resp.StatusCode, body)
	}
	var echo echoResponse
	if err := json.Unmarshal(body, &echo); err != nil || !bytes.Equal(echo.Body, payload) {
		t.Fatalf("limit POST body not preserved: %v", err)
	}

	// An upload without Content-Length is bounded by MaxBytesReader. The
	// origin must never observe more than the configured byte budget.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+env.addr+"/echo", io.NopCloser(bytes.NewReader(pattern(4096, 5))))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	resp, body, err = c.do(req)
	if err != nil {
		t.Fatalf("unknown-length oversized POST: %v", err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("unknown-length oversize status=%d body=%q", resp.StatusCode, body)
	}
	if got := env.echoBytes.Load(); got > 1024 {
		t.Fatalf("origin observed %d body bytes, limit is 1024", got)
	}
}

func TestProxyMapsOriginTimeoutAndUnavailable(t *testing.T) {
	old := originResponseHeaderTimeout
	originResponseHeaderTimeout = 150 * time.Millisecond
	t.Cleanup(func() { originResponseHeaderTimeout = old })
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)
	resp, body, err := c.request(ctx, http.MethodGet, "/slow", nil, nil)
	if err != nil {
		t.Fatalf("GET /slow: %v", err)
	}
	if resp.StatusCode != http.StatusGatewayTimeout || string(body) != "gateway timeout\n" {
		t.Fatalf("timeout response status=%d body=%q", resp.StatusCode, body)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	env2 := newTestEnv(t, func(cfg *Config) { cfg.Origin = "http://" + deadAddr })
	c2 := env2.mustDial(t, true, true)
	resp, body, err = c2.request(ctx, http.MethodGet, "/echo", nil, nil)
	if err != nil {
		t.Fatalf("GET with closed origin: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway || string(body) != "bad gateway\n" {
		t.Fatalf("unavailable response status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing error response hardening: %v", resp.Header)
	}
}

func TestProxyRequestSlotLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.MaxProxyRequests = 1 })
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+env.addr+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	type rtResult struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtResult, 1)
	go func() {
		resp, err := c.cc.RoundTrip(req)
		ch <- rtResult{resp, err}
	}()
	select {
	case <-env.streamFirst:
	case <-time.After(3 * time.Second):
		t.Fatal("originating stream did not start")
	}
	resp, body, err := c.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil {
		t.Fatalf("second concurrent request: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || string(body) != "service unavailable\n" {
		t.Fatalf("slot limit response status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After=%q", resp.Header.Get("Retry-After"))
	}
	env.releaseStream()
	var first *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("first request: %v", r.err)
		}
		first = r.resp
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not complete after release")
	}
	_, _ = io.ReadAll(first.Body)
	_ = first.Body.Close()
	resp, body, err = c.request(ctx, http.MethodGet, "/respond", nil, nil)
	if err != nil {
		t.Fatalf("request after release: %v", err)
	}
	if resp.StatusCode != http.StatusCreated || string(body) != "created\n" {
		t.Fatalf("after release status=%d body=%q", resp.StatusCode, body)
	}
}

func TestProxyRejectsNonStandardRequestShape(t *testing.T) {
	env := newTestEnv(t, nil)
	c := env.mustDial(t, true, true)
	ctx := ctx5s(t)
	// CONNECT without the ts1 :protocol is not an ordinary proxy request.
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+env.addr+"/ts1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, body, err := c.do(req)
	if err != nil {
		t.Fatalf("plain CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound || string(body) != "not found\n" {
		t.Fatalf("plain CONNECT status=%d body=%q", resp.StatusCode, body)
	}
	if env.fabric.accepted.Load() != 0 || env.intro.calls.Load() != 0 {
		t.Fatal("plain CONNECT reached auth/fabric")
	}
	if strings.Contains(env.logBuf.String(), "test-valid-token") {
		t.Fatal("test authorization value leaked into logs")
	}
}
