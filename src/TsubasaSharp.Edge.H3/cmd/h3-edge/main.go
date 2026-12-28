// Command h3-edge is the single-socket HTTP/3 edge prototype for Tsubasa
// Sharp v1. It reverse-proxies ordinary HTTP/3 requests to a configured
// loopback origin and exposes authenticated RFC 9297 TS1 lanes over an
// extended CONNECT. All configuration is supplied at process start.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"tsubasa.example/v1/edge/h3/internal/edge"
	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "h3-edge:", err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("h3-edge", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: h3-edge [flags]")
		fmt.Fprintln(fs.Output(), "required environment: "+localtrust.EnvKey+"=<32 random bytes, canonical base64url>")
		fmt.Fprintln(fs.Output(), "the local trust key is never accepted as a flag")
		fs.PrintDefaults()
	}
	listen := fs.String("listen", "127.0.0.1:4433", "single UDP listen address (IP literal:port)")
	certFile := fs.String("cert", "", "TLS 1.3 certificate chain file")
	keyFile := fs.String("key", "", "TLS private key file")
	origin := fs.String("origin", "", "controlled loopback HTTP origin, e.g. http://127.0.0.1:8080")
	introspectURL := fs.String("introspect", "", "controlled loopback h2c bearer introspection URL")
	fabricAddress := fs.String("fabric", "", "controlled loopback TCP fabric address")
	maxConnections := fs.Int("max-connections", 0, "maximum concurrent QUIC connections (0 = default 64)")
	maxProxyRequests := fs.Int("max-proxy-requests", 0, "maximum concurrent ordinary proxy requests (0 = default 128)")
	maxAuthRequests := fs.Int("max-auth-requests", 0, "maximum concurrent bearer introspection requests (0 = default 32)")
	maxLanes := fs.Int("max-lanes", 0, "maximum concurrent authenticated TS1 lanes (0 = default 32)")
	maxIncomingStreams := fs.Int("max-incoming-streams", 0, "maximum concurrent client bidirectional streams (0 = default 64)")
	maxDatagramPayload := fs.Int("max-datagram-payload", 0, "maximum TS1 application datagram bytes (0 = default 1200)")
	maxRequestBody := fs.Int64("max-request-body", 0, "maximum proxied request body bytes (0 = default 1 MiB)")
	idleTimeout := fs.Duration("idle-timeout", 0, "QUIC idle timeout (0 = default 30s)")
	handshakeIdleTimeout := fs.Duration("handshake-timeout", 0, "QUIC handshake idle timeout (0 = default 5s)")
	revalidateInterval := fs.Duration("revalidate-interval", 0, "open TS1 bearer revalidation interval (0 = default 1s, range 50ms..5m)")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn or error")
	shutdownOnEOF := fs.Bool("shutdown-on-eof", false, "stop gracefully when standard input closes (for an owning supervisor)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	localKey, err := localtrust.ParseKey(os.Getenv(localtrust.EnvKey))
	if err != nil {
		return fmt.Errorf("%s is required and must be canonical unpadded base64url of 32 non-zero bytes", localtrust.EnvKey)
	}
	cfg := edge.Config{
		Listen:               *listen,
		CertFile:             *certFile,
		KeyFile:              *keyFile,
		Origin:               *origin,
		IntrospectionURL:     *introspectURL,
		FabricAddress:        *fabricAddress,
		LocalTrustKey:        localKey,
		MaxConnections:       *maxConnections,
		MaxProxyRequests:     *maxProxyRequests,
		MaxAuthRequests:      *maxAuthRequests,
		MaxLanes:             *maxLanes,
		MaxIncomingStreams:   *maxIncomingStreams,
		MaxDatagramPayload:   *maxDatagramPayload,
		MaxRequestBody:       *maxRequestBody,
		IdleTimeout:          *idleTimeout,
		HandshakeIdleTimeout: *handshakeIdleTimeout,
		RevalidateInterval:   *revalidateInterval,
		Logger:               logger,
	}
	srv, err := edge.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Start(); err != nil {
		return err
	}
	logger.Info("h3-edge listening", "listen", srv.Addr().String())
	runCtx := ctx
	if *shutdownOnEOF {
		var cancelRun context.CancelFunc
		runCtx, cancelRun = context.WithCancel(ctx)
		defer cancelRun()
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			cancelRun()
		}()
	}
	<-runCtx.Done()
	logger.Info("h3-edge stopping")
	if err := srv.Close(); err != nil {
		return fmt.Errorf("close server: %w", err)
	}
	return nil
}
