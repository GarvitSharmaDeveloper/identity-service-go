// Command identityd is the identity service: an OpenID Connect relying
// party with a bearer-protected API, and a SCIM 2.0 server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/config"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/scim"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/web"
)

func main() {
	// ctx is cancelled on SIGINT or SIGTERM. Everything long-running hangs
	// off it, so one signal unwinds the whole process.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "identityd:", err)
		os.Exit(1)
	}
}

// run is the real main. It returns instead of calling os.Exit so deferred
// cleanup runs, and it takes its context and environment as arguments so a
// test can start the service and shut it down.
func run(ctx context.Context, getenv func(string) string) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg)

	store, err := openStore(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer store.Close()

	var provider *web.OIDC
	if cfg.OIDCEnabled() {
		// One client for discovery, JWKS and token calls. The timeout
		// bounds how long a slow provider can hold a request here.
		httpClient := &http.Client{Timeout: 10 * time.Second}
		provider, err = connectOIDC(ctx, cfg, httpClient, log)
		if err != nil {
			return err
		}
		log.Info("OIDC provider discovered", "issuer", provider.Client.Provider.Issuer, "api_audience", cfg.APIAudience)
	} else {
		log.Warn("OIDC_ISSUER is not set: login and the bearer-protected API are disabled, SCIM only")
	}

	app := web.New(cfg, log, store, provider)
	go app.RunJanitor(ctx, time.Minute)

	server := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: app.Handler(),
		// Without these a client that opens a connection and sends nothing
		// holds a goroutine and a file descriptor forever.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	serveErr := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.ListenAddr, "base_url", cfg.BaseURL)
		serveErr <- server.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		// ListenAndServe only returns on its own when it failed to start
		// or the listener broke.
		return err
	case <-ctx.Done():
		log.Info("shutdown signal received, draining connections")
	}

	// Stop accepting new connections and give in-flight requests time to
	// finish. The store is closed afterwards by the deferred Close.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	log.Info("stopped cleanly")
	return nil
}

// connectOIDC runs discovery, retrying for about half a minute. At boot
// the provider may not be reachable yet: under docker compose it starts
// alongside this process, and a real provider can have a bad moment.
// Failing fast after that is deliberate; a service that cannot validate
// tokens should not pretend to be up.
func connectOIDC(ctx context.Context, cfg config.Config, httpClient *http.Client, log *slog.Logger) (*web.OIDC, error) {
	const attempts = 15
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var provider *web.OIDC
		if provider, err = web.ConnectOIDC(ctx, cfg, httpClient); err == nil {
			return provider, nil
		}
		log.Warn("OIDC discovery failed", "attempt", attempt, "of", attempts, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, err
}

func newLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}

func openStore(ctx context.Context, cfg config.Config, log *slog.Logger) (scim.Store, error) {
	if cfg.DatabaseURL == "" {
		log.Warn("DATABASE_URL is not set: using the in-memory store, data is lost on restart")
		return scim.NewMemoryStore(), nil
	}
	store, err := scim.NewPGStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	log.Info("connected to PostgreSQL")
	return store, nil
}
