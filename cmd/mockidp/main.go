// Command mockidp runs the mock OpenID Connect provider as a standalone
// server for local demos and for the benchmark.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/mockidp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "mockidp:", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func run() error {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	addr := env("MOCKIDP_LISTEN_ADDR", ":9090")
	issuer := env("MOCKIDP_ISSUER", "http://localhost:9090")
	appURL := strings.TrimRight(env("MOCKIDP_APP_URL", "http://localhost:8080"), "/")

	provider := mockidp.New(mockidp.Options{
		Clients: []mockidp.Client{
			{
				// The web application that signs users in.
				ID:           env("MOCKIDP_CLIENT_ID", "identity-service"),
				Secret:       env("MOCKIDP_CLIENT_SECRET", "local-dev-client-secret"),
				RedirectURIs: []string{appURL + "/auth/callback"},
			},
			{
				// A machine client for calling the API with client_credentials.
				ID:     env("MOCKIDP_API_CLIENT_ID", "reporting-job"),
				Secret: env("MOCKIDP_API_CLIENT_SECRET", "local-dev-api-secret"),
			},
		},
		Users: []mockidp.User{
			{Subject: "00u1alice", Username: "alice", Email: "alice@example.com", Name: "Alice Admin"},
			{Subject: "00u2bob", Username: "bob", Email: "bob@example.com", Name: "Bob Builder"},
		},
		APIAudience: env("MOCKIDP_API_AUDIENCE", "api://identity-service"),
	})
	provider.SetIssuer(issuer)

	mux := http.NewServeMux()
	mux.Handle("/", provider.Handler())
	// Rotating on demand makes it easy to watch the service pick up a new
	// signing key: rotate, fetch a token, call the API.
	mux.HandleFunc("POST /admin/rotate-keys", func(w http.ResponseWriter, _ *http.Request) {
		kid := provider.RotateKey()
		log.Info("signing key rotated", "kid", kid)
		fmt.Fprintf(w, "now signing with kid %s\n", kid)
	})

	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		log.Info("mock identity provider listening", "addr", addr, "issuer", issuer)
		serveErr <- server.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
