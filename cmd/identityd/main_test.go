package main

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// freeAddr asks the kernel for an unused loopback port.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestRunServesAndShutsDownOnCancel(t *testing.T) {
	addr := freeAddr(t)
	env := map[string]string{
		"LISTEN_ADDR":       addr,
		"BASE_URL":          "http://" + addr,
		"SCIM_BEARER_TOKEN": "test-scim-token-0123456789abcdef",
		"LOG_LEVEL":         "error",
	}

	// Cancelling this context is what SIGTERM does in main.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, func(key string) string { return env[key] }) }()

	// Wait for the listener.
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("service did not come up on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v after a shutdown signal, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return within 10s of the shutdown signal")
	}

	// The port is released.
	if _, err := http.Get("http://" + addr + "/healthz"); err == nil {
		t.Fatal("the service still answers after shutdown")
	}
}

func TestRunRejectsBadConfiguration(t *testing.T) {
	err := run(context.Background(), func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "SCIM_BEARER_TOKEN") {
		t.Fatalf("error = %v, want one naming the missing SCIM_BEARER_TOKEN", err)
	}
}

func TestRunFailsWhenTheAddressIsTaken(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	env := map[string]string{
		"LISTEN_ADDR":       l.Addr().String(),
		"SCIM_BEARER_TOKEN": "test-scim-token-0123456789abcdef",
		"LOG_LEVEL":         "error",
	}
	done := make(chan error, 1)
	go func() { done <- run(context.Background(), func(key string) string { return env[key] }) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("run returned nil although the port was in use")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run kept going although it could not listen")
	}
}
