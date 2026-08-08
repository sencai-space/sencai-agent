package logshipper

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
)

func TestHasCapability(t *testing.T) {
	caps := []string{"monitor", "log_shipping:app"}
	if !hasCapability(caps, "log_shipping:app") {
		t.Fatal("expected log_shipping:app to be found")
	}
	if hasCapability(caps, "log_shipping:system") {
		t.Fatal("expected log_shipping:system to be absent")
	}
	if hasCapability(nil, "log_shipping:app") {
		t.Fatal("expected nil capability slice to never match")
	}
}

// writeLogFile creates a small log file whose mtime is guaranteed to be
// after the zero-value lastRun CollectFiles compares against, so shipOnce's
// file-based collection path always finds it when app capability is granted.
func writeLogFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write log file: %v", err)
	}
	return path
}

// countingLokiServer returns a test HTTP server standing in for Loki and a
// pointer to the number of POST /loki/api/v1/push requests it received.
func countingLokiServer(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/push" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		count++
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &count
}

func TestShipOnce_DisabledSkipsPush(t *testing.T) {
	srv, count := countingLokiServer(t)

	dir := t.TempDir()
	writeLogFile(t, dir, "app.log", "line one\n")

	cfg := &config.Config{
		LogShippingEnabled: false, // explicitly off
		LokiURL:            srv.URL,
		LogFilePatterns:    []string{filepath.Join(dir, "*.log")},
		Capabilities:       []string{"log_shipping:app", "log_shipping:system"},
	}

	shipOnce(context.Background(), cfg, time.Time{})

	if *count != 0 {
		t.Fatalf("expected no push while log_shipping_enabled=false, got %d", *count)
	}
}

func TestShipOnce_NoCapabilityGrantedSkipsPush(t *testing.T) {
	srv, count := countingLokiServer(t)

	dir := t.TempDir()
	writeLogFile(t, dir, "app.log", "line one\n")

	cfg := &config.Config{
		LogShippingEnabled: true,
		LokiURL:            srv.URL,
		LogFilePatterns:    []string{filepath.Join(dir, "*.log")},
		Capabilities:       []string{"monitor"}, // neither log_shipping:app nor :system
	}

	shipOnce(context.Background(), cfg, time.Time{})

	if *count != 0 {
		t.Fatalf("expected no push without a log_shipping capability grant, got %d", *count)
	}
}

func TestShipOnce_AppCapabilityShipsFileEntries(t *testing.T) {
	srv, count := countingLokiServer(t)

	dir := t.TempDir()
	writeLogFile(t, dir, "app.log", "hello from app.log\n")

	cfg := &config.Config{
		LogShippingEnabled: true,
		LokiURL:            srv.URL,
		LogFilePatterns:    []string{filepath.Join(dir, "*.log")},
		Capabilities:       []string{"log_shipping:app"}, // system NOT granted
	}

	shipOnce(context.Background(), cfg, time.Time{})

	if *count != 1 {
		t.Fatalf("expected exactly one push with log_shipping:app granted and matching files, got %d", *count)
	}
}

func TestShipOnce_UpdatesLastRun(t *testing.T) {
	srv, _ := countingLokiServer(t)
	cfg := &config.Config{
		LogShippingEnabled: true,
		LokiURL:            srv.URL,
		Capabilities:       nil,
	}

	before := time.Now()
	got := shipOnce(context.Background(), cfg, time.Time{})
	if got.Before(before) {
		t.Fatalf("expected lastRun to advance to roughly now, got %v (before test start %v)", got, before)
	}
}

func TestShipOnce_DisabledDoesNotAdvanceLastRun(t *testing.T) {
	srv, _ := countingLokiServer(t)
	cfg := &config.Config{
		LogShippingEnabled: false,
		LokiURL:            srv.URL,
	}

	zero := time.Time{}
	got := shipOnce(context.Background(), cfg, zero)
	if !got.Equal(zero) {
		t.Fatalf("expected lastRun to remain unchanged while disabled, got %v", got)
	}
}

func TestRunShipper_ReturnsImmediatelyWithoutLokiURL(t *testing.T) {
	done := make(chan struct{})
	go func() {
		RunShipper(context.Background(), &config.Config{LokiURL: ""})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunShipper did not return immediately for an empty LokiURL")
	}
}

func TestRunShipper_ReturnsImmediatelyWithNilConfig(t *testing.T) {
	done := make(chan struct{})
	go func() {
		RunShipper(context.Background(), nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunShipper did not return immediately for a nil config")
	}
}
