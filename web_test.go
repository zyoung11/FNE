//go:build linux

package main

import (
	"net/http"
	"testing"
)

// TestStartOnReusesFixedPort checks a stopped server frees its fixed port
func TestStartOnReusesFixedPort(t *testing.T) {
	first := newBrowserWebServer(newServerDownloader(t.TempDir(), "artist - title", nil), nil, "", "browser")
	port, err := first.StartOn("127.0.0.1", localDefaultPort)
	if err != nil {
		t.Fatalf("first StartOn: %v", err)
	}
	if port != localDefaultPort {
		t.Fatalf("first port = %d, want %d", port, localDefaultPort)
	}
	resp, err := http.Get("http://127.0.0.1:" + itoa(port) + "/api/status")
	if err != nil {
		t.Fatalf("status request: %v", err)
	}
	resp.Body.Close()
	first.Stop()
	second := newBrowserWebServer(newServerDownloader(t.TempDir(), "artist - title", nil), nil, "", "browser")
	defer second.Stop()
	if _, err := second.StartOn("127.0.0.1", localDefaultPort); err != nil {
		t.Fatalf("second StartOn: %v", err)
	}
}

// itoa formats a small integer without importing strconv in tests
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
