package main

import "testing"

// TestAuthBlobRoundTrip preserves credentials through browser storage encoding
func TestAuthBlobRoundTrip(t *testing.T) {
	client := newMemoryNeteaseClient()
	client.cookies["MUSIC_U"] = "token"
	client.cookies["__csrf"] = "csrf"
	restored := clientFromAuthBlob(client.exportAuth())
	if restored == nil {
		t.Fatal("clientFromAuthBlob returned nil")
	}
	if restored.DeviceID() != client.DeviceID() {
		t.Errorf("device id = %q, want %q", restored.DeviceID(), client.DeviceID())
	}
	if restored.cookies["MUSIC_U"] != "token" || restored.cookies["__csrf"] != "csrf" {
		t.Errorf("cookies = %v, want MUSIC_U and __csrf preserved", restored.cookies)
	}
	if clientFromAuthBlob("") != nil || clientFromAuthBlob("not-base64") != nil {
		t.Error("invalid auth blobs must return nil")
	}
}
