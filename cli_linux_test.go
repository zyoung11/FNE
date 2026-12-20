//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestDispatchCLI covers the Linux CLI dispatch table
func TestDispatchCLI(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantCode    int
		wantHandled bool
		wantOut     string
		wantErr     string
	}{
		{name: "no args", args: nil, wantCode: 0, wantHandled: false},
		{name: "help", args: []string{"help"}, wantCode: 0, wantHandled: true, wantOut: "USAGE:"},
		{name: "short help", args: []string{"-h"}, wantCode: 0, wantHandled: true, wantOut: "USAGE:"},
		{name: "long help", args: []string{"--help"}, wantCode: 0, wantHandled: true, wantOut: "USAGE:"},
		{name: "version", args: []string{"version"}, wantCode: 0, wantHandled: true, wantOut: cliVersion},
		{name: "short version", args: []string{"-v"}, wantCode: 0, wantHandled: true, wantOut: cliVersion},
		{name: "capital version", args: []string{"-V"}, wantCode: 0, wantHandled: true, wantOut: cliVersion},
		{name: "unknown", args: []string{"foo"}, wantCode: 2, wantHandled: true, wantErr: "unknown command"},
		{name: "extra args", args: []string{"help", "extra"}, wantCode: 2, wantHandled: true, wantErr: "wrong number of arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, handled := dispatchCLI(tt.args, &stdout, &stderr)
			if code != tt.wantCode || handled != tt.wantHandled {
				t.Errorf("dispatchCLI(%v) = (%d, %v), want (%d, %v)", tt.args, code, handled, tt.wantCode, tt.wantHandled)
			}
			if tt.wantOut != "" && !strings.Contains(stdout.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want substring %q", stdout.String(), tt.wantOut)
			}
			if tt.wantErr != "" && !strings.Contains(stderr.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want substring %q", stderr.String(), tt.wantErr)
			}
		})
	}
}
