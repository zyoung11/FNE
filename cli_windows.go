//go:build windows

package main

// handleCLI reports no CLI commands on Windows
func handleCLI(_ []string) (int, bool) {
	return 0, false
}
