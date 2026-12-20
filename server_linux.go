//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// serverDefaultPort is the default port of the shared server mode
const serverDefaultPort = 47831

// serverTempDir returns the temp root of server side downloads
func serverTempDir() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "FNE", "server")
	}
	return "/tmp/fne-server"
}

// runServerMode serves the shared web UI on the given port until interrupted
func runServerMode(port int) int {
	globalConfig = loadConfigOrDefault()
	tempDir := serverTempDir()
	_ = os.RemoveAll(tempDir)
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		logError(fmt.Sprintf("create temp dir: %v", err))
		return 1
	}
	srv := newBrowserWebServer(newServerDownloader(tempDir, globalConfig.NameFormat, nil), nil, webUIIndex(), "server")
	actualPort, err := srv.StartOn("0.0.0.0", port)
	if err != nil {
		logError(fmt.Sprintf("start server: %v", err))
		return 1
	}
	logInfo(fmt.Sprintf("fne server listening on :%d", actualPort))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	logInfo("stopping fne server")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logError(fmt.Sprintf("shutdown server: %v", err))
		return 1
	}
	return 0
}

// installServer writes the fne systemd unit and starts the server service
func installServer(port int) int {
	if os.Geteuid() != 0 {
		logError("install requires root, run with sudo")
		return 1
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		logError("systemd is not available")
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		logError(fmt.Sprintf("find executable: %v", err))
		return 1
	}
	unit := fmt.Sprintf(`[Unit]
Description=fne server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s run --port %d
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, exe, port)
	unitPath := "/etc/systemd/system/fne.service"
	if err := os.WriteFile(unitPath, []byte(unit), 0644); err != nil {
		logError(fmt.Sprintf("write %s: %v", unitPath, err))
		return 1
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "fne"}, {"restart", "fne"}} {
		if out, err := runSystemctl(args...); err != nil {
			logError(fmt.Sprintf("systemctl %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out))))
			return 1
		}
	}
	if out, _ := exec.Command("systemctl", "is-active", "fne").Output(); strings.TrimSpace(string(out)) != "active" {
		logError("fne service is not active after start")
		return 1
	}
	logSuccess("fne server installed")
	return 0
}

// uninstallServer stops and removes the fne systemd unit
func uninstallServer() int {
	if os.Geteuid() != 0 {
		logError("uninstall requires root, run with sudo")
		return 1
	}
	_, _ = runSystemctl("stop", "fne")
	_, _ = runSystemctl("disable", "fne")
	unitPath := "/etc/systemd/system/fne.service"
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		logError(fmt.Sprintf("remove %s: %v", unitPath, err))
		return 1
	}
	_, _ = runSystemctl("daemon-reload")
	logSuccess("fne server uninstalled")
	return 0
}

// runSystemctl runs one systemctl command and returns its combined output
func runSystemctl(args ...string) ([]byte, error) {
	return exec.Command("systemctl", args...).CombinedOutput()
}
