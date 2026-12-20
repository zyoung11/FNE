//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// configDir returns the directory holding config and cookie files under the user config home
func configDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "FNE"), nil
}

// pickDownloadFolder is unused on Linux because the web UI provides a text input for the path
func pickDownloadFolder() (string, error) {
	return "", fmt.Errorf("folder selection happens in the browser on this platform")
}

// preserveCreationTime is a no-op because Linux creation timestamps cannot be set
func preserveCreationTime(src, dst string) {
}

// openBrowser launches the default browser at the given URL
func openBrowser(url string) error {
	return exec.Command("xdg-open", url).Start()
}

// runtimePlatform returns the platform identifier reported to the web UI
func runtimePlatform() string {
	return "linux"
}

// runApp starts the online download workflow directly because local conversion has no use case on Linux
func runApp() {
	runDownloadModeBrowser()
	clearScreen()
}

// localDefaultPort is the fixed local port so the browser storage stays valid
const localDefaultPort = 47832

// localWebPort returns the fixed local web port
func localWebPort() int { return localDefaultPort }

// runDownloadModeBrowser starts the browser download workflow without local file storage
func runDownloadModeBrowser() {
	status := &downloadStatus{}
	tempDir := serverTempDir()
	_ = os.RemoveAll(tempDir)
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		logError(fmt.Sprintf("create temp dir: %v", err))
		readLine(globalKeyReader, "按回车继续")
		return
	}
	dl := newServerDownloader(tempDir, globalConfig.NameFormat, status)
	srv := newBrowserWebServer(dl, status, webUIIndex(), "browser")
	port, err := srv.StartOn("127.0.0.1", localDefaultPort)
	if err != nil {
		logError(fmt.Sprintf("启动 Web 服务失败 %v", err))
		readLine(globalKeyReader, "按回车继续")
		return
	}
	openBrowser(fmt.Sprintf("http://127.0.0.1:%d", port))
	runDownloadUI(globalKeyReader, status, port)
	srv.Stop()
}

// setFileOrderTime assigns the modification time used to keep playlist order in file managers
func setFileOrderTime(path string, t time.Time) {
	_ = os.Chtimes(path, t, t)
}

// downloadQuitHint returns the bottom hint text for leaving the download mode
func downloadQuitHint() string {
	return "按 q 退出"
}
