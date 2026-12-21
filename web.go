package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/skip2/go-qrcode"
)

// webUIFS holds the embedded web UI files
//
//go:embed webui
var webUIFS embed.FS

// webUIIndex returns the single page HTML with template placeholders
func webUIIndex() string {
	data, err := fs.ReadFile(webUIFS, "webui/index.html")
	if err != nil {
		return ""
	}
	return string(data)
}

// webUIStatic serves the static web UI files without caching
func webUIStatic() http.Handler {
	sub, _ := fs.Sub(webUIFS, "webui")
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})
}

// playlistConverter runs local file conversion for a chosen playlist
type playlistConverter interface {
	Start(client *neteaseClient, name string, ids []int64) error
	Current() *downloadJob
}

// webServer hosts the browser UI for the online download mode
type webServer struct {
	dl        *downloader
	converter playlistConverter
	status    *downloadStatus
	html      string
	mode      string
	serverDl  *serverDownloader
	mu        sync.Mutex
	srv       *http.Server
	port      int
}

// clientContextKey carries the request scoped client of browser modes
type clientContextKey struct{}

// isBrowserMode reports whether downloads are delivered through the browser
func (s *webServer) isBrowserMode() bool {
	return s.mode == "server" || s.mode == "browser"
}

// clientFor returns the request scoped client built from browser storage
func (s *webServer) clientFor(r *http.Request) *neteaseClient {
	if client, ok := r.Context().Value(clientContextKey{}).(*neteaseClient); ok && client != nil {
		return client
	}
	return newMemoryNeteaseClient()
}

// deviceIDFromHeader returns the browser stored device id of the request
func deviceIDFromHeader(r *http.Request) string {
	if client := clientFromAuthBlob(r.Header.Get("X-FNE-Auth")); client != nil {
		return client.DeviceID()
	}
	return ""
}

// bufferedResponseWriter captures a response so credential updates can join it
type bufferedResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

// Header returns the buffered response headers
func (w *bufferedResponseWriter) Header() http.Header { return w.header }

// WriteHeader records the response status code
func (w *bufferedResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

// Write appends data to the buffered response body
func (w *bufferedResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

// authMiddleware rebuilds the client from browser storage and returns credential updates
func (s *webServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := clientFromAuthBlob(r.Header.Get("X-FNE-Auth"))
		if client == nil {
			client = newMemoryNeteaseClient()
			client.dirty = true
		}
		bw := &bufferedResponseWriter{header: make(http.Header)}
		next.ServeHTTP(bw, r.WithContext(context.WithValue(r.Context(), clientContextKey{}, client)))
		if client.dirty {
			bw.header.Set("X-FNE-Auth", client.exportAuth())
		}
		for key, values := range bw.header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		if bw.status == 0 {
			bw.status = http.StatusOK
		}
		w.WriteHeader(bw.status)
		_, _ = w.Write(bw.body.Bytes())
	})
}

// newWindowsWebServer prepares the API routes for the Windows folder download mode
func newWindowsWebServer(dl *downloader, status *downloadStatus, html string) *webServer {
	return &webServer{dl: dl, status: status, html: html, mode: "windows"}
}

// newConvertWebServer prepares the API routes for the playlist conversion mode
func newConvertWebServer(converter playlistConverter, status *downloadStatus, html string) *webServer {
	return &webServer{converter: converter, status: status, html: html, mode: "convert"}
}

// newBrowserWebServer prepares the API routes for a browser credential mode
func newBrowserWebServer(dl *serverDownloader, status *downloadStatus, html, mode string) *webServer {
	return &webServer{serverDl: dl, status: status, html: html, mode: mode}
}

// Start binds a random local port and serves the UI in the background
func (s *webServer) Start() (int, error) {
	return s.StartOn("127.0.0.1", 0)
}

// StartOn binds the given host and port and serves the UI in the background
func (s *webServer) StartOn(host string, port int) (int, error) {
	listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	s.port = listener.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.Handle("GET /", webUIStatic())
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/playlists", s.handlePlaylists)
	mux.HandleFunc("GET /api/playlist", s.handlePlaylist)
	mux.HandleFunc("POST /api/convert/start", s.handleConvertStart)
	mux.HandleFunc("POST /api/login/qr", s.handleLoginQR)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/login/check", s.handleLoginCheck)
	mux.HandleFunc("GET /api/qr.png", s.handleQRImage)
	mux.HandleFunc("GET /api/search", s.handleSearch)
	mux.HandleFunc("GET /api/suggest", s.handleSuggest)
	mux.HandleFunc("GET /api/hot", s.handleHot)
	mux.HandleFunc("GET /api/album", s.handleAlbum)
	mux.HandleFunc("GET /api/artist-albums", s.handleArtistAlbums)
	mux.HandleFunc("POST /api/check", s.handleCheck)
	mux.HandleFunc("POST /api/download", s.handleDownload)
	mux.HandleFunc("GET /api/job", s.handleJob)
	mux.HandleFunc("POST /api/pick-folder", s.handlePickFolder)
	outer := http.NewServeMux()
	outer.HandleFunc("GET /api/job/file", s.handleJobFile)
	outer.Handle("/", s.authMiddleware(mux))
	s.srv = &http.Server{Handler: outer}
	go s.srv.Serve(listener)
	return s.port, nil
}

// Stop shuts the HTTP server down
func (s *webServer) Stop() {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
}

// Shutdown drains the HTTP server before returning
func (s *webServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// writeJSON serializes a response object as JSON
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// writeError serializes an error response
func writeError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	writeJSON(w, map[string]any{"error": msg})
}

// handleIndex serves the embedded single page UI with the correct initial view
func (s *webServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	html := strings.ReplaceAll(s.html, "{{MODE}}", s.mode)
	if s.clientFor(r).LoggedIn() && s.mode == "convert" {
		html = strings.ReplaceAll(html, "{{INIT_LISTS}}", " active")
	} else {
		html = strings.ReplaceAll(html, "{{INIT_HOME}}", " active")
	}
	html = strings.ReplaceAll(html, "{{INIT_LOGIN}}", "")
	html = strings.ReplaceAll(html, "{{INIT_HOME}}", "")
	html = strings.ReplaceAll(html, "{{INIT_SEARCH}}", "")
	html = strings.ReplaceAll(html, "{{INIT_LISTS}}", "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, html)
}

// handlePlaylists returns the playlists of the logged in account
func (s *webServer) handlePlaylists(w http.ResponseWriter, r *http.Request) {
	playlists, err := s.clientFor(r).UserPlaylists()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"playlists": playlists})
}

// handlePlaylist returns one playlist with its tracks in playlist order
func (s *webServer) handlePlaylist(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	playlist, ids, err := s.clientFor(r).PlaylistDetail(id)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	meta, qualities, err := s.clientFor(r).songsDetail(ids)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	songs := make([]songItem, 0, len(ids))
	for _, trackID := range ids {
		if item, ok := meta[trackID]; ok {
			downloadable := len(qualities[trackID].Levels) > 0
			item.Ok = &downloadable
			songs = append(songs, item)
		} else {
			notOK := false
			songs = append(songs, songItem{ID: trackID, Name: "未知歌曲", Ok: &notOK})
		}
	}
	writeJSON(w, map[string]any{"playlist": playlist, "songs": songs})
}

// handleConvertStart begins converting local files matching the chosen playlist
func (s *webServer) handleConvertStart(w http.ResponseWriter, r *http.Request) {
	if s.converter == nil {
		writeError(w, 400, "conversion is not available")
		return
	}
	var req struct {
		Name string  `json:"name"`
		IDs  []int64 `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if req.Name == "" || len(req.IDs) == 0 {
		writeError(w, 400, "no playlist selected")
		return
	}
	if err := s.converter.Start(s.clientFor(r), req.Name, req.IDs); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"started": true})
}

// handleStatus reports the login state, platform and the default save folder
func (s *webServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	client := s.clientFor(r)
	resp := map[string]any{
		"loggedIn":      client.LoggedIn(),
		"defaultFolder": defaultDownloadFolder(),
		"platform":      runtimePlatform(),
		"cookiePath":    "",
		"delivery":      s.isBrowserMode(),
		"browserAuth":   true,
	}
	if s.isBrowserMode() {
		resp["defaultFolder"] = ""
		resp["cookiePath"] = ""
	}
	if client.LoggedIn() {
		if nickname, err := client.Account(); err == nil {
			resp["nickname"] = nickname
		}
		if vipType, err := client.VipType(); err == nil {
			resp["vip"] = vipType > 0
		} else {
			resp["vip"] = false
		}
	}
	writeJSON(w, resp)
}

// handleLoginQR creates a new QR login key
func (s *webServer) handleLoginQR(w http.ResponseWriter, r *http.Request) {
	key, err := s.clientFor(r).LoginQRKey()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	s.clientFor(r).Save()
	writeJSON(w, map[string]any{"key": key, "url": s.clientFor(r).LoginQRURL(key)})
}

// handleLogout clears the login cookies and returns to the anonymous state
func (s *webServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.clientFor(r).Logout(); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"loggedOut": true})
}

// handleLoginCheck polls the QR login status
func (s *webServer) handleLoginCheck(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	code, err := s.clientFor(r).LoginQRCheck(key)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	resp := map[string]any{"code": code, "browserAuth": s.isBrowserMode()}
	if code == 803 {
		saved := s.clientFor(r).Save() == nil
		resp["saved"] = saved
		if nickname, err := s.clientFor(r).Account(); err == nil {
			resp["nickname"] = nickname
		}
	}
	writeJSON(w, resp)
}

// handleQRImage renders the login QR code as a PNG image
func (s *webServer) handleQRImage(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	qr, err := qrcode.New(s.clientFor(r).LoginQRURL(key), qrcode.Medium)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	qr.DisableBorder = true
	png, err := qr.PNG(320)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(png)
}

// handleSuggest returns search suggestions for the given keyword
func (s *webServer) handleSuggest(w http.ResponseWriter, r *http.Request) {
	kw := r.URL.Query().Get("kw")
	if kw == "" {
		writeError(w, 400, "empty keyword")
		return
	}
	result, err := s.clientFor(r).SearchSuggest(kw)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if result == nil {
		result = map[string]any{}
	}
	writeJSON(w, result)
}

// handleHot returns the hot search keywords
func (s *webServer) handleHot(w http.ResponseWriter, r *http.Request) {
	hots, err := s.clientFor(r).SearchHot()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"hots": hots})
}

// handleSearch runs a song or album search
func (s *webServer) handleSearch(w http.ResponseWriter, r *http.Request) {
	keyword := r.URL.Query().Get("kw")
	kind := r.URL.Query().Get("type")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 {
		limit = 20
	}
	if kind == "artist" {
		artists, total, err := s.clientFor(r).SearchArtists(keyword, limit, offset)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"type": "artist", "total": total, "artists": artists})
		return
	}
	if kind == "album" {
		albums, total, err := s.clientFor(r).SearchAlbums(keyword, limit, offset)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"type": "album", "total": total, "albums": albums})
		return
	}
	songs, total, err := s.clientFor(r).SearchSongs(keyword, limit, offset)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"type": "song", "total": total, "songs": songs})
}

// handleAlbum returns album metadata with its tracks
func (s *webServer) handleAlbum(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	album, songs, err := s.clientFor(r).AlbumDetail(id)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(songs))
	for _, item := range songs {
		ids = append(ids, item.ID)
	}
	if len(ids) > 0 {
		_, qualities, err := s.clientFor(r).songsDetail(ids)
		if err == nil {
			for i := range songs {
				downloadable := len(qualities[songs[i].ID].Levels) > 0
				songs[i].Ok = &downloadable
			}
		}
	}
	writeJSON(w, map[string]any{"album": album, "songs": songs})
}

// handleArtistAlbums returns an artist's album list from newest to oldest
func (s *webServer) handleArtistAlbums(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	artistName, albums, err := s.clientFor(r).ArtistAlbums(id)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"artist": artistName, "albums": albums})
}

// handleCheck reports the real quality levels each selected song offers to the current account
func (s *webServer) handleCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Songs []songItem `json:"songs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	type checkResult struct {
		ID     int64    `json:"id"`
		Levels []string `json:"levels"`
		Top    string   `json:"top"`
		Type   string   `json:"type"`
		OK     bool     `json:"ok"`
	}
	ids := make([]int64, 0, len(req.Songs))
	for _, song := range req.Songs {
		ids = append(ids, song.ID)
	}
	qualities, err := s.clientFor(r).SongQualities(ids)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	results := make([]checkResult, 0, len(req.Songs))
	for _, song := range req.Songs {
		q := qualities[song.ID]
		results = append(results, checkResult{ID: song.ID, Levels: q.Levels, Top: q.Top, Type: q.Type, OK: len(q.Levels) > 0})
	}
	writeJSON(w, map[string]any{"results": results})
}

// handleDownload starts a download job for the selected songs
func (s *webServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	if s.isBrowserMode() {
		s.handleServerDownload(w, r)
		return
	}
	var req struct {
		Folder string         `json:"folder"`
		Items  []downloadItem `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if len(req.Items) == 0 {
		writeError(w, 400, "no songs selected")
		return
	}
	if req.Folder == "" {
		writeError(w, 400, "no folder selected")
		return
	}
	if s.dl == nil {
		writeError(w, 400, "folder download is not available in this mode")
		return
	}
	for i := range req.Items {
		if req.Items[i].Level == "" {
			req.Items[i].Level = "hires"
		}
	}
	job := s.dl.Start(s.clientFor(r), req.Items, req.Folder)
	writeJSON(w, map[string]any{"jobId": job.ID})
}

// handleJob returns a snapshot of the current download or conversion job
func (s *webServer) handleJob(w http.ResponseWriter, r *http.Request) {
	if s.isBrowserMode() {
		if job := s.serverDl.Current(s.clientFor(r).DeviceID()); job != nil {
			writeJSON(w, job)
			return
		}
		writeJSON(w, map[string]any{"state": "idle"})
		return
	}
	var job *downloadJob
	if s.dl != nil {
		job = s.dl.Current()
	}
	if job == nil && s.converter != nil {
		job = s.converter.Current()
	}
	if job == nil {
		writeJSON(w, map[string]any{"state": "idle"})
		return
	}
	writeJSON(w, job)
}

// handleServerDownload starts a server side download job for the session
func (s *webServer) handleServerDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []downloadItem `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if len(req.Items) == 0 {
		writeError(w, 400, "no songs selected")
		return
	}
	for i := range req.Items {
		if req.Items[i].Level == "" {
			req.Items[i].Level = "hires"
		}
	}
	client := s.clientFor(r)
	job, err := s.serverDl.Start(client, client.DeviceID(), req.Items)
	if err != nil {
		if strings.Contains(err.Error(), "too many") {
			writeError(w, 503, err.Error())
			return
		}
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"jobId": job.ID})
}

// handleJobFile streams the finished result of one server side job
func (s *webServer) handleJobFile(w http.ResponseWriter, r *http.Request) {
	if !s.isBrowserMode() {
		writeError(w, 404, "not found")
		return
	}
	id, _ := strconv.Atoi(r.URL.Query().Get("job"))
	if !s.serverDl.ServeFile(w, r, deviceIDFromHeader(r), id) {
		writeError(w, 404, "download result is not ready")
		return
	}
}

// handlePickFolder resolves a save folder through the platform picker
func (s *webServer) handlePickFolder(w http.ResponseWriter, r *http.Request) {
	if s.isBrowserMode() {
		writeError(w, 400, "folder selection is not available")
		return
	}
	folder, err := pickDownloadFolder()
	if err != nil {
		if errors.Is(err, errPickCancelled) {
			writeJSON(w, map[string]any{"cancelled": true})
			return
		}
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"folder": folder})
}
