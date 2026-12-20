package main

import (
	"archive/zip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	serverMaxJobs  = 2
	serverMaxItems = 100
	serverJobTTL   = 10 * time.Minute
)

// serverJob tracks one server side download requested by one browser session
type serverJob struct {
	ID       int            `json:"id"`
	Session  string         `json:"-"`
	Items    []downloadItem `json:"items"`
	Done     int            `json:"done"`
	State    string         `json:"state"`
	Ready    bool           `json:"ready,omitempty"`
	FileName string         `json:"fileName,omitempty"`
	mu       sync.Mutex
	dir      string
	result   string
	served   bool
}

// setItem updates the state of one item inside the job
func (j *serverJob) setItem(index int, state, detail string) {
	j.mu.Lock()
	j.Items[index].State = state
	j.Items[index].Detail = detail
	if state == "done" || state == "failed" {
		j.Done++
	}
	j.mu.Unlock()
}

// snapshot returns a copy of the job state for JSON serialization
func (j *serverJob) snapshot() *serverJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	copyJob := &serverJob{}
	copyJob.ID = j.ID
	copyJob.Session = j.Session
	copyJob.Items = append([]downloadItem(nil), j.Items...)
	copyJob.Done = j.Done
	copyJob.State = j.State
	copyJob.Ready = j.Ready
	copyJob.FileName = j.FileName
	return copyJob
}

// markReady records the finished result file of the job
func (j *serverJob) markReady(result, fileName string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.result = result
	j.FileName = fileName
	j.Ready = true
	j.State = "finished"
}

// serverDownloader runs server side download jobs with a bounded concurrency
type serverDownloader struct {
	mu       sync.Mutex
	jobs     map[string]map[int]*serverJob
	nextID   int
	sem      chan struct{}
	tempDir  string
	format   string
	status   *downloadStatus
}

// newServerDownloader creates a server downloader rooted at tempDir
func newServerDownloader(tempDir, nameFormat string, status *downloadStatus) *serverDownloader {
	return &serverDownloader{
		jobs:    make(map[string]map[int]*serverJob),
		sem:     make(chan struct{}, serverMaxJobs),
		tempDir: tempDir,
		format:  nameFormat,
		status:  status,
	}
}

// Start creates a job for the given songs and begins downloading in the background
func (d *serverDownloader) Start(client *neteaseClient, key string, items []downloadItem) (*serverJob, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("no songs selected")
	}
	if len(items) > serverMaxItems {
		return nil, fmt.Errorf("too many songs, maximum %d", serverMaxItems)
	}
	select {
	case d.sem <- struct{}{}:
	default:
		return nil, fmt.Errorf("too many downloads in progress, try again later")
	}
	dir := filepath.Join(d.tempDir, fmt.Sprintf("job-%d-%s", time.Now().UnixNano(), randomHex(8)))
	if err := os.MkdirAll(dir, 0755); err != nil {
		<-d.sem
		return nil, err
	}
	d.mu.Lock()
	d.nextID++
	job := &serverJob{ID: d.nextID, Session: key, State: "running", dir: dir}
	job.Items = make([]downloadItem, len(items))
	for i, it := range items {
		it.State = "pending"
		it.Detail = ""
		job.Items[i] = it
	}
	if d.jobs[key] == nil {
		d.jobs[key] = make(map[int]*serverJob)
	}
	d.jobs[key][job.ID] = job
	d.mu.Unlock()
	go d.run(client, job)
	return job, nil
}

// Current returns a snapshot of the latest job of the session or nil when none exists
func (d *serverDownloader) Current(key string) *serverJob {
	d.mu.Lock()
	defer d.mu.Unlock()
	byID := d.jobs[key]
	if len(byID) == 0 {
		return nil
	}
	var latest *serverJob
	for _, job := range byID {
		if latest == nil || job.ID > latest.ID {
			latest = job
		}
	}
	if latest == nil {
		return nil
	}
	return latest.snapshot()
}

// ServeFile streams the finished result of one job and removes its temp files
func (d *serverDownloader) ServeFile(w http.ResponseWriter, r *http.Request, key string, id int) bool {
	d.mu.Lock()
	job := d.jobs[key][id]
	d.mu.Unlock()
	if job == nil {
		return false
	}
	job.mu.Lock()
	if job.State != "finished" || !job.Ready || job.served || job.result == "" {
		job.mu.Unlock()
		return false
	}
	job.served = true
	result := job.result
	fileName := job.FileName
	job.mu.Unlock()
	f, err := os.Open(result)
	if err != nil {
		return false
	}
	defer f.Close()
	defer os.RemoveAll(job.dir)
	info, err := f.Stat()
	if err != nil {
		return false
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+fileName+`"`)
	http.ServeContent(w, r, fileName, info.ModTime(), f)
	return true
}

// run processes all items of a job and prepares the result file
func (d *serverDownloader) run(client *neteaseClient, job *serverJob) {
	defer func() { <-d.sem }()
	for i := range job.Items {
		song := job.Items[i].Song
		target := job.dir
		if group := sanitizeFileName(job.Items[i].Folder); group != "" {
			target = filepath.Join(job.dir, group)
		}
		d.pushStatus(job, i, "下载中", "")
		name, err := downloadTrack(client, song, job.Items[i].Level, target, d.format)
		if err != nil {
			job.setItem(i, "failed", err.Error())
			d.pushStatus(job, i, "失败", err.Error())
			continue
		}
		job.setItem(i, "done", name)
		d.pushStatus(job, i, "完成", name)
	}
	var success []string
	for i := range job.Items {
		if job.Items[i].State != "done" {
			continue
		}
		path := job.dir
		if group := sanitizeFileName(job.Items[i].Folder); group != "" {
			path = filepath.Join(path, group)
		}
		success = append(success, filepath.Join(path, job.Items[i].Detail))
	}
	if len(success) > 0 && len(job.Items) == 1 {
		job.markReady(success[0], filepath.Base(success[0]))
	} else if len(success) > 0 {
		archiveName := "download.zip"
		if group := commonGroup(job.Items); group != "" {
			archiveName = sanitizeFileName(group) + ".zip"
		}
		archivePath := filepath.Join(job.dir, "archive.zip")
		if err := writeArchive(archivePath, job.dir, success); err == nil {
			job.markReady(archivePath, archiveName)
		} else {
			job.mu.Lock()
			job.State = "finished"
			job.mu.Unlock()
		}
	} else {
		job.mu.Lock()
		job.State = "finished"
		job.mu.Unlock()
	}
	time.AfterFunc(serverJobTTL, func() { d.expire(job.Session, job.ID) })
}

// pushStatus mirrors the job progress into the TUI status view
func (d *serverDownloader) pushStatus(job *serverJob, index int, state, detail string) {
	if d.status == nil {
		return
	}
	lines := make([]string, 0, len(job.Items))
	for i, item := range job.Items {
		labelState := item.State
		if i == index {
			labelState = state
		}
		label := fmt.Sprintf("[%s] %s - %s", labelState, item.Song.Name, item.Song.Artists)
		if i == index && detail != "" {
			label += " " + detail
		}
		lines = append(lines, label)
	}
	snap := job.snapshot()
	d.status.update(lines, snap.Done, len(snap.Items), "")
}

// expire removes an unserved finished job and its temp files
func (d *serverDownloader) expire(key string, id int) {
	d.mu.Lock()
	job := d.jobs[key][id]
	if job == nil {
		d.mu.Unlock()
		return
	}
	delete(d.jobs[key], id)
	d.mu.Unlock()
	job.mu.Lock()
	served := job.served
	job.mu.Unlock()
	if !served {
		os.RemoveAll(job.dir)
	}
}

// commonGroup returns the shared folder group when all items use one group
func commonGroup(items []downloadItem) string {
	if len(items) == 0 {
		return ""
	}
	group := items[0].Folder
	if group == "" {
		return ""
	}
	for _, item := range items[1:] {
		if item.Folder != group {
			return ""
		}
	}
	return group
}

// writeArchive packs the given files into a zip at archivePath
func writeArchive(archivePath, root string, files []string) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	for _, path := range files {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			_ = zw.Close()
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			_ = zw.Close()
			return err
		}
		w, err := zw.Create(filepath.ToSlash(rel))
		if err == nil {
			_, err = io.Copy(w, in)
		}
		_ = in.Close()
		if err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}
