package nginx

import (
	"context"
	"errors"
	"fmt"
	edge "gatebeam/internal/modules/deployment/application/runtime"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const nativeErrorLogDirectory = ".nginx-errors"

func (p *Process) RotateLogs(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running() {
		return edge.ErrNotRunning
	}
	dir := filepath.Join(p.root, "logs")
	var rotated []string
	var errorDirectory string
	suffix := time.Now().UTC().Format("20060102T150405.000000000")
	for _, kind := range []string{"access", "error"} {
		path := filepath.Join(dir, kind+".log")
		f, e := os.OpenFile(path, os.O_RDWR, 0600)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		info, e := f.Stat()
		if e == nil && info.Size() != 0 {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e = errors.Join(e, closeErr); e != nil {
			return e
		}
		if info.Size() == 0 {
			continue
		}
		segment := fmt.Sprintf("%s.%s.log", kind, suffix)
		if kind == "error" {
			// Error diagnostics stay local and outside the directory
			// scanned by the access log ingestor.
			errorDirectory = filepath.Join(dir, nativeErrorLogDirectory)
			if e = os.Mkdir(errorDirectory, 0700); e != nil && !errors.Is(e, os.ErrExist) {
				return e
			}
			entry, e := os.Lstat(errorDirectory)
			if e != nil || !entry.IsDir() {
				return errors.New("invalid native error log directory")
			}
			segment = filepath.Join(nativeErrorLogDirectory, segment)
		}
		if e = os.Rename(path, filepath.Join(dir, segment)); e != nil {
			return e
		}
		rotated = append(rotated, segment)
		f, e = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		if e = errors.Join(f.Sync(), f.Close()); e != nil {
			return e
		}
	}
	if len(rotated) == 0 {
		return nil
	}
	if e := syncLogDirectories(dir, errorDirectory); e != nil {
		return e
	}
	if e := p.cmd.Process.Signal(syscall.SIGUSR1); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		workers, e := p.workers()
		if e != nil {
			return e
		}
		workers[strconv.Itoa(p.cmd.Process.Pid)] = true
		reopened := true
		for pid := range workers {
			entries, e := os.ReadDir("/proc/" + pid + "/fd")
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return e
			}
			for _, entry := range entries {
				target, e := os.Readlink("/proc/" + pid + "/fd/" + entry.Name())
				if e != nil {
					if errors.Is(e, os.ErrNotExist) {
						continue
					}
					return errors.New("cannot verify log descriptor ownership")
				}
				if strings.HasPrefix(target, dir+"/") && strings.Contains(target, suffix) {
					reopened = false
				}
			}
		}
		if reopened {
			// A zero-byte marker certifies that no native worker/master still
			// writes this renamed file. Ingest keeps unmarked tails pending.
			for _, name := range rotated {
				// Flush records written between the initial rename fsync and
				// the last old descriptor closing before certifying closure.
				segment, e := os.Open(filepath.Join(dir, name))
				if e != nil {
					return e
				}
				e = segment.Sync()
				segment.Close()
				if e != nil {
					return e
				}
				marker, e := os.OpenFile(filepath.Join(dir, name+".closed"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					return e
				}
				e = marker.Sync()
				marker.Close()
				if e != nil {
					return e
				}
			}
			return syncLogDirectories(dir, errorDirectory)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func syncLogDirectories(root, diagnostics string) error {
	for _, path := range []string{diagnostics, root} {
		if path == "" {
			continue
		}
		directory, e := os.Open(path)
		if e != nil {
			return e
		}
		if e = errors.Join(directory.Sync(), directory.Close()); e != nil {
			return e
		}
	}
	return nil
}
