// Package ocspcache persists bounded original signed responses, never CA keys.
package ocspcache

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/domain"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var errUnsafe = errors.New("local OCSP cache unavailable")

// floorFiles are the floor and its minimum companion. A write replaces both
// with the same state, minimum.json first, and a read merges the two, so
// restoring an older floor.json on its own drops no revocation.
var floorFiles = [2]string{"floor.json", "minimum.json"}

// Store keeps responses and the floor in one directory. Load and Floor read
// without this store's writer slot or the lock on cache.lock, and list no
// directory. Save and Record, and the sweep that opening a store runs, hold
// the cross-process lock on cache.lock; a store's writers wait for it one at
// a time.
type Store struct {
	root   string
	writer chan struct{}

	viewMu sync.RWMutex
	view   *floorView
}
type floor struct {
	At      time.Time
	Revoked map[string]bool
}

// floorView is the floor as last read from both floor files, merged. It keeps
// the files it read open, so a file that replaces one cannot take its inode
// number, and a replacement always shows.
type floorView struct {
	at      time.Time
	revoked map[string]bool
	files   [2]*os.File
	infos   [2]os.FileInfo
}

func NewStore(root string) (*Store, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errUnsafe
	}
	created := false
	if err := os.Mkdir(root, 0700); err == nil {
		created = true
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := owned(root, true); err != nil {
		return nil, err
	}
	s := &Store{root: root, writer: make(chan struct{}, 1)}
	if created {
		if err := s.write("minimum.json", floor{Revoked: map[string]bool{}}); err != nil {
			return nil, err
		}
		if err := s.write("floor.json", floor{Revoked: map[string]bool{}}); err != nil {
			return nil, err
		}
	}
	var state floor
	if err := s.read("floor.json", &state, 1<<20); err != nil || state.Revoked == nil || len(state.Revoked) > 4096 {
		return nil, errUnsafe
	}
	var minimum floor
	if err := s.read("minimum.json", &minimum, 1<<20); err != nil || minimum.Revoked == nil || state.At.Before(minimum.At) {
		return nil, errUnsafe
	}
	for key, revoked := range minimum.Revoked {
		if !validKey(key) || !revoked || !state.Revoked[key] {
			return nil, errUnsafe
		}
	}
	if err := s.sweep(); err != nil {
		return nil, err
	}
	return s, nil
}
func owned(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return ownedInfo(info, directory)
}
func ownedInfo(info os.FileInfo, directory bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 || (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return errUnsafe
	}
	return nil
}
func validKey(key string) bool {
	b, err := hex.DecodeString(key)
	return err == nil && len(b) == 32 && strings.ToLower(key) == key
}

// validFloor reports whether a decoded floor file is one a write can produce.
func validFloor(state floor) bool {
	if state.Revoked == nil || len(state.Revoked) > 4096 {
		return false
	}
	for key, revoked := range state.Revoked {
		if !validKey(key) || !revoked {
			return false
		}
	}
	return true
}

// locked takes this store's writer slot and then the cross-process lock on
// cache.lock. Both waits end when ctx does.
func (s *Store) locked(ctx context.Context) (func(), error) {
	select {
	case s.writer <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-s.writer }
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(s.root, "cache.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		release()
		return nil, err
	}
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); _ = file.Close(); release() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			file.Close()
			release()
			return nil, err
		}
		select {
		case <-ctx.Done():
			file.Close()
			release()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// sweep removes the temp files of writes that never finished. They carry no
// authority and must not accumulate after crashes.
func (s *Store) sweep() error {
	unlock, err := s.locked(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".status-") {
			continue
		}
		path := filepath.Join(s.root, entry.Name())
		if err := owned(path, false); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		removed = true
	}
	if !removed {
		return nil
	}
	dir, err := os.Open(s.root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (s *Store) read(name string, v any, limit int64) error {
	path := filepath.Join(s.root, name)
	if err := owned(path, false); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	return decode(file, v, limit)
}
func decode(r io.Reader, v any, limit int64) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errUnsafe
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(v); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errUnsafe
	}
	return nil
}
func (s *Store) write(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.root, ".status-")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(path, filepath.Join(s.root, name)); err != nil {
		return err
	}
	dir, err := os.Open(s.root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Load reads the response stored under key.
func (s *Store) Load(_ context.Context, key string) (domain.CachedStatus, error) {
	var status domain.CachedStatus
	if !validKey(key) {
		return status, errUnsafe
	}
	err := s.read(key+".json", &status, 128<<10)
	return status, err
}

// Floor reports the persisted floor for one certificate key. It looks up
// both floor files, and reads them again only when either names another file
// than this store last read, or its size, modification time or mode differs.
func (s *Store) Floor(_ context.Context, key string) (statuscache.Floor, error) {
	if !validKey(key) {
		return statuscache.Floor{}, errUnsafe
	}
	view, err := s.currentView()
	if err != nil {
		return statuscache.Floor{}, err
	}
	return statuscache.Floor{At: view.at, Revoked: view.revoked[key]}, nil
}

func (s *Store) currentView() (*floorView, error) {
	var infos [2]os.FileInfo
	for i, name := range floorFiles {
		info, err := os.Lstat(filepath.Join(s.root, name))
		if err != nil {
			return nil, err
		}
		infos[i] = info
	}
	s.viewMu.RLock()
	view := s.view
	s.viewMu.RUnlock()
	if view.matches(infos) {
		return view, nil
	}
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	if s.view.matches(infos) {
		return s.view, nil
	}
	next, err := s.readView()
	if err != nil {
		return nil, err
	}
	s.view.close()
	s.view = next
	return next, nil
}

// matches reports whether the floor files looked up as infos are the ones
// the view was read from, unchanged.
func (v *floorView) matches(infos [2]os.FileInfo) bool {
	if v == nil {
		return false
	}
	for i, info := range infos {
		held := v.infos[i]
		if !os.SameFile(held, info) || held.Size() != info.Size() || !held.ModTime().Equal(info.ModTime()) || held.Mode() != info.Mode() {
			return false
		}
	}
	return true
}

func (v *floorView) close() {
	if v == nil {
		return
	}
	for _, file := range v.files {
		if file != nil {
			_ = file.Close()
		}
	}
}

func (s *Store) readView() (*floorView, error) {
	view := &floorView{revoked: map[string]bool{}}
	for i, name := range floorFiles {
		file, err := os.OpenFile(filepath.Join(s.root, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			view.close()
			return nil, err
		}
		view.files[i] = file
		var state floor
		info, err := file.Stat()
		if err == nil {
			err = ownedInfo(info, false)
		}
		if err == nil {
			err = decode(file, &state, 1<<20)
		}
		if err != nil || !validFloor(state) {
			view.close()
			return nil, errUnsafe
		}
		view.infos[i] = info
		if view.at.Before(state.At) {
			view.at = state.At
		}
		for key := range state.Revoked {
			view.revoked[key] = true
		}
	}
	if len(view.revoked) > 4096 {
		view.close()
		return nil, errUnsafe
	}
	return view, nil
}

func (s *Store) Save(ctx context.Context, key string, status domain.CachedStatus) error {
	if !validKey(key) || len(status.DER) == 0 || len(status.DER) > 64<<10 || status.ObservedAt.IsZero() {
		return errUnsafe
	}
	unlock, err := s.locked(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	type candidate struct {
		name string
		at   time.Time
		size int64
	}
	var candidates []candidate
	var size int64
	incoming := int64(len(status.DER)*2 + 256)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || name == "floor.json" || name == "minimum.json" || name == key+".json" {
			continue
		}
		if !validKey(strings.TrimSuffix(name, ".json")) {
			return errUnsafe
		}
		if err := owned(filepath.Join(s.root, name), false); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > 128<<10 {
			return errUnsafe
		}
		candidates = append(candidates, candidate{name, info.ModTime(), info.Size()})
		size += info.Size()
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].at.Before(candidates[j].at) })
	for len(candidates) >= 1024 || size+incoming > 64<<20 {
		if len(candidates) == 0 {
			return errUnsafe
		}
		if err = os.Remove(filepath.Join(s.root, candidates[0].name)); err != nil {
			return err
		}
		size -= candidates[0].size
		candidates = candidates[1:]
	}
	return s.write(key+".json", status)
}

// Record merges at and the revoked keys into both floor files, under the
// cross-process lock. It refuses an at earlier than either file's time, keeps
// every key either file holds, and writes only when the merge changes a file.
func (s *Store) Record(ctx context.Context, at time.Time, revoked []string) error {
	if at.IsZero() {
		return errUnsafe
	}
	for _, key := range revoked {
		if !validKey(key) {
			return errUnsafe
		}
	}
	unlock, err := s.locked(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	var files [2]floor
	next := floor{At: at.UTC(), Revoked: map[string]bool{}}
	for i, name := range floorFiles {
		if err = s.read(name, &files[i], 1<<20); err != nil || !validFloor(files[i]) {
			return errUnsafe
		}
		if at.Before(files[i].At) {
			return errUnsafe
		}
		for key := range files[i].Revoked {
			next.Revoked[key] = true
		}
	}
	for _, key := range revoked {
		next.Revoked[key] = true
	}
	if len(next.Revoked) > 4096 {
		return statuscache.ErrRevocationRefused
	}
	unchanged := true
	for _, state := range files {
		unchanged = unchanged && state.At.Equal(next.At) && len(state.Revoked) == len(next.Revoked)
	}
	if unchanged {
		return nil
	}
	if err = s.write("minimum.json", next); err != nil {
		return err
	}
	return s.write("floor.json", next)
}
