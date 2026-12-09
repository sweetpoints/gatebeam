// Package logfile reads only fixed access-log basenames beneath an opened volume.
package logfile

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability/domain"
	"io"
	"os"
	"regexp"
	"sort"
	"syscall"
)

var names = regexp.MustCompile(`^access(\.[0-9]{8}T[0-9]{6}\.[0-9]{9})?\.log$`)

type Source struct {
	nodeID, volumeID string
	root             *os.Root
	MaxBytes         int64
	MaxFiles         int
}

func Open(path string) (*Source, error) {
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, errors.New("log volume unavailable")
	}
	return &Source{root: r, MaxBytes: 1 << 30, MaxFiles: 2048}, nil
}
func (s *Source) Close() error { return s.root.Close() }
func (s *Source) open(name string) (*os.File, error) {
	if !names.MatchString(name) {
		return nil, domain.ErrInvalid
	}
	st, e := s.root.Lstat(name)
	if e != nil || !st.Mode().IsRegular() {
		return nil, domain.ErrInvalid
	}
	f, e := s.root.Open(name)
	if e != nil {
		return nil, e
	}
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		f.Close()
		return nil, domain.ErrSourceChanged
	}
	return f, nil
}
func identity(f *os.File, closed bool) (domain.Segment, error) {
	st, e := f.Stat()
	if e != nil {
		return domain.Segment{}, e
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return domain.Segment{}, domain.ErrInvalid
	}
	prefix := make([]byte, 256)
	n, e := f.ReadAt(prefix, 0)
	if e != nil && e != io.EOF {
		return domain.Segment{}, e
	}
	id := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%d:%d", v.Dev, v.Ino)))
	if n == 0 {
		return domain.Segment{ID: id, Size: st.Size()}, nil
	}
	prefix = prefix[:n]
	if i := bytes.IndexByte(prefix, '\n'); i >= 0 {
		prefix = prefix[:i+1]
	} else if n < 256 && !closed {
		return domain.Segment{ID: id, Size: st.Size()}, nil
	}
	return domain.Segment{ID: id, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(prefix)), Size: st.Size()}, nil
}

// Discover returns the segments that List returns. It returns
// domain.ErrCapacity, and no segments, when the volume is over either budget.
func (s *Source) Discover(ctx context.Context) ([]domain.Segment, error) {
	out, overBytes, e := s.List(ctx)
	if e != nil {
		return nil, e
	}
	if overBytes {
		return nil, domain.ErrCapacity
	}
	return out, nil
}

// List returns every segment of the volume, sorted by path, and overBytes
// true when their sizes add up to more than MaxBytes. When the volume
// directory has more than MaxFiles entries, it returns domain.ErrCapacity and
// no segments.
func (s *Source) List(ctx context.Context) (out []domain.Segment, overBytes bool, err error) {
	d, e := s.root.Open(".")
	if e != nil {
		return nil, false, e
	}
	defer d.Close()
	entries, e := d.ReadDir(s.MaxFiles + 1)
	if e != nil && e != io.EOF {
		return nil, false, e
	}
	if len(entries) > s.MaxFiles {
		return nil, false, domain.ErrCapacity
	}
	out = []domain.Segment{}
	var size int64
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return nil, false, e
		}
		v, ok, e := s.segment(entry.Name())
		if e != nil {
			return nil, false, e
		}
		if !ok {
			continue
		}
		// Once over, the sum is no longer needed.
		if !overBytes {
			size += v.Size
			overBytes = size > s.MaxBytes
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, overBytes, nil
}

// segment identifies the volume entry name. ok is false for a name that is
// not an access log, or when reading its identity fails with
// io.ErrUnexpectedEOF.
func (s *Source) segment(name string) (v domain.Segment, ok bool, err error) {
	if !names.MatchString(name) {
		return v, false, nil
	}
	f, e := s.open(name)
	if e != nil {
		return v, false, e
	}
	closed := name != "access.log" && s.marked(name)
	v, e = s.identity(f, closed)
	f.Close()
	if errors.Is(e, io.ErrUnexpectedEOF) {
		return v, false, nil
	}
	if e != nil {
		return v, false, e
	}
	v.Path = name
	v.Closed = closed
	return v, true, nil
}

// marked reports whether name has its zero-byte .closed marker.
func (s *Source) marked(name string) bool {
	st, e := s.root.Lstat(name + ".closed")
	return e == nil && st.Mode().IsRegular() && st.Size() == 0
}
func anchor(f *os.File, end int64) (string, error) {
	if end == 0 {
		return "", nil
	}
	start := max(int64(0), end-256)
	b := make([]byte, end-start)
	if _, e := f.ReadAt(b, start); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
func (s *Source) Read(ctx context.Context, seg domain.Segment, c domain.Cursor) (domain.Read, error) {
	f, e := s.open(seg.Path)
	if e != nil {
		return domain.Read{}, e
	}
	defer f.Close()
	actual, e := s.identity(f, seg.Closed)
	if e != nil {
		return domain.Read{}, e
	}
	if actual.ID != seg.ID || actual.Fingerprint != seg.Fingerprint || actual.Size < c.Offset || c.Fingerprint != "" && c.Fingerprint != actual.Fingerprint {
		return domain.Read{}, domain.ErrSourceChanged
	}
	previous, e := anchor(f, c.Offset)
	if e != nil || c.Anchor != "" && previous != c.Anchor {
		return domain.Read{}, domain.ErrSourceChanged
	}
	if _, e = f.Seek(c.Offset, io.SeekStart); e != nil {
		return domain.Read{}, e
	}
	end := min(actual.Size, c.Offset+domain.MaxRead)
	reader := bufio.NewReaderSize(io.LimitReader(f, end-c.Offset), domain.MaxLine+1)
	out := domain.Read{End: c.Offset, Dropping: c.Dropping}
	hash := sha256.New()
	pending := []byte{}
	for out.End < int64(end) && len(out.Events) < domain.MaxRows {
		if e = ctx.Err(); e != nil {
			return domain.Read{}, e
		}
		part, err := reader.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return domain.Read{}, err
		}
		if len(part) == 0 {
			break
		}
		if out.Dropping {
			hash.Write(part)
			out.End += int64(len(part))
			if part[len(part)-1] == '\n' {
				out.Dropping = false
			}
			continue
		}
		if err == bufio.ErrBufferFull {
			out.Oversize++
			out.Dropping = true
			hash.Write(part)
			out.End += int64(len(part))
			continue
		}
		pending = part
		if part[len(part)-1] != '\n' {
			if !seg.Closed || end < actual.Size {
				break
			}
			out.Invalid++
		} else {
			event, reason := decode(part)
			switch reason {
			case "":
				event.NodeID = actual.NodeID
				out.Events = append(out.Events, event)
			case "unattributed":
				if event.Time.After(out.NewestUnattributed) {
					out.NewestUnattributed = event.Time
				}
			case "schema":
				out.Schema++
			default:
				out.Invalid++
			}
		}
		hash.Write(pending)
		out.End += int64(len(pending))
	}
	after, e := f.Stat()
	if e != nil || after.Size() < actual.Size {
		return domain.Read{}, domain.ErrSourceChanged
	}
	out.Checksum = fmt.Sprintf("%x", hash.Sum(nil))
	out.Anchor, e = anchor(f, out.End)
	if e != nil {
		return domain.Read{}, e
	}
	return out, nil
}
