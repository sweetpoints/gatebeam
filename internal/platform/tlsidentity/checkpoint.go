package tlsidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// floorCheckpoint identifies the state and minimum currently on disk.
type floorCheckpoint struct {
	state, minimum string
	crl            []byte
}

func floorDigest(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func (l *Loader) restoreFloor() error {
	path := l.cfg.StateFile
	raw, stateErr := readUpTo(path, stateLimit)
	minimum, minimumErr := read(path + ".minimum")
	if errors.Is(stateErr, os.ErrNotExist) && errors.Is(minimumErr, os.ErrNotExist) {
		return nil
	}
	if stateErr != nil {
		return unavailable("state file")
	}
	if minimumErr != nil && !errors.Is(minimumErr, os.ErrNotExist) {
		return unavailable("state file minimum")
	}
	state := floorDigest(raw)
	if state != string(minimum) {
		if minimumErr == nil {
			if decoded, err := hex.DecodeString(string(minimum)); err != nil || len(decoded) != sha256.Size {
				return unavailable("state file minimum")
			}
		}
		pending, err := read(path + ".pending")
		if err != nil || string(pending) != string(minimum)+"\n"+state {
			return unavailable("state file checkpoint")
		}
	}
	if json.Unmarshal(raw, &l.floor) != nil || l.floor.Numbers == nil ||
		l.floor.Revoked == nil || !l.floor.validFirstSeen() {
		return unavailable("state contents")
	}
	if l.floor.NodeID != l.cfg.NodeID {
		return unavailable("state node identity")
	}
	if l.floor.FirstSeen == nil {
		l.floor.FirstSeen = map[string]int64{}
	}
	l.checkpoint.state, l.checkpoint.minimum = state, string(minimum)
	return nil
}

func (l *Loader) readStoredCRL() []byte {
	raw, err := read(l.cfg.StateFile + ".crl")
	if err != nil {
		return nil
	}
	l.checkpoint.crl = raw
	return raw
}

// save publishes a checkpoint from the previous minimum to the replacement
// state, then moves the minimum to that state. The checkpoint authorizes the
// replacement only while the on-disk minimum matches the previous one.
func (l *Loader) save(floor statusFloor, crl []byte) error {
	raw, err := floor.encode()
	if err != nil {
		return err
	}
	path := l.cfg.StateFile
	dir := filepath.Dir(path)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return ErrUnavailable
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}

	write := func(path string, data []byte, renamed func()) error {
		f, err := os.CreateTemp(dir, ".tls-floor-")
		if err != nil {
			return err
		}
		name := f.Name()
		defer os.Remove(name)
		if err = f.Chmod(0600); err == nil {
			_, err = f.Write(data)
		}
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if err = os.Rename(name, path); err != nil {
			return err
		}
		renamed()
		return d.Sync()
	}
	checkpoint := &l.checkpoint
	setMinimum := func() error {
		return write(path+".minimum", []byte(checkpoint.state), func() { checkpoint.minimum = checkpoint.state })
	}
	// Finish a recovered transition before preparing another.
	if checkpoint.state != checkpoint.minimum {
		if err := setMinimum(); err != nil {
			return err
		}
	}
	// Publish the CRL before the state that depends on it.
	if len(crl) > 0 && !bytes.Equal(checkpoint.crl, crl) {
		if err := write(path+".crl", crl, func() { checkpoint.crl = crl }); err != nil {
			return err
		}
	}
	pending := path + ".pending"
	next := floorDigest(raw)
	if next != checkpoint.state {
		if err := write(pending, []byte(checkpoint.minimum+"\n"+next), func() {}); err != nil {
			return err
		}
		if err := write(path, raw, func() { checkpoint.state = next }); err != nil {
			return err
		}
		if err := setMinimum(); err != nil {
			return err
		}
	}
	if err := os.Remove(pending); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return d.Sync()
}
