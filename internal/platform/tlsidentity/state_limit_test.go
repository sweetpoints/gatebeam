package tlsidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"testing"
)

// The loader does not save a floor within the entry limits whose state file
// would be larger than New reads. It reports unavailable and leaves the state
// file and its .minimum file as the last save wrote them, and a restart from
// them keeps the revocations that save recorded.
func TestSaveRefusesFloorOverStateLimit(t *testing.T) {
	env := newFloorEnv(t)
	revokedSerial := newSerial(t, 20)
	revoked, other := env.client(revokedSerial), env.client(newSerial(t, 20))
	env.crl(big.NewInt(1), revokedSerial)
	l, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	issuer := fingerprint(env.root)
	for len(l.floor.Revoked) < 62000 {
		l.floor.Revoked[issuer+"/"+newSerial(t, 20).Text(16)] = true
	}
	env.crl(big.NewInt(2))
	if _, err := l.Config(); err != nil {
		t.Fatal("Config with CRL number 2:", err)
	}
	state, minimum := env.contents(env.cfg.StateFile), env.contents(env.cfg.StateFile+".minimum")
	long := make([]*big.Int, 1000)
	grown := l.floor
	grown.Revoked = maps.Clone(l.floor.Revoked)
	for i := range long {
		long[i] = newSerial(t, 500)
		grown.Revoked[issuer+"/"+long[i].Text(16)] = true
	}
	if raw, err := json.Marshal(grown); err != nil || len(raw) <= stateLimit || len(grown.Revoked) > floorRevokedLimit {
		t.Fatal("precondition: want a floor within the entry limits whose encoding is larger than stateLimit", err)
	}
	env.crl(big.NewInt(3), long...)
	if _, err := l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with a floor larger than the state limit:", err)
	}
	if !bytes.Equal(env.contents(env.cfg.StateFile), state) || !bytes.Equal(env.contents(env.cfg.StateFile+".minimum"), minimum) {
		t.Fatal("a refused save changed the state file or its .minimum file")
	}
	env.crl(big.NewInt(2))
	env.checkRestart("CRL number 2", revoked, other)
}

// New reads a state file of stateLimit bytes. It refuses a larger one with or
// without its .minimum file.
func TestStateFileOverLimitIsRefused(t *testing.T) {
	env := newFloorEnv(t)
	env.crl(big.NewInt(1))
	if _, err := New(env.cfg); err != nil {
		t.Fatal(err)
	}
	saved := env.contents(env.cfg.StateFile)
	pad := func(size int) {
		t.Helper()
		content := append(bytes.Clone(saved), bytes.Repeat([]byte(" "), size-len(saved))...)
		sum := sha256.Sum256(content)
		env.write(env.cfg.StateFile, content)
		env.write(env.cfg.StateFile+".minimum", []byte(hex.EncodeToString(sum[:])))
	}
	pad(stateLimit)
	if _, err := New(env.cfg); err != nil {
		t.Fatal("state file of stateLimit bytes refused:", err)
	}
	pad(stateLimit + 1)
	if _, err := New(env.cfg); err == nil {
		t.Fatal("state file larger than stateLimit accepted")
	}
	if err := os.Remove(env.cfg.StateFile + ".minimum"); err != nil {
		t.Fatal(err)
	}
	if _, err := New(env.cfg); err == nil {
		t.Fatal("state file larger than stateLimit accepted without its .minimum file")
	}
}
