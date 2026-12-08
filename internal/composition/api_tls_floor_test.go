package composition

import (
	"bytes"
	"errors"
	"gatebeam/internal/platform/lifecycle"
	"io"
	"strings"
	"testing"
	"time"
)

// tlsFloorStub is a private mTLS loader whose revocation floor is near its
// limit while near is set. Its Ready sets near to nearAfterReady, as a call
// that admits a CRL changes the floor, and returns err.
type tlsFloorStub struct {
	err                  error
	near, nearAfterReady bool
}

func (s *tlsFloorStub) Ready() error                   { s.near = s.nearAfterReady; return s.err }
func (s *tlsFloorStub) RevocationFloorNearLimit() bool { return s.near }

// probe gives the state's details "near_limit" under tls_revocation_floor
// while the loader reports its floor near its limit after its Ready returns,
// and no hint otherwise. probe returns the loader's Ready error whatever the
// floor reports.
func TestTLSFloorHintFollowsLoader(t *testing.T) {
	state := lifecycle.New(time.Now)
	hint := &tlsFloorHint{log: io.Discard}
	loader := &tlsFloorStub{}
	refused := errors.New("refused")
	for _, step := range []struct {
		name string
		err  error
		near bool
		want string
	}{
		{"below three quarters", nil, false, ""},
		{"near the limit", nil, true, "near_limit"},
		{"refused near the limit", refused, true, "near_limit"},
		{"refused below three quarters", refused, false, ""},
		{"near the limit again", nil, true, "near_limit"},
		{"back below three quarters", nil, false, ""},
	} {
		loader.err, loader.near, loader.nearAfterReady = step.err, !step.near, step.near
		err := hint.probe(state, loader, time.Now())
		if !errors.Is(err, step.err) || (step.err == nil) != (err == nil) {
			t.Fatalf("%s: probe returned %v, want the loader's %v", step.name, err, step.err)
		}
		if got := state.Snapshot().Details["tls_revocation_floor"]; got != step.want {
			t.Fatalf("%s: the state's details hold the hint %q, want %q", step.name, got, step.want)
		}
	}
}

// While the loader reports its floor near its limit, the hint writes at most
// one log line a minute, a minute after the last one included, whether or not
// the floor went below three quarters in between.
func TestTLSFloorHintLogsAtMostOnceAMinute(t *testing.T) {
	var log bytes.Buffer
	hint := &tlsFloorHint{log: &log}
	loader := &tlsFloorStub{}
	start := time.Now()
	for _, step := range []struct {
		after time.Duration
		near  bool
		lines int
	}{
		{0, false, 0},
		{time.Second, true, 1},
		{30 * time.Second, true, 1},
		{time.Minute + time.Second - time.Nanosecond, true, 1},
		{time.Minute + time.Second, true, 2},
		{90 * time.Second, false, 2},
		{100 * time.Second, true, 2},
		{2*time.Minute + time.Second, true, 3},
	} {
		loader.nearAfterReady = step.near
		_ = hint.probe(lifecycle.New(time.Now), loader, start.Add(step.after))
		if lines := strings.Count(log.String(), "\n"); lines != step.lines {
			t.Fatalf("%v after the first call: %d log lines, want %d", step.after, lines, step.lines)
		}
	}
}
