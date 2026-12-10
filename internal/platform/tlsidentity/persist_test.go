package tlsidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"testing"
	"time"
)

// refused returns nil when Ready returns ErrUnavailable and a handshake that
// presents the client certificate fails.
func (env *listenerEnv) refused() error {
	if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("Ready: %v", err)
	}
	if _, err := env.handshake(env.client); err == nil {
		return errors.New("handshake accepted")
	}
	return nil
}

// served returns nil when Ready returns nil and a handshake that presents the
// client certificate succeeds.
func (env *listenerEnv) served() error {
	if err := env.l.Ready(); err != nil {
		return fmt.Errorf("Ready: %w", err)
	}
	if _, err := env.handshake(env.client); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	return nil
}

// The floor that a CRL file raises is saved once before the Config call that
// read the file returns, and the client it revokes is refused. Later
// handshakes and Config calls with the same CRL replace neither file before
// the floor's time is due.
func TestCRLFileRaisingFloorIsSavedBeforeConfigReturns(t *testing.T) {
	env := newListenerEnv(t)
	revokedSerial := big.NewInt(4)
	revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
	env.serve()
	if _, err := env.handshake(revoked); err != nil {
		t.Fatal("precondition: handshake of a client the CRL does not revoke yet:", err)
	}
	state, _, _ := env.stateFiles()
	attempts := len(env.attemptTimes())
	env.write(env.cfg.CRLFile, env.rootCRL(2, revokedSerial))
	if _, err := env.l.Config(); err != nil {
		t.Fatal("Config with the new CRL:", err)
	}
	saved, savedMinimum, floor := env.stateFiles()
	if floor.Numbers[fingerprint(env.root)] != "2" || !floor.Revoked[env.revokedKey(revokedSerial)] {
		t.Fatalf("the state file holds %v %v when Config returns, want CRL number 2 and the revoked serial", floor.Numbers, floor.Revoked)
	}
	if n := len(env.attemptTimes()) - attempts; n != 1 || os.SameFile(state, saved) {
		t.Fatal("Config did not make exactly one attempt to save the floor, one that replaced the state file")
	}
	if _, err := env.handshake(revoked); err == nil {
		t.Fatal("client revoked by the new CRL accepted")
	}
	for range 3 {
		if _, err := env.handshake(env.client); err != nil {
			t.Fatal("handshake:", err)
		}
		if _, err := env.l.Config(); err != nil {
			t.Fatal("Config:", err)
		}
	}
	after, afterMinimum, _ := env.stateFiles()
	if !os.SameFile(saved, after) || !os.SameFile(savedMinimum, afterMinimum) || len(env.attemptTimes())-attempts != 1 {
		t.Fatal("calls with the same CRL saved the floor again before its time was due")
	}
}

// The floor that a fetched CRL raises applies to handshakes while its save is
// held, and is saved once released.
func TestFetchedCRLRaisingFloorAppliesThenIsSaved(t *testing.T) {
	env := newListenerEnv(t)
	revokedSerial := big.NewInt(4)
	revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
	env.withFetch(env.rootCRL(1))
	env.serve()
	start := env.savedFloor()
	env.readiness()
	env.fetches.arm()
	env.clock.move(refreshInterval)
	env.fetches.waitHeld(t, 3*time.Second, "the fetch")
	eventually(t, 3*time.Second, "the save of the floor's time that came due with the fetch", func() error {
		if at := env.savedFloor().At; at.Before(start.At.Add(refreshInterval)) {
			return fmt.Errorf("saved time %v", at)
		}
		return nil
	})
	env.saves.arm()
	env.setReply(env.rootCRL(2, revokedSerial), nil)
	env.fetches.release()
	env.awaitFetchReturn(time.Second)
	env.saves.waitHeld(t, 3*time.Second, "the save of the raised floor")
	eventually(t, 3*time.Second, "the client the fetched CRL revokes is refused", func() error {
		if _, err := env.handshake(revoked); err == nil {
			return errors.New("handshake accepted")
		}
		return nil
	})
	if err := inTime(time.Second, func() error { _, err := env.handshake(env.client); return err }); err != nil {
		t.Fatal("handshake while the save is held:", err)
	}
	if err := inTime(time.Second, env.l.Ready); err != nil {
		t.Fatal("Ready while the save is held:", err)
	}
	env.saves.release()
	eventually(t, 3*time.Second, "the raised floor is saved", func() error {
		if floor := env.savedFloor(); floor.Numbers[fingerprint(env.root)] != "2" || !floor.Revoked[env.revokedKey(revokedSerial)] {
			return fmt.Errorf("saved floor %v %v", floor.Numbers, floor.Revoked)
		}
		return nil
	})
}

// A fetched CRL that is refused, for a number below the floor or for a
// ThisUpdate after the loader's clock, refuses Ready and handshakes and adds
// neither its number nor its serials to the floor. A later fetch of a valid
// CRL restores service.
func TestRefusedFetchedCRLAddsNothingToFloor(t *testing.T) {
	cases := []struct {
		name string
		// refused returns the refused CRL, which revokes both serials, for a
		// loader whose clock reads now.
		refused func(env *listenerEnv, now time.Time, serials ...*big.Int) []byte
	}{
		{"number below the floor", func(env *listenerEnv, now time.Time, serials ...*big.Int) []byte {
			return env.rootCRL(1, serials...)
		}},
		{"ThisUpdate after the clock", func(env *listenerEnv, now time.Time, serials ...*big.Int) []byte {
			return env.crl(env.root, env.rootKey, big.NewInt(3), now.Add(10*time.Minute), now.Add(20*time.Minute), serials...)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := newListenerEnv(t)
			revokedSerial, clientSerial := big.NewInt(4), env.client.Leaf.SerialNumber
			revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
			env.withFetch(env.rootCRL(2, revokedSerial))
			env.serve()
			start := env.savedFloor()
			env.readiness()
			env.setReply(c.refused(env, env.clock.now().Add(refreshInterval), revokedSerial, clientSerial), nil)
			env.clock.move(refreshInterval)
			env.awaitFetchReturn(3 * time.Second)
			eventually(t, 3*time.Second, "Ready and handshakes are refused", env.refused)
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
				if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
					t.Fatal("Ready with the refused CRL:", err)
				}
				time.Sleep(100 * time.Millisecond)
				if _, err := env.handshake(env.client); err == nil {
					t.Fatal("handshake accepted with the refused CRL")
				}
			}
			env.setReply(env.rootCRL(2, revokedSerial), nil)
			clockMoveAt := time.Now()
			env.clock.move(refreshInterval)
			env.awaitFetchReturn(3 * time.Second)
			eventually(t, 3*time.Second, "Ready and handshakes succeed with a valid CRL", env.served)
			if _, err := env.handshake(revoked); err == nil {
				t.Fatal("revoked client accepted")
			}
			eventually(t, 15*time.Second, "the floor's time is saved", func() error {
				if at := env.savedFloor().At; at.Before(start.At.Add(2 * refreshInterval)) {
					env.l.mu.Lock()
					saving, failed := env.l.saving != nil, env.l.failed
					env.l.mu.Unlock()
					return fmt.Errorf("saved time %v, clock move at %v, save attempt starts %v, saving=%t, failed=%t",
						at, clockMoveAt, env.attemptTimes(), saving, failed)
				}
				return nil
			})
			if floor := env.savedFloor(); floor.Numbers[fingerprint(env.root)] != "2" || floor.Revoked[env.revokedKey(clientSerial)] {
				t.Fatalf("saved floor %v %v holds what the refused CRL listed", floor.Numbers, floor.Revoked)
			}
		})
	}
}

// A CRL file refused only because its ThisUpdate is after the loader's clock is
// accepted once the clock reaches it, with no change to the file.
func TestCRLAcceptedOnceItsThisUpdatePasses(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	env.readiness()
	thisUpdate := env.clock.now().Add(3 * time.Second)
	env.write(env.cfg.CRLFile, env.crl(env.root, env.rootKey, big.NewInt(1), thisUpdate, env.start.Add(20*time.Minute)))
	eventually(t, time.Second, "Ready and handshakes are refused before ThisUpdate", env.refused)
	env.clock.set(thisUpdate)
	eventually(t, 2*time.Second, "Ready and handshakes succeed once ThisUpdate passes", env.served)
}

// With the CRL unchanged, the floor is saved exactly once after its saved time
// is refreshInterval old, at a time no earlier than that, and not before.
func TestFloorTimeSavedOncePerInterval(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	env.readiness()
	for range 2 {
		state, minimum, floor := env.stateFiles()
		attempts := len(env.attemptTimes())
		due := floor.At.Add(refreshInterval)
		env.clock.set(due.Add(-time.Second))
		time.Sleep(300 * time.Millisecond)
		gotState, gotMinimum, _ := env.stateFiles()
		if len(env.attemptTimes()) != attempts || !os.SameFile(state, gotState) || !os.SameFile(minimum, gotMinimum) {
			t.Fatal("the floor was saved before its saved time was one interval old")
		}
		env.clock.set(due)
		eventually(t, 3*time.Second, "one save", func() error {
			if got, _, _ := env.stateFiles(); os.SameFile(state, got) {
				return errors.New("the state file was not replaced")
			}
			return nil
		})
		time.Sleep(300 * time.Millisecond)
		if n := len(env.attemptTimes()) - attempts; n != 1 {
			t.Fatal("not exactly one attempt to save the floor once it was due")
		}
		saved := env.savedFloor()
		if saved.At.Before(due) || !reflect.DeepEqual(saved.Numbers, floor.Numbers) || !reflect.DeepEqual(saved.Revoked, floor.Revoked) {
			t.Fatalf("saved floor at %v with %v %v, want a time no earlier than %v and the same numbers and revocations", saved.At, saved.Numbers, saved.Revoked, due)
		}
	}
}

// A failed save refuses Config, Ready and handshakes until a save of the
// floor in memory succeeds. While handshakes and Ready calls keep arriving for
// 3 s, the save hook records at least two attempts to save in that time, and
// no two that started less than retryGap apart, allowing 50 ms for
// scheduling.
func TestFailedSaveRefusesUntilASaveSucceeds(t *testing.T) {
	t.Run("raised floor", func(t *testing.T) {
		t.Parallel()
		env := newListenerEnv(t)
		revokedSerial := big.NewInt(4)
		revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
		env.serve()
		if err := os.Chmod(env.dir, 0750); err != nil {
			t.Fatal(err)
		}
		env.write(env.cfg.CRLFile, env.rootCRL(2, revokedSerial))
		first := len(env.attemptTimes())
		if err := inTime(3*time.Second, func() error { _, err := env.l.Config(); return err }); !errors.Is(err, ErrUnavailable) {
			t.Fatal("Config whose save failed:", err)
		}
		if err := env.refused(); err != nil {
			t.Fatal("after the failed save:", err)
		}
		from := time.Now()
		readiness := env.readiness()
		end := from.Add(3 * time.Second)
		for time.Now().Before(end) {
			if _, err := env.handshake(env.client); err == nil {
				t.Error("handshake accepted while the floor is not saved")
			}
			time.Sleep(500 * time.Millisecond)
		}
		for _, call := range readiness.since(from) {
			if !errors.Is(call.err, ErrUnavailable) {
				t.Fatal("Ready while the floor is not saved:", call.err)
			}
		}
		attempts := env.attemptTimes()[first:]
		inWindow := 0
		for i, at := range attempts {
			if !at.Before(from) && at.Before(end) {
				inWindow++
			}
			if i > 0 && at.Sub(attempts[i-1]) < retryGap-50*time.Millisecond {
				t.Fatal("two attempts to save the floor started closer together than retryGap allows")
			}
		}
		if inWindow < 2 {
			t.Fatal("fewer than two attempts to save the floor started in 3 s")
		}
		if err := os.Chmod(env.dir, 0700); err != nil {
			t.Fatal(err)
		}
		eventually(t, 3*time.Second, "the raised floor is saved and served", func() error {
			if floor := env.savedFloor(); floor.Numbers[fingerprint(env.root)] != "2" || !floor.Revoked[env.revokedKey(revokedSerial)] {
				return fmt.Errorf("saved floor %v %v", floor.Numbers, floor.Revoked)
			}
			return env.served()
		})
		if _, err := env.handshake(revoked); err == nil {
			t.Fatal("revoked client accepted")
		}
		readiness.end()
		env.write(env.cfg.CRLFile, env.rootCRL(1))
		if restarted, err := New(env.cfg); err == nil {
			if config, err := restarted.Config(); err == nil && config.VerifyConnection(env.connection(revoked)) == nil {
				t.Fatal("restart with the earlier CRL accepted the revoked client")
			}
		}
	})
	t.Run("floor's time", func(t *testing.T) {
		t.Parallel()
		env := newListenerEnv(t)
		env.serve()
		start := env.savedFloor()
		env.readiness()
		if err := os.Chmod(env.dir, 0750); err != nil {
			t.Fatal(err)
		}
		env.clock.move(refreshInterval)
		eventually(t, 3*time.Second, "Ready and handshakes are refused once the save fails", env.refused)
		if err := os.Chmod(env.dir, 0700); err != nil {
			t.Fatal(err)
		}
		eventually(t, 3*time.Second, "the floor's time is saved and served", func() error {
			if at := env.savedFloor().At; at.Before(start.At.Add(refreshInterval)) {
				return fmt.Errorf("saved time %v", at)
			}
			return env.served()
		})
	})
}

// New refuses a state file whose time is later than the clock.
func TestNewRefusesFloorTimeAfterClock(t *testing.T) {
	env := newListenerEnv(t)
	if _, err := New(env.cfg); err != nil {
		t.Fatal(err)
	}
	floor := env.savedFloor()
	floor.At = time.Now().UTC().Add(time.Hour)
	raw, err := json.Marshal(floor)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	env.write(env.cfg.StateFile, raw)
	env.write(env.cfg.StateFile+".minimum", []byte(hex.EncodeToString(sum[:])))
	if _, err := New(env.cfg); err == nil {
		t.Fatal("state file with a time after the clock accepted")
	}
}

// A call whose clock reads earlier than an earlier call's reading is refused,
// although the saved floor's time is earlier than both.
func TestClockBehindAnEarlierCallIsRefused(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	env.clock.move(10 * time.Second)
	at := env.clock.now()
	if _, err := env.l.Config(); err != nil {
		t.Fatal(err)
	}
	if saved := env.savedFloor().At; !saved.Before(at.Add(-5 * time.Second)) {
		t.Fatalf("precondition: saved time %v is not earlier than the second call", saved)
	}
	env.clock.move(-5 * time.Second)
	if _, err := env.l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with the clock behind an earlier call:", err)
	}
	if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Ready with the clock behind an earlier call:", err)
	}
}
