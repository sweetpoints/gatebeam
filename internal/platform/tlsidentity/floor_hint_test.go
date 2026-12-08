package tlsidentity

import (
	"errors"
	"math/big"
	"testing"
)

// RevocationFloorNearLimit reports a floor of 49,152 serials or more, three
// quarters of floorRevokedLimit, and not one of 49,151. Floors of 49,152 and of
// floorRevokedLimit serials are served, and the report stays while a floor
// over that limit is refused.
func TestRevocationFloorNearLimitFromThreeQuarters(t *testing.T) {
	env := newRetentionEnv(t)
	listed := []*big.Int{newSerial(t, 20)}
	env.rootCRL(1, listed...)
	l := env.mustRestart("with CRL number 1")
	if l.RevocationFloorNearLimit() {
		t.Fatal("floor of one serial reported near its limit")
	}
	// grow adds to the floor serials that no CRL lists and one new serial
	// that the next CRL lists, so that the floor holds total serials. It
	// returns Config's error: nil once that floor is saved, ErrUnavailable
	// when the save is refused.
	grow := func(total int) error {
		t.Helper()
		l.mu.Lock()
		n := len(l.floor.Revoked)
		l.mu.Unlock()
		env.addRevoked(l, total-n-1)
		listed = append(listed, newSerial(t, 20))
		env.rootCRL(int64(len(listed)), listed...)
		_, err := l.Config()
		return err
	}
	if err := grow(49151); err != nil {
		t.Fatal("Config with a floor of 49,151 serials:", err)
	}
	if l.RevocationFloorNearLimit() {
		t.Fatal("floor of 49,151 serials reported near its limit")
	}
	for _, total := range []int{49152, floorRevokedLimit} {
		if err := grow(total); err != nil {
			t.Fatalf("Config with a floor of %d serials: %v", total, err)
		}
		if err := l.Ready(); err != nil {
			t.Fatalf("Ready with a floor of %d serials: %v", total, err)
		}
		if !l.RevocationFloorNearLimit() {
			t.Fatalf("floor of %d serials not reported near its limit", total)
		}
	}
	if err := grow(floorRevokedLimit + 1); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with a floor over the entry limit:", err)
	}
	if !l.RevocationFloorNearLimit() {
		t.Fatal("floor over the entry limit not reported near its limit")
	}
}
