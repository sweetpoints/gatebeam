//go:build integration

package auth_test

import (
	"context"
	"errors"
	"gatebeam/internal/modules/identity/application/auth"
	"gatebeam/internal/modules/identity/domain"
	"gatebeam/internal/modules/identity/infrastructure/password"
	"strings"
	"testing"
	"time"
)

// matchingPassword reports a match for every Verify call.
type matchingPassword struct{}

func (matchingPassword) Hash(plain string) (string, error)  { return "matching:" + plain, nil }
func (matchingPassword) Verify(string, string) (bool, bool) { return true, false }

func TestVerifyMatchDoesNotOverrideARefusal(t *testing.T) {
	s, now, p := fixtureWithPassword(t, matchingPassword{})
	ctx := context.Background()
	const pw = "a password of some length"
	locked := seedAccount(t, p, domain.Account{Name: "locked", State: domain.Active, PasswordHash: "matching:stored", LockedUntil: now.Add(time.Hour)})
	t.Run("login/locked account", func(t *testing.T) {
		challenge, e := s.BeginLogin(ctx, locked.Name, pw)
		if !errors.Is(e, auth.ErrDenied) || challenge != (auth.LoginChallenge{}) {
			t.Errorf("login returned %+v, %v, want ErrDenied and no challenge", challenge, e)
		}
		if n := storedChallenges(t, p, locked.ID); n != 0 {
			t.Errorf("login stored %d challenges, want none", n)
		}
	})
	for _, c := range []struct {
		name    string
		account domain.Account
	}{
		{"recovery/locked account", locked},
		{"recovery/pending account without a password", seedAccount(t, p, domain.Account{Name: "pending", State: domain.Pending})},
		{"recovery/disabled account", seedAccount(t, p, domain.Account{Name: "disabled", State: domain.Disabled, PasswordHash: "matching:stored"})},
	} {
		t.Run(c.name, func(t *testing.T) {
			code := seedRecoveryCode(t, p, c.account.ID)
			invitation, e := s.Recover(ctx, c.account.Name, pw, code)
			if !errors.Is(e, auth.ErrDenied) || invitation != (auth.EnrollmentChallenge{}) {
				t.Errorf("recovery returned %+v, %v, want ErrDenied and no invitation", invitation, e)
			}
			if recoveryCodeConsumed(t, p, c.account.ID, code) {
				t.Error("recovery consumed the recovery code")
			}
		})
	}
}

func TestFailureAccountingOfDeniedLoginAndRecovery(t *testing.T) {
	s, _, p := fixture(t)
	ctx := context.Background()
	hash, e := password.New().Hash("the stored password of the accounts")
	if e != nil {
		t.Fatal(e)
	}
	const wrong = "a different password of some length"
	login := func(name string) error { _, e := s.BeginLogin(ctx, name, wrong); return e }
	recoverWith := func(name string) error {
		_, e := s.Recover(ctx, name, wrong, strings.Repeat("A", 43))
		return e
	}

	for _, c := range []struct {
		name    string
		account domain.Account
		request func(string) error
	}{
		{"login/pending account without a password", domain.Account{Name: "pending", State: domain.Pending}, login},
		{"login/disabled account without a password", domain.Account{Name: "disabled-cleared", State: domain.Disabled}, login},
		{"login/disabled account, wrong password", domain.Account{Name: "disabled", State: domain.Disabled, PasswordHash: hash}, login},
		{"login/malformed stored hash", domain.Account{Name: "malformed", State: domain.Active, PasswordHash: malformedHash}, login},
		{"recovery/stored hash below the accepted bounds", domain.Account{Name: "below-bounds", State: domain.Active, PasswordHash: belowBoundsHash}, recoverWith},
	} {
		t.Run(c.name, func(t *testing.T) {
			seedAccount(t, p, c.account)
			before := storedAccount(t, p, c.account.Name)
			if e := c.request(c.account.Name); !errors.Is(e, auth.ErrDenied) {
				t.Fatalf("request returned %v, want ErrDenied", e)
			}
			after := storedAccount(t, p, c.account.Name)
			if after.Failures != 1 || !after.LockedUntil.Equal(before.LockedUntil) {
				t.Errorf("request left %d failures and locked until %v, want 1 and %v", after.Failures, after.LockedUntil, before.LockedUntil)
			}
		})
	}
}

func TestRefusalsWithoutVerifyingTheStoredHashLeaveFailuresAndLockUnchanged(t *testing.T) {
	s, now, p := fixture(t)
	ctx := context.Background()
	hash, e := password.New().Hash("the stored password of the accounts")
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []domain.Account{
		{Name: "locked", State: domain.Active, PasswordHash: hash, Failures: 2, LockedUntil: now.Add(time.Hour)},
		{Name: "disabled", State: domain.Disabled, PasswordHash: hash, Failures: 2},
		{Name: "pending", State: domain.Pending, Failures: 2},
	} {
		seedAccount(t, p, a)
	}
	const wrong = "a different password of some length"
	code := strings.Repeat("A", 43)
	for _, c := range []struct {
		name, account string
		request       func() error
	}{
		{"login/locked account", "locked", func() error { _, e := s.BeginLogin(ctx, "locked", wrong); return e }},
		{"recovery/locked account", "locked", func() error { _, e := s.Recover(ctx, "locked", wrong, code); return e }},
		{"recovery/disabled account", "disabled", func() error { _, e := s.Recover(ctx, "disabled", wrong, code); return e }},
		{"recovery/account without a password", "pending", func() error { _, e := s.Recover(ctx, "pending", wrong, code); return e }},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := storedAccount(t, p, c.account)
			if e := c.request(); !errors.Is(e, auth.ErrDenied) {
				t.Fatalf("request returned %v, want ErrDenied", e)
			}
			after := storedAccount(t, p, c.account)
			if after.Failures != before.Failures || !after.LockedUntil.Equal(before.LockedUntil) {
				t.Errorf("request took failures from %d to %d and locked until from %v to %v, want both unchanged", before.Failures, after.Failures, before.LockedUntil, after.LockedUntil)
			}
		})
	}
}
