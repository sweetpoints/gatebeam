package tlsidentity

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFloorSaveCanResume(t *testing.T) {
	for _, file := range []string{".crl", ".pending", "", ".minimum"} {
		for _, initial := range []bool{false, true} {
			name := map[string]string{".crl": "CRL", ".pending": "checkpoint", "": "state", ".minimum": "minimum"}[file]
			if initial {
				name += "/initial"
			}
			t.Run(name, func(t *testing.T) {
				env := newListenerEnv(t)
				env.withFetch(env.rootCRL(1))
				if !initial {
					if _, err := New(env.cfg); err != nil {
						t.Fatal(err)
					}
				}
				env.setReply(env.rootCRL(2, env.client.Leaf.SerialNumber), nil)
				err := stopFloorSave(env, file)
				if !errors.Is(err, ErrUnavailable) {
					t.Errorf("expected interrupted save, got %v", err)
				}
				env.setReply(nil, errors.New("status offline"))
				if _, err := New(env.cfg); err != nil {
					t.Fatalf("restart after interrupted save: %v", err)
				}
				env.setReply(env.rootCRL(2, env.client.Leaf.SerialNumber), nil)
				if _, err := New(env.cfg); err != nil {
					t.Fatalf("complete save after restart: %v", err)
				}
				env.setReply(nil, errors.New("status offline"))
				if _, err := New(env.cfg); err != nil {
					t.Fatalf("restart after completing save: %v", err)
				}
			})
		}
	}
	for _, step := range []string{"minimum published", "recovered minimum published"} {
		t.Run(step, func(t *testing.T) {
			env := newListenerEnv(t)
			env.withFetch(env.rootCRL(1))
			if _, err := New(env.cfg); err != nil {
				t.Fatal(err)
			}
			env.setReply(env.rootCRL(2), nil)
			if err := stopFloorSave(env, ".minimum"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("expected interrupted save, got %v", err)
			}
			path := env.cfg.StateFile
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			minimum := floorDigest(raw)
			if step == "minimum published" {
				staged := filepath.Join(env.dir, "minimum")
				env.write(staged, []byte(minimum))
				if err := os.Rename(staged, path+".minimum"); err != nil {
					t.Fatal(err)
				}
			} else {
				env.setReply(env.rootCRL(3), nil)
				if err := stopFloorSave(env, ".crl"); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("expected interrupted recovery save, got %v", err)
				}
			}
			if raw, err := os.ReadFile(path + ".minimum"); err != nil || string(raw) != minimum {
				t.Fatalf("minimum does not match state: %v", err)
			}
			if _, err := os.Stat(path + ".pending"); err != nil {
				t.Fatalf("checkpoint unavailable: %v", err)
			}
			env.setReply(nil, errors.New("status offline"))
			if _, err := New(env.cfg); err != nil {
				t.Fatalf("restart after publishing minimum: %v", err)
			}
		})
	}
}

func stopFloorSave(env *listenerEnv, file string) error {
	env.t.Helper()
	_, err := newLoader(env.cfg, hooks{save: func(write func() error) error {
		path := env.cfg.StateFile + file
		before := filepath.Join(env.dir, "before")
		err := os.Rename(path, before)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			env.t.Fatal(err)
		}
		hadFile := err == nil
		if err := os.Mkdir(path, 0700); err != nil {
			env.t.Fatal(err)
		}
		result := write()
		if err := os.Remove(path); err != nil {
			env.t.Fatal(err)
		}
		if hadFile {
			if err := os.Rename(before, path); err != nil {
				env.t.Fatal(err)
			}
		}
		return result
	}})
	return err
}

func TestFloorStateMustMatchCompletedSave(t *testing.T) {
	env := newListenerEnv(t)
	env.write(env.cfg.CRLFile, env.rootCRL(2))
	if _, err := New(env.cfg); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(env.cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	env.write(env.cfg.CRLFile, env.rootCRL(3))
	if _, err := New(env.cfg); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(env.cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("missing state", func(t *testing.T) {
		if err := os.Remove(env.cfg.StateFile); err != nil {
			t.Fatal(err)
		}
		assertStartupRefusal(t, env.cfg, hooks{}, "state file", false)
	})
	t.Run("older state", func(t *testing.T) {
		env.write(env.cfg.StateFile, old)
		assertStartupRefusal(t, env.cfg, hooks{}, "state file checkpoint", false)
	})
	t.Run("missing minimum", func(t *testing.T) {
		env.write(env.cfg.StateFile, current)
		if err := os.Remove(env.cfg.StateFile + ".minimum"); err != nil {
			t.Fatal(err)
		}
		assertStartupRefusal(t, env.cfg, hooks{}, "state file checkpoint", false)
	})
}

func TestStoredCRLStartupChecksValidityWindow(t *testing.T) {
	env := newListenerEnv(t)
	env.withFetch(env.crl(env.root, env.rootKey, big.NewInt(2), env.start.Add(-time.Second), env.start.Add(time.Minute)))
	if _, err := env.newLoader(); err != nil {
		t.Fatal(err)
	}
	env.setReply(nil, errors.New("status offline"))
	if _, err := env.newLoader(); err != nil {
		t.Errorf("valid stored CRL did not support startup: %v", err)
	}
	env.clock.move(2 * time.Minute)
	assertStartupRefusal(t, env.cfg, hooks{now: env.clock.now}, "CRL fetch failed and the CRL file is below the saved floor", true)
	env.write(env.cfg.CRLFile, env.rootCRL(2))
	if _, err := env.newLoader(); err != nil {
		t.Fatalf("valid configured CRL did not support startup: %v", err)
	}
}

func TestAdmittedCRLRefreshSupportsRestart(t *testing.T) {
	env := newListenerEnv(t)
	env.withFetch(env.rootCRL(1))
	env.serve()
	env.setReply(env.rootCRL(2), nil)
	env.clock.move(refreshInterval + time.Second)
	eventually(t, 5*time.Second, "refreshed status checkpoint", func() error {
		if err := env.l.Ready(); err != nil {
			return err
		}
		if env.savedFloor().Numbers[fingerprint(env.root)] != "2" {
			return errors.New("refreshed status not saved")
		}
		if _, err := os.Stat(env.cfg.StateFile + ".pending"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("status checkpoint not complete")
		}
		return nil
	})
	env.setReply(nil, errors.New("status offline"))
	if _, err := env.newLoader(); err != nil {
		t.Fatalf("refreshed CRL did not support restart: %v", err)
	}
}

func TestStartupRefusalNamesCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		want  string
		retry bool
		setup func(*listenerEnv) hooks
	}{
		{"configuration", "revocation configuration", false, func(e *listenerEnv) hooks { e.cfg.NodeID = ""; return hooks{} }},
		{"certificate", "server certificate and key", false, func(e *listenerEnv) hooks { e.write(e.cfg.CertificateFile, nil); return hooks{} }},
		{"key", "server certificate and key", false, func(e *listenerEnv) hooks { e.write(e.cfg.KeyFile, nil); return hooks{} }},
		{"trust", "trust file", false, func(e *listenerEnv) hooks { e.write(e.cfg.TrustFile, nil); return hooks{} }},
		{"crl file", "CRL file: CRL validation", false, func(e *listenerEnv) hooks { e.write(e.cfg.CRLFile, nil); return hooks{} }},
		{"expired crl", "CRL file: CRL validity window", false, func(e *listenerEnv) hooks {
			e.write(e.cfg.CRLFile, e.crl(e.root, e.rootKey, big.NewInt(1), e.start.Add(-time.Minute), e.start.Add(-time.Second)))
			return hooks{}
		}},
		{"fetched crl", "fetched CRL: CRL validation", false, func(e *listenerEnv) hooks { e.withFetch([]byte("not a CRL")); return hooks{} }},
		{"fetch and file", "CRL fetch failed, fallback check: CRL file: CRL validation", false, func(e *listenerEnv) hooks {
			e.write(e.cfg.CRLFile, nil)
			e.withFetch(nil)
			e.setReply(nil, errors.New("status offline"))
			return hooks{}
		}},
		{"state file", "state file", false, func(e *listenerEnv) hooks {
			if err := os.Mkdir(e.cfg.StateFile, 0700); err != nil {
				e.t.Fatal(err)
			}
			return hooks{}
		}},
		{"state contents", "state contents", false, func(e *listenerEnv) hooks {
			writeStartupState(e, []byte("invalid"))
			return hooks{}
		}},
		{"saved CRL number", "CRL file: saved CRL number", false, func(e *listenerEnv) hooks {
			raw, err := json.Marshal(statusFloor{
				NodeID: e.cfg.NodeID, Numbers: map[string]string{fingerprint(e.root): "invalid"}, Revoked: map[string]bool{},
			})
			if err != nil {
				e.t.Fatal(err)
			}
			writeStartupState(e, raw)
			return hooks{}
		}},
		{"minimum", "state file minimum", false, func(e *listenerEnv) hooks {
			if _, err := New(e.cfg); err != nil {
				e.t.Fatal(err)
			}
			e.write(e.cfg.StateFile+".minimum", []byte("invalid"))
			return hooks{}
		}},
		{"node binding", "state node identity", false, func(e *listenerEnv) hooks {
			if _, err := New(e.cfg); err != nil {
				e.t.Fatal(err)
			}
			e.cfg.NodeID = "other/1"
			return hooks{}
		}},
		{"state clock", "state clock", false, func(e *listenerEnv) hooks {
			if _, err := New(e.cfg); err != nil {
				e.t.Fatal(err)
			}
			return hooks{now: func() time.Time { return e.start.Add(-time.Minute) }}
		}},
		{"fetch clock", "CRL fetch clock", false, func(e *listenerEnv) hooks {
			e.withFetch(e.rootCRL(1))
			now := e.start
			return hooks{now: func() time.Time { now = now.Add(-time.Second); return now }}
		}},
		{"crl number", "CRL file: CRL number below the saved floor", false, func(e *listenerEnv) hooks {
			e.write(e.cfg.CRLFile, e.rootCRL(2))
			if _, err := New(e.cfg); err != nil {
				e.t.Fatal(err)
			}
			e.write(e.cfg.CRLFile, e.rootCRL(1))
			return hooks{}
		}},
		{"expired CRL file below floor", "CRL fetch failed and the CRL file is below the saved floor", true, func(e *listenerEnv) hooks {
			e.write(e.cfg.CRLFile, e.rootCRL(2))
			if _, err := New(e.cfg); err != nil {
				e.t.Fatal(err)
			}
			e.write(e.cfg.CRLFile, e.crl(e.root, e.rootKey, big.NewInt(1), e.start.Add(-time.Minute), e.start.Add(-time.Second)))
			e.withFetch(nil)
			e.setReply(nil, errors.New("status offline"))
			return hooks{}
		}},
		{"save", "save state", false, func(e *listenerEnv) hooks {
			return hooks{save: func(func() error) error { return errors.New("write unavailable") }}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newListenerEnv(t)
			h := tc.setup(env)
			assertStartupRefusal(t, env.cfg, h, tc.want, tc.retry)
		})
	}
}

func writeStartupState(env *listenerEnv, raw []byte) {
	env.write(env.cfg.StateFile, raw)
	env.write(env.cfg.StateFile+".minimum", []byte(floorDigest(raw)))
}

func assertStartupRefusal(t *testing.T, cfg Config, h hooks, check string, retry bool) {
	t.Helper()
	_, err := newLoader(cfg, h)
	if !errors.Is(err, ErrUnavailable) || !strings.HasPrefix(err.Error(), check+": "+ErrUnavailable.Error()) {
		t.Fatalf("startup refusal must name %q and match ErrUnavailable, got %v", check, err)
	}
	if got := errors.Is(err, ErrStartupCRLUnavailable); got != retry {
		t.Fatalf("startup refusal %q: retryable = %t, want %t", check, got, retry)
	}
}
