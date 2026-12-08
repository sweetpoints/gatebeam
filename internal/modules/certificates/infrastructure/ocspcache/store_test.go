package ocspcache_test

import (
	"fmt"
	"gatebeam/internal/modules/certificates/domain"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCacheStoreRejectsUnsafeRecovery(t *testing.T) {
	for _, damage := range []string{"missing-floor", "floor-permissions", "response-symlink", "clock-rollback", "clock-rollback-nanosecond", "traversal"} {
		t.Run(damage, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cache")
			store, err := ocspcache.NewStore(root)
			if err != nil {
				t.Fatal(err)
			}
			key := strings.Repeat("a", 64)
			now := time.Now().UTC()
			if err = store.Record(t.Context(), now, nil); err != nil {
				t.Fatal(err)
			}
			if err = store.Save(t.Context(), key, domain.CachedStatus{DER: []byte("signed DER owned by service"), ObservedAt: now}); err != nil {
				t.Fatal(err)
			}
			switch damage {
			case "missing-floor":
				if err = os.Remove(filepath.Join(root, "floor.json")); err != nil {
					t.Fatal(err)
				}
				if _, err = ocspcache.NewStore(root); err == nil {
					t.Fatal("missing revocation floor reset")
				}
			case "floor-permissions":
				if err = os.Chmod(filepath.Join(root, "floor.json"), 0644); err != nil {
					t.Fatal(err)
				}
				if _, err = ocspcache.NewStore(root); err == nil {
					t.Fatal("unprotected floor accepted")
				}
			case "response-symlink":
				path := filepath.Join(root, key+".json")
				if err = os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(filepath.Join(root, "floor.json"), path); err != nil {
					t.Fatal(err)
				}
				if _, err = store.Load(t.Context(), key); err == nil {
					t.Fatal("symlink response accepted")
				}
			case "clock-rollback":
				if err = store.Record(t.Context(), now.Add(-time.Second), nil); err == nil {
					t.Fatal("clock rolled back")
				}
			case "clock-rollback-nanosecond":
				if err = store.Record(t.Context(), now.Add(-time.Nanosecond), nil); err == nil {
					t.Fatal("clock rolled back by a nanosecond")
				}
			case "traversal":
				if err = store.Save(t.Context(), "../escape", domain.CachedStatus{DER: []byte("bad"), ObservedAt: now}); err == nil {
					t.Fatal("escaped cache root")
				}
			}
		})
	}
}

func TestCacheCapacityEvictsWithoutRemovingRevocationFloor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	store, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	revokedKey := strings.Repeat("b", 64)
	if err = store.Record(t.Context(), now, []string{revokedKey}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1024; i++ {
		if err = os.WriteFile(filepath.Join(root, fmt.Sprintf("%064x.json", i)), []byte(`{"DER":"AA==","ObservedAt":"2026-11-08T00:00:00Z"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = store.Save(t.Context(), strings.Repeat("f", 64), domain.CachedStatus{DER: []byte("new signed response"), ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, "*.json"))
	if err != nil || len(files) != 1026 {
		t.Fatalf("cache capacity not bounded: %d %v", len(files), err)
	}
	if floor, err := store.Floor(t.Context(), revokedKey); err != nil || !floor.Revoked {
		t.Fatal("eviction lost revocation floor")
	}
}

func TestCacheFloorCannotBeRolledBackIndependently(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	store, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("a", 64)
	now := time.Now().UTC()
	if err = store.Record(t.Context(), now, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "floor.json")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Record(t.Context(), now.Add(time.Second), []string{key}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if floor, err := store.Floor(t.Context(), key); err == nil && !floor.Revoked {
		t.Fatal("restored old floor resurrected good status")
	}
}

func TestCacheRecoversAbandonedAtomicWrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	if _, err := ocspcache.NewStore(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ".status-abandoned")
	if err := os.WriteFile(path, make([]byte, 64<<10), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ocspcache.NewStore(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("crashed writes accumulate outside bounded cache")
	}
}

func TestCacheFloorTimeIsNotMovedBackByAnotherStore(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	first, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().UTC()
	if err = first.Record(t.Context(), later, nil); err != nil {
		t.Fatal(err)
	}
	_ = second.Record(t.Context(), later.Add(-time.Second), nil)

	reopened, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if floor, err := reopened.Floor(t.Context(), strings.Repeat("a", 64)); err != nil || !floor.At.Equal(later) {
		t.Fatalf("persisted floor time %v (%v), want %v", floor.At, err, later)
	}
	if err = reopened.Record(t.Context(), later.Add(-time.Nanosecond), nil); err == nil {
		t.Fatal("reopened store accepted a time 1ns before its persisted floor")
	}
}

func TestConcurrentCacheFloorRecordsKeepTheLatestTime(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	store, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	times := make([]time.Time, 32)
	for i := range times {
		times[i] = start.Add(time.Duration(i) * time.Millisecond)
	}
	latest := times[len(times)-1]
	rand.Shuffle(len(times), func(i, j int) { times[i], times[j] = times[j], times[i] })
	var wg sync.WaitGroup
	for _, at := range times {
		wg.Go(func() { _ = store.Record(t.Context(), at, nil) })
	}
	wg.Wait()

	if floor, err := store.Floor(t.Context(), strings.Repeat("a", 64)); err != nil || !floor.At.Equal(latest) {
		t.Fatalf("persisted floor time %v (%v), want the latest recorded %v", floor.At, err, latest)
	}
	reopened, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Record(t.Context(), latest.Add(-time.Nanosecond), nil); err == nil {
		t.Fatal("reopened store accepted a time 1ns before the latest recorded")
	}
}

func TestCacheFloorRecordsFromTwoStoresKeepBothRevocations(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	first, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	revokedBySecond, revokedByFirst := strings.Repeat("d", 64), strings.Repeat("e", 64)
	now := time.Now().UTC()
	if err = second.Record(t.Context(), now, []string{revokedBySecond}); err != nil {
		t.Fatal(err)
	}
	if err = first.Record(t.Context(), now.Add(time.Second), []string{revokedByFirst}); err != nil {
		t.Fatal(err)
	}

	reopened, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{revokedBySecond, revokedByFirst} {
		if floor, err := reopened.Floor(t.Context(), key); err != nil || !floor.Revoked {
			t.Fatalf("reopened store reports %s revoked %v (%v), want revoked", key[:8], floor.Revoked, err)
		}
	}
}
