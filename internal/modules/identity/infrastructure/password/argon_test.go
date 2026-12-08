package password

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestArgon2idSaltVerifyAndBoundedParsing(t *testing.T) {
	var raw [24]byte
	if _, e := rand.Read(raw[:]); e != nil {
		t.Fatal(e)
	}
	password := base64.RawStdEncoding.EncodeToString(raw[:])
	h := New()
	a, e := h.Hash(password)
	if e != nil {
		t.Fatal(e)
	}
	b, e := h.Hash(password)
	if e != nil {
		t.Fatal(e)
	}
	if a == b {
		t.Fatal("salt reused")
	}
	ok, upgrade := h.Verify(a, password)
	if !ok || upgrade {
		t.Fatal("current hash rejected")
	}
	if ok, _ = h.Verify(a, password+"x"); ok {
		t.Fatal("wrong password accepted")
	}
	for _, v := range []string{"garbage", "$argon2id$v=19$m=4294967295,t=999,p=255$invalid$invalid"} {
		if ok, _ = h.Verify(v, password); ok {
			t.Fatal("malformed hash accepted")
		}
	}
}

// derivation is one call of deriveKey.
type derivation struct {
	memory, iterations uint32
	parallel           uint8
	salt, key          []byte
}

// derivations records every call of deriveKey. While forced is set, each call
// returns a copy of forced instead of deriving.
type derivations struct {
	calls  []derivation
	forced []byte
}

// recordDerivations replaces deriveKey with a recorder until the test ends and
// returns the recorder. Call it before New, so that it also sees the
// derivations New makes.
func recordDerivations(t *testing.T) *derivations {
	t.Helper()
	d := &derivations{}
	library := deriveKey
	deriveKey = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		var key []byte
		if d.forced != nil {
			key = append([]byte(nil), d.forced...)
		} else {
			key = library(password, salt, time, memory, threads, keyLen)
		}
		d.calls = append(d.calls, derivation{memory: memory, iterations: time, parallel: threads, salt: append([]byte(nil), salt...), key: key})
		return key
	}
	t.Cleanup(func() { deriveKey = library })
	return d
}

// hashParts is a PHC string that Hash wrote, split into its parameter
// segment, its parameters, its salt and its key.
type hashParts struct {
	segment            string
	memory, iterations uint32
	parallel           uint8
	salt, key          []byte
}

func splitHash(t *testing.T, encoded string) hashParts {
	t.Helper()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		t.Fatalf("not a PHC string: %q", encoded)
	}
	p := hashParts{segment: parts[3]}
	if _, e := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.iterations, &p.parallel); e != nil {
		t.Fatalf("parameters of %q: %v", encoded, e)
	}
	var e error
	if p.salt, e = base64.RawStdEncoding.DecodeString(parts[4]); e != nil {
		t.Fatal(e)
	}
	if p.key, e = base64.RawStdEncoding.DecodeString(parts[5]); e != nil {
		t.Fatal(e)
	}
	return p
}

// derivedAt reports whether d used the parameters and salt of p.
func derivedAt(d derivation, p hashParts) bool {
	return d.memory == p.memory && d.iterations == p.iterations && d.parallel == p.parallel && bytes.Equal(d.salt, p.salt)
}

// rejectedStrings are stored strings that parse does not accept.
func rejectedStrings() []struct{ name, encoded string } {
	salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	key := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	short := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 8))
	return []struct{ name, encoded string }{
		{"empty", ""},
		{"not a PHC string", "garbage"},
		{"memory below the accepted minimum", "$argon2id$v=19$m=4096,t=3,p=2$" + salt + "$" + key},
		{"memory above the accepted maximum", "$argon2id$v=19$m=131072,t=3,p=2$" + salt + "$" + key},
		{"salt not 16 bytes", "$argon2id$v=19$m=65536,t=3,p=2$" + short + "$" + key},
		{"parameters out of range", "$argon2id$v=19$m=4294967295,t=999,p=255$invalid$invalid"},
	}
}

func TestVerifyDerivesTheStandInOnceForARejectedString(t *testing.T) {
	for _, c := range rejectedStrings() {
		t.Run(c.name, func(t *testing.T) {
			d := recordDerivations(t)
			h := New()
			standIn := splitHash(t, h.standIn)
			for call := 1; call <= 2; call++ {
				d.calls = nil
				if ok, upgrade := h.Verify(c.encoded, "a password of some length"); ok || upgrade {
					t.Fatalf("Verify call %d = (%v, %v), want (false, false)", call, ok, upgrade)
				}
				if len(d.calls) != 1 {
					t.Fatalf("Verify call %d made %d derivations, want 1", call, len(d.calls))
				}
				if got := d.calls[0]; !derivedAt(got, standIn) {
					t.Fatalf("Verify call %d derived at m=%d,t=%d,p=%d with salt %x, want the stand-in's %s with salt %x",
						call, got.memory, got.iterations, got.parallel, got.salt, standIn.segment, standIn.salt)
				}
			}
		})
	}
}

func TestStandInIsTheHashOutputNewMakes(t *testing.T) {
	d := recordDerivations(t)
	h := New()
	if len(d.calls) != 1 {
		t.Fatalf("New made %d derivations, want 1", len(d.calls))
	}
	built := d.calls[0]
	standIn := splitHash(t, h.standIn)
	if !bytes.Equal(standIn.salt, built.salt) || !bytes.Equal(standIn.key, built.key) {
		t.Fatal("the stand-in's salt and key are not those of the derivation New made")
	}
	fresh, e := h.Hash("a password of some length")
	if e != nil {
		t.Fatal(e)
	}
	if current := splitHash(t, fresh).segment; standIn.segment != current {
		t.Fatalf("stand-in parameters %s, want those of a fresh Hash output, %s", standIn.segment, current)
	}
}

func TestStandInMatchNeverGrantsARejectedString(t *testing.T) {
	d := recordDerivations(t)
	h := New()
	d.forced = splitHash(t, h.standIn).key
	if ok, _ := h.Verify(h.standIn, "a password of some length"); !ok {
		t.Fatal("Verify of the stand-in itself reports no match while every derivation returns its key")
	}
	for _, c := range rejectedStrings() {
		d.calls = nil
		if ok, upgrade := h.Verify(c.encoded, "a password of some length"); ok || upgrade {
			t.Errorf("%s: Verify = (%v, %v) while every derivation returns the stand-in's key, want (false, false)", c.name, ok, upgrade)
		}
		if len(d.calls) != 1 {
			t.Errorf("%s: Verify made %d derivations, want 1", c.name, len(d.calls))
		}
	}
}

func TestVerifyDerivesAHashOutputOnceAtItsOwnParameters(t *testing.T) {
	d := recordDerivations(t)
	h := New()
	const password = "a password of some length"
	encoded, e := h.Hash(password)
	if e != nil {
		t.Fatal(e)
	}
	want := splitHash(t, encoded)
	for _, c := range []struct {
		password string
		match    bool
	}{{password, true}, {password + "x", false}} {
		d.calls = nil
		if ok, upgrade := h.Verify(encoded, c.password); ok != c.match || upgrade {
			t.Fatalf("Verify(%q) = (%v, %v), want (%v, false)", c.password, ok, upgrade, c.match)
		}
		if len(d.calls) != 1 {
			t.Fatalf("Verify(%q) made %d derivations, want 1", c.password, len(d.calls))
		}
		if got := d.calls[0]; !derivedAt(got, want) {
			t.Fatalf("Verify(%q) derived at m=%d,t=%d,p=%d with salt %x, want the hash's own %s with salt %x",
				c.password, got.memory, got.iterations, got.parallel, got.salt, want.segment, want.salt)
		}
	}
}
