// Package password supplies versioned Argon2id hashes with bounded parsing.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"golang.org/x/crypto/argon2"
	"strings"
)

// deriveKey is the Argon2id derivation behind Hash and Verify.
var deriveKey = argon2.IDKey

// Hasher hashes at the current parameters. New gives it a stand-in: a Hash
// output of a random password, made before any Verify call.
type Hasher struct{ standIn string }

func New() *Hasher {
	h := &Hasher{}
	var plain [32]byte
	_, _ = rand.Read(plain[:])
	h.standIn, _ = h.Hash(base64.RawStdEncoding.EncodeToString(plain[:]))
	return h
}

// Parameters are versioned in the PHC string; successful legacy verification asks the application to upgrade.
func (h *Hasher) Hash(password string) (string, error) {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	key := deriveKey([]byte(password), salt, 3, 64*1024, 2, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=2$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports whether password matches encoded, and whether a match was
// hashed at parameters other than the current ones. On a Hasher from New,
// each call makes one derivation. A string that parse does not accept is
// never derived: Verify derives the stand-in instead, discards the result and
// reports no match.
func (h *Hasher) Verify(encoded, password string) (bool, bool) {
	p, ok := parse(encoded)
	if !ok {
		if s, ok := parse(h.standIn); ok {
			s.derive(password)
		}
		return false, false
	}
	ok = subtle.ConstantTimeCompare(p.key, p.derive(password)) == 1
	return ok, ok && (p.memory != 65536 || p.iterations != 3 || p.parallel != 2)
}

// phc holds the parameters, salt and key that parse reads from a PHC string.
type phc struct {
	memory, iterations uint32
	parallel           uint8
	salt, key          []byte
}

func parse(encoded string) (phc, bool) {
	var p phc
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return p, false
	}
	if _, e := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.iterations, &p.parallel); e != nil || p.memory < 8192 || p.memory > 65536 || p.iterations < 1 || p.iterations > 3 || p.parallel < 1 || p.parallel > 2 {
		return p, false
	}
	var e error
	if p.salt, e = base64.RawStdEncoding.DecodeString(parts[4]); e != nil || len(p.salt) != 16 {
		return p, false
	}
	if p.key, e = base64.RawStdEncoding.DecodeString(parts[5]); e != nil || len(p.key) != 32 {
		return p, false
	}
	return p, true
}

func (p phc) derive(password string) []byte {
	return deriveKey([]byte(password), p.salt, p.iterations, p.memory, p.parallel, 32)
}
