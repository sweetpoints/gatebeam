// Package denypath holds the one form in which deny paths that a site save
// accepts are compared. The site save paths check entries with it, and the
// edge compiler builds its deny rules from it, so both derive an entry's
// compared form the same way.
package denypath

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Canonical returns entry in the form that deny matching compares, and
// whether entry has one. The form decodes each percent escape of entry
// once, as nginx decodes a request path, so %2561 becomes %61. It then
// lower-cases ASCII letters and folds the letters of Folds onto ASCII. No
// other letter changes.
//
// An entry has no form when it does not start with "/", or when it has a
// "%" that is not followed by two hex digits, an escape of NUL, or bytes
// that are not UTF-8 once decoded. Neither has an entry whose decoded text
// holds "//", "/./" or "/../". A trailing "/", "/." or "/.." stays as it is.
func Canonical(entry string) (string, bool) {
	if entry == "" || entry[0] != '/' {
		return "", false
	}
	decoded := make([]byte, 0, len(entry))
	for i := 0; i < len(entry); i++ {
		c := entry[i]
		if c == '%' {
			if i+2 >= len(entry) {
				return "", false
			}
			v, e := strconv.ParseUint(entry[i+1:i+3], 16, 8)
			if e != nil || v == 0 {
				return "", false
			}
			c = byte(v)
			i += 2
		}
		decoded = append(decoded, c)
	}
	if !utf8.Valid(decoded) {
		return "", false
	}
	for _, unresolved := range []string{"//", "/./", "/../"} {
		if strings.Contains(string(decoded), unresolved) {
			return "", false
		}
	}
	return strings.Map(fold, string(decoded)), true
}

// Folds are the letters other than ASCII ones that Canonical folds, each
// with the ASCII letter it becomes: ı (U+0131) and İ (U+0130) become i, ſ
// (U+017F) becomes s and K (U+212A, the Kelvin sign) becomes k.
var Folds = []struct {
	Letter rune
	ASCII  byte
}{{'\u0131', 'i'}, {'\u0130', 'i'}, {'\u017f', 's'}, {'\u212a', 'k'}}

func fold(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + 'a' - 'A'
	}
	for _, f := range Folds {
		if r == f.Letter {
			return rune(f.ASCII)
		}
	}
	return r
}

// ErrRejected is the error of Check.
var ErrRejected = errors.New("deny path rejected")

// Check returns ErrRejected, which a site save turns into invalid input,
// when an entry has no canonical form, holds an ASCII control character
// (below U+0020, or U+007F) or "\" once decoded, or has the canonical
// form of an earlier entry. A site with deny paths refuses every request
// whose path holds "\", so no request reaches the deny rule of an entry
// that holds one.
func Check(entries []string) error {
	seen := map[string]bool{}
	for _, entry := range entries {
		canonical, ok := Canonical(entry)
		if !ok || seen[canonical] || strings.ContainsFunc(canonical, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
			return ErrRejected
		}
		seen[canonical] = true
	}
	return nil
}
