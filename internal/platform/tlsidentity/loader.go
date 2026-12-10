// Package tlsidentity reloads role-owned standard X.509 materials. It does not
// issue certificates, trust certificate-supplied URLs, or expose a network API.
package tlsidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var ErrUnavailable = errors.New("private TLS identity or status unavailable")

// ErrStartupCRLUnavailable allows management to retry a failed fetch when
// neither the stored CRL nor the configured CRL can satisfy the saved floor.
var ErrStartupCRLUnavailable = unavailable("CRL fetch failed and the CRL file is below the saved floor")

var errCRLBelowFloor = unavailable("CRL number below the saved floor")

func unavailable(check string) error { return fmt.Errorf("%s: %w", check, ErrUnavailable) }

type Config struct {
	RenewedCertificateFile                                                      string
	FetchCRL                                                                    func(context.Context) ([]byte, error)
	CertificateFile, KeyFile, TrustFile, CRLFile, StateFile, NodeID, ServerName string
	ClientNames                                                                 []string
}
type statusFloor struct {
	NodeID  string
	At      time.Time
	Numbers map[string]string
	Revoked map[string]bool
	// FirstSeen holds, for keys of Revoked, the loader's clock reading at the
	// call that added the key, the last time it entered Revoked, in Unix
	// nanoseconds and never negative. prune gives a key without one, as in a
	// state file saved before this field, the time of the call that runs it. A
	// decoder that knows only the other fields reads them as before.
	FirstSeen map[string]int64
}

// firstSeenAt returns the FirstSeen value for a key that a call at now adds.
func firstSeenAt(now time.Time) int64 { return max(now.UnixNano(), 0) }

// validFirstSeen reports whether every key of f.FirstSeen is a key of
// f.Revoked with a time that is not negative.
func (f statusFloor) validFirstSeen() bool {
	for key, seen := range f.FirstSeen {
		if _, ok := f.Revoked[key]; !ok || seen < 0 {
			return false
		}
	}
	return true
}

// Loader serves the role's TLS identity and, with client names, checks client
// certificates against the CRL in use and the revocation floor.
//
// Each call of Config, Ready or TLSConfig's GetConfigForClient reads the
// files that readInput reads without a lock. It judges every validity window
// against its own reading of the clock. Only a call that reads changed files,
// or a CRL that FetchCRL returned since, parses them, one call at a time.
//
// With client names, New fetches the CRL when FetchCRL is set, and saves the
// floor, before it returns. After that, a call starts in the background a
// fetch once one is due (see fetch), a save when a CRL raises the floor, and a
// save once the time in the saved floor is refreshInterval old. A call whose
// read of a CRL file raises the floor succeeds only once that floor is saved.
// After a failed save, a call made retryGap or more after the last attempt
// started starts another, and Config and Ready return ErrUnavailable until a
// save succeeds of the floor in memory when that save ends.
//
// The floor keeps each revoked serial that the CRL in use lists. Any other
// serial leaves it at New, or at a call of Config, Ready or GetConfigForClient,
// once floorRetention has passed since the serial's first-seen time, which the
// state file keeps. Such a call drops serials against the CRL in use when it
// starts and again against the CRL it then admits, so a serial that it drops
// first and that the CRL it admits lists is added again, first seen at that
// call. A call drops such serials before it starts a save, and dropping them
// starts none.
type Loader struct {
	cfg        Config
	hooks      hooks
	checkpoint floorCheckpoint

	// current is the material parsed from the bytes that the last parse read.
	current atomic.Pointer[material]
	// parsing is held while a call parses bytes that differ from current.
	parsing sync.Mutex
	// fetched is the body of the last call of FetchCRL that returned no error,
	// when the clock read after the call was not behind the one read before it.
	fetched atomic.Pointer[fetchedCRL]
	// seen is the latest of the time in the state file that New read and every
	// reading of the clock that the loader took, in Unix nanoseconds.
	seen atomic.Int64

	// mu guards the fields below. It is held only for work in memory.
	mu sync.Mutex
	// floor is the floor in memory. Its At is the time of the last saved
	// floor. A change replaces its maps rather than changing them, so that a
	// save in flight encodes the floor as it was when the save started.
	floor       statusFloor
	acceptedCRL []byte
	// crls are the CRLs last admitted, by issuer fingerprint.
	crls map[string]*x509.RevocationList
	// version identifies the state and fetched CRL to save. saved identifies
	// the last completed save.
	version, saved uint64
	// saving is the save in flight, or nil.
	saving *saveRound
	// failed is set by a failed save and cleared by a save of the floor at
	// the current version.
	failed bool
	// attempted is when the last save started, by the monotonic clock.
	attempted time.Time
	// fetching is set while a background fetch runs, and nextFetch is when the
	// next fetch is due.
	fetching  bool
	nextFetch time.Time
	// inUse is the CRL last admitted. The floor holds every serial it lists.
	inUse *revocations
	// pruned is the CRL in use at the last scan of the floor by prune, and
	// pruneAt the earliest time at which a serial that pruned does not list
	// leaves the floor, or zero when no serial is waiting to leave it.
	pruned  *revocations
	pruneAt time.Time
}

// hooks are the clock that the loader reads and the points where its tests
// hold or count its work. New uses the defaults.
type hooks struct {
	// now reads the clock that the loader's validity checks, the clock check,
	// the fetch schedule and the time in the saved floor use.
	now func() time.Time
	// save runs each attempt to save the floor, and write writes the files.
	save func(write func() error) error
	// read runs at the start of each call of readInput.
	read func()
}

const (
	inputLimit = 1 << 20
	// A saved floor has at most floorRevokedLimit revoked serials and
	// floorNumbersLimit CRL numbers.
	floorRevokedLimit = 1 << 16
	floorNumbersLimit = 64
	// stateLimit bounds the state file. A state file of stateLimit bytes holds
	// a floor at both limits whose issuer fingerprints are SHA-256 in hex,
	// whose serials are positive and whose serials and CRL numbers have at
	// most 20 octets, 40 hex digits (RFC 5280), and whose revoked serials each
	// have a first-seen time of 19 digits, the most a non-negative int64 has,
	// with 1 KiB for the node ID, the time and the JSON around the three maps.
	stateLimit = floorRevokedLimit*(len(`"/":true,`)+len(`"/":,`)+len("9223372036854775807")+2*(2*sha256.Size+40)) + floorNumbersLimit*(len(`"":"",`)+2*sha256.Size+40) + 1<<10
	// floorRetention is how long a revoked serial that the CRL in use no
	// longer lists stays in the floor, counted from its first-seen time: the
	// longest lifetime of a client certificate that the Gatebeam CA issues,
	// 24 hours, plus an hour.
	floorRetention = 25 * time.Hour
	// floorNearLimit is the number of revoked serials, three quarters of
	// floorRevokedLimit, from which RevocationFloorNearLimit reports the floor.
	floorNearLimit = floorRevokedLimit / 4 * 3
	// refreshInterval is how long after the clock reading taken when a CRL
	// fetch returns the next one is due, and the age at which the time in the
	// saved floor is saved again.
	refreshInterval = 30 * time.Second
	// fetchTimeout is the deadline of the context passed to each call of
	// Config.FetchCRL.
	fetchTimeout = 2 * time.Second
	// retryGap is the least time between the starts of two attempts to save
	// the floor while Loader.failed is set.
	retryGap = time.Second
)

func read(path string) ([]byte, error) { return readUpTo(path, inputLimit) }

// readUpTo reads the regular file at path when it has at most limit bytes.
func readUpTo(path string, limit int) ([]byte, error) {
	s, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !s.Mode().IsRegular() || s.Size() > int64(limit) {
		return nil, ErrUnavailable
	}
	return os.ReadFile(path)
}
func fingerprint(cert *x509.Certificate) string {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}
func New(c Config) (*Loader, error) { return newLoader(c, hooks{}) }

func newLoader(c Config, h hooks) (*Loader, error) {
	if h.now == nil {
		h.now = func() time.Time { return time.Now().UTC() }
	}
	if h.save == nil {
		h.save = func(write func() error) error { return write() }
	}
	if c.ServerName == "" {
		if raw, e := read(c.CertificateFile); e == nil {
			if block, _ := pem.Decode(raw); block != nil {
				if leaf, e := x509.ParseCertificate(block.Bytes); e == nil && len(leaf.DNSNames) > 0 {
					c.ServerName = leaf.DNSNames[0]
				}
			}
		}
	}
	l := &Loader{cfg: c, hooks: h, floor: statusFloor{NodeID: c.NodeID, Numbers: map[string]string{}, Revoked: map[string]bool{}, FirstSeen: map[string]int64{}}}
	if len(c.ClientNames) > 0 {
		if c.CRLFile == "" || c.StateFile == "" || c.NodeID == "" {
			return nil, unavailable("revocation configuration")
		}
		if e := l.restoreFloor(); e != nil {
			return nil, e
		}
	}
	now := h.now()
	if now.Before(l.floor.At) {
		return nil, unavailable("state clock")
	}
	if l.floor.At.After(time.Unix(0, 0)) {
		l.seen.Store(l.floor.At.UnixNano())
	}
	if e := l.load(now); e != nil {
		return nil, e
	}
	return l, nil
}

// encode returns the state file content for the floor. Content it returns has
// at most stateLimit bytes, the most New reads from the state file.
func (f statusFloor) encode() ([]byte, error) {
	if len(f.Revoked) > floorRevokedLimit || len(f.Numbers) > floorNumbersLimit {
		return nil, ErrUnavailable
	}
	raw, e := json.Marshal(f)
	if e != nil {
		return nil, e
	}
	if len(raw) > stateLimit {
		return nil, ErrUnavailable
	}
	return raw, nil
}

// saveRound is one attempt to save the floor. done is closed when it ends.
type saveRound struct{ done chan struct{} }

// startSave starts saving the floor in memory in the background. l.mu is
// held and no save is in flight.
func (l *Loader) startSave() *saveRound {
	r := l.beginSave()
	go l.runSave(r, l.floor, l.version, l.acceptedCRL)
	return r
}

// beginSave records a save that starts now. l.mu is held.
func (l *Loader) beginSave() *saveRound {
	r := &saveRound{done: make(chan struct{})}
	l.saving = r
	l.attempted = time.Now()
	return r
}

// runSave saves floor, the floor at the given version, at the clock's time, or
// at seen when the clock is behind it. It then records the result. When the
// floor changed while it ran, it starts a save of the new floor unless failed
// is set.
func (l *Loader) runSave(r *saveRound, floor statusFloor, version uint64, crl []byte) error {
	floor.At = l.hooks.now()
	if seen := l.seen.Load(); floor.At.UnixNano() < seen {
		floor.At = time.Unix(0, seen).UTC()
	}
	l.observe(floor.At)
	e := l.hooks.save(func() error { return l.save(floor, crl) })
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saving = nil
	if e != nil {
		l.failed = true
	} else {
		l.floor.At = floor.At
		l.saved = max(l.saved, version)
		if l.saved == l.version {
			l.failed = false
		}
	}
	close(r.done)
	if !l.failed && l.saved < l.version {
		l.startSave()
	}
	return e
}

// saveNow saves the floor in memory before it returns, after any save in
// flight.
func (l *Loader) saveNow() error {
	l.mu.Lock()
	for l.saving != nil {
		r := l.saving
		l.mu.Unlock()
		<-r.done
		l.mu.Lock()
	}
	r := l.beginSave()
	floor, version, crl := l.floor, l.version, l.acceptedCRL
	l.mu.Unlock()
	return l.runSave(r, floor, version, crl)
}

// awaitSaved returns once a save of the floor at version v or later has
// succeeded, or ErrUnavailable once a save fails. l.mu is held on entry and on
// return, and released while it waits.
func (l *Loader) awaitSaved(v uint64) error {
	for l.saved < v {
		if l.failed {
			return ErrUnavailable
		}
		r := l.saving
		if r == nil {
			r = l.startSave()
		}
		l.mu.Unlock()
		<-r.done
		l.mu.Lock()
	}
	return nil
}

// tend prunes the floor and starts the fetch and the save that are due at now.
// l.mu is held.
func (l *Loader) tend(now time.Time) {
	l.prune(now)
	if l.cfg.FetchCRL != nil && !l.fetching && !now.Before(l.nextFetch) {
		l.fetching = true
		go l.fetch()
	}
	if l.saving != nil {
		return
	}
	if l.failed {
		if time.Since(l.attempted) >= retryGap {
			l.startSave()
		}
		return
	}
	if l.saved < l.version || !now.Before(l.floor.At.Add(refreshInterval)) {
		l.startSave()
	}
}

// fetchedCRL is the body of a call of FetchCRL that returned no error.
type fetchedCRL struct{ body []byte }

// callFetch calls FetchCRL with a context whose deadline is fetchTimeout away,
// and returns its reply and a clock reading taken after it returned.
func (l *Loader) callFetch() ([]byte, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	body, e := l.cfg.FetchCRL(ctx)
	return body, l.hooks.now(), e
}

// fetch calls FetchCRL and keeps its body when it returns no error. The next
// call applies it. The next fetch is due refreshInterval after the clock
// reading taken when the call returns. When that reading is behind the one
// taken before the call, fetch discards the body, and calls fail the clock
// check while the clock is behind that earlier reading.
func (l *Loader) fetch() {
	requested := l.hooks.now()
	l.observe(requested)
	body, received, e := l.callFetch()
	if !received.Before(requested) {
		l.observe(received)
		if e == nil {
			l.fetched.Store(&fetchedCRL{body: body})
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fetching = false
	l.nextFetch = received.Add(refreshInterval)
}

// load checks the files that readInput reads at requestTime and, with client
// names, saves the floor before it returns. New calls it. With client names and
// FetchCRL, it first fetches the CRL and checks at the clock reading taken
// when the fetch returned instead, so that a CRL signed while the request was
// in flight is accepted, and it fails when that reading is behind
// requestTime. When the fetch fails, it uses the last fetched CRL that a save
// stored beside the floor if that CRL passes its checks, and the CRL file
// otherwise; when the CRL file passes its other checks but is below the saved
// floor, it returns ErrStartupCRLUnavailable.
func (l *Loader) load(requestTime time.Time) error {
	now := requestTime
	fetchFailed := false
	var stored *fetchedCRL
	if len(l.cfg.ClientNames) > 0 && l.cfg.FetchCRL != nil {
		body, received, e := l.callFetch()
		if received.Before(requestTime) {
			return unavailable("CRL fetch clock")
		}
		now = received
		l.nextFetch = received.Add(refreshInterval)
		fetchFailed = e != nil
		if !fetchFailed {
			l.fetched.Store(&fetchedCRL{body: body})
		} else if raw := l.readStoredCRL(); len(raw) > 0 {
			stored = &fetchedCRL{body: raw}
		}
	}
	l.observe(now)
	if stored != nil {
		if _, _, e := l.checkAt(now, stored, false, false); e == nil {
			l.fetched.Store(stored)
		} else {
			l.current.Store(nil)
		}
	}
	if stored == nil || l.fetched.Load() != stored {
		if _, _, e := l.checkAt(now, l.fetched.Load(), false, fetchFailed); e != nil {
			if fetchFailed && errors.Is(e, errCRLBelowFloor) {
				return ErrStartupCRLUnavailable
			}
			if fetchFailed {
				return fmt.Errorf("CRL fetch failed, fallback check: %w", e)
			}
			return e
		}
	}
	if len(l.cfg.ClientNames) > 0 {
		if e := l.saveNow(); e != nil {
			return unavailable("save state")
		}
	}
	return nil
}

// observe raises seen to t.
func (l *Loader) observe(t time.Time) {
	n := t.UnixNano()
	for {
		seen := l.seen.Load()
		if n <= seen || l.seen.CompareAndSwap(seen, n) {
			return
		}
	}
}

// clock reads the clock and fails when the reading is behind seen as it was
// just before the read.
func (l *Loader) clock() (time.Time, error) {
	seen := l.seen.Load()
	now := l.hooks.now()
	if now.UnixNano() < seen {
		return now, ErrUnavailable
	}
	l.observe(now)
	return now, nil
}

// source identifies the bytes that one call read: the certificate, renewed
// certificate, trust and CRL files, or the fetched CRL in place of the CRL
// file, and whether it read the key file and the key's digest.
type source struct {
	cert, renewed, trustRaw, crl []byte
	keyRead                      bool
	keyDigest                    [sha256.Size]byte
	fetched                      bool
}

func (s *source) equal(o *source) bool {
	return bytes.Equal(s.cert, o.cert) && bytes.Equal(s.renewed, o.renewed) && s.keyRead == o.keyRead && s.keyDigest == o.keyDigest &&
		bytes.Equal(s.trustRaw, o.trustRaw) && s.fetched == o.fetched && bytes.Equal(s.crl, o.crl)
}

// input is what one call read: its source and the key file's bytes.
type input struct {
	source
	key []byte
}

func (l *Loader) readInput(f *fetchedCRL) *input {
	if l.hooks.read != nil {
		l.hooks.read()
	}
	in := &input{}
	in.cert, _ = read(l.cfg.CertificateFile)
	if l.cfg.RenewedCertificateFile != "" {
		in.renewed, _ = read(l.cfg.RenewedCertificateFile)
	}
	if key, e := read(l.cfg.KeyFile); e == nil {
		in.key, in.keyRead, in.keyDigest = key, true, sha256.Sum256(key)
	}
	in.trustRaw, _ = read(l.cfg.TrustFile)
	if len(l.cfg.ClientNames) > 0 {
		if l.cfg.FetchCRL != nil && f != nil && len(f.body) > 0 {
			in.crl, in.fetched = f.body, true
		} else {
			in.crl, _ = read(l.cfg.CRLFile)
		}
	}
	return in
}

// material is what one parse made of an input.
type material struct {
	// source is the source of the input that the parse read.
	source

	serverName string
	// primary and renewedPair are the pairs that the certificate file and
	// the renewed certificate file form with the key file, or nil.
	primary, renewedPair *pair
	// retained is the pair served before this material was parsed, or nil.
	retained *pair
	// served is the pair last served from this material.
	served atomic.Pointer[pair]
	// trust is parsed from the trust file, or kept from the previous
	// material when the trust file is not valid.
	trust *trust
	// status is the CRL in use, nil without client names.
	status *revocations
}

type trust struct {
	pool          *x509.CertPool
	issuers       []*x509.Certificate
	intermediates []*x509.Certificate
}

func parseTrust(raw []byte) *trust {
	t := &trust{pool: x509.NewCertPool()}
	for len(bytes.TrimSpace(raw)) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA {
			return nil
		}
		t.issuers = append(t.issuers, cert)
		if cert.CheckSignatureFrom(cert) == nil {
			t.pool.AddCert(cert)
		} else {
			t.intermediates = append(t.intermediates, cert)
		}
		raw = rest
	}
	if len(t.issuers) == 0 {
		return nil
	}
	return t
}

// pair is a certificate and key with what checking its chain needs.
type pair struct {
	cert *tls.Certificate
	// eligible is set when the leaf is not a CA, is for server
	// authentication and names the server.
	eligible      bool
	intermediates *x509.CertPool
	badChain      bool
	// chains are the chains a verification found.
	chains atomic.Pointer[[][]*x509.Certificate]
}

func parsePair(cert, key []byte) *tls.Certificate {
	if cert == nil || key == nil {
		return nil
	}
	p, e := tls.X509KeyPair(cert, key)
	if e != nil || len(p.Certificate) == 0 {
		return nil
	}
	leaf, e := x509.ParseCertificate(p.Certificate[0])
	if e != nil {
		return nil
	}
	p.Leaf = leaf
	return &p
}

func newPair(c *tls.Certificate, t *trust, serverName string) *pair {
	if c == nil {
		return nil
	}
	p := &pair{cert: c}
	leaf := c.Leaf
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		serverAuth = serverAuth || usage == x509.ExtKeyUsageServerAuth
	}
	p.eligible = !leaf.IsCA && serverAuth && leaf.VerifyHostname(serverName) == nil
	if t != nil {
		p.intermediates = x509.NewCertPool()
		for _, issuer := range t.intermediates {
			p.intermediates.AddCert(issuer)
		}
		for _, der := range c.Certificate[1:] {
			cert, e := x509.ParseCertificate(der)
			if e != nil {
				p.badChain = true
				break
			}
			p.intermediates.AddCert(cert)
		}
	}
	return p
}

// within reports whether now is in the leaf's validity window, NotAfter
// excluded.
func within(leaf *x509.Certificate, now time.Time) bool {
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// chainValidAt reports whether now is in cert's validity window as
// x509.Certificate.Verify judges it, NotAfter included.
func chainValidAt(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && !now.After(cert.NotAfter)
}

// parse parses in at now. A pair or trust file that is not valid does not
// displace the pair served from prev or the trust of prev.
func (l *Loader) parse(prev *material, in *input, now time.Time) *material {
	m := &material{source: in.source, serverName: l.cfg.ServerName}
	if prev != nil {
		m.serverName, m.trust = prev.serverName, prev.trust
	}
	if t := parseTrust(in.trustRaw); t != nil {
		m.trust = t
	}
	primary, renewed := parsePair(in.cert, in.key), parsePair(in.renewed, in.key)
	if m.serverName == "" {
		chosen := primary
		if renewed != nil && within(renewed.Leaf, now) {
			chosen = renewed
		}
		if chosen != nil && !chosen.Leaf.IsCA && within(chosen.Leaf, now) && len(chosen.Leaf.DNSNames) > 0 {
			m.serverName = chosen.Leaf.DNSNames[0]
		}
	}
	m.primary, m.renewedPair = newPair(primary, m.trust, m.serverName), newPair(renewed, m.trust, m.serverName)
	if prev != nil {
		last := prev.served.Load()
		if last == nil {
			last = prev.retained
		}
		if last != nil {
			m.retained = newPair(last.cert, m.trust, m.serverName)
		}
	}
	if len(l.cfg.ClientNames) > 0 {
		var issuers []*x509.Certificate
		if m.trust != nil {
			issuers = m.trust.issuers
		}
		m.status = parseCRLs(in.crl, in.fetched, issuers)
	}
	return m
}

// verify checks the pair's chain to the trust at now. It reuses a chain that
// an earlier verification found when every certificate in it is valid at now.
func (m *material) verify(p *pair, now time.Time) error {
	if p.badChain {
		return ErrUnavailable
	}
	if chains := p.chains.Load(); chains != nil {
		for _, chain := range *chains {
			valid := true
			for _, cert := range chain {
				valid = valid && chainValidAt(cert, now)
			}
			if valid {
				return nil
			}
		}
	}
	chains, e := p.cert.Leaf.Verify(x509.VerifyOptions{Roots: m.trust.pool, Intermediates: p.intermediates, CurrentTime: now, DNSName: m.serverName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if e != nil {
		return e
	}
	p.chains.Store(&chains)
	return nil
}

// identity returns the pair to serve at now. That is the renewed certificate
// while it forms a pair with the key that is valid at now, else the certificate
// file, when the one chosen forms an eligible pair with the key that is valid at
// now and, with a trust file, has a chain that verifies. Otherwise it is the pair last served from m or,
// before m served one, the pair served before m was parsed, when that pair is
// valid at now and, with a trust file, has a chain that verifies.
func (l *Loader) identity(m *material, now time.Time) (*pair, error) {
	chosen := m.primary
	if m.renewedPair != nil && within(m.renewedPair.cert.Leaf, now) {
		chosen = m.renewedPair
	}
	last := m.served.Load()
	if last == nil {
		last = m.retained
	}
	first := last
	if chosen != nil && chosen.eligible && within(chosen.cert.Leaf, now) {
		first = chosen
	}
	if first == nil || !within(first.cert.Leaf, now) {
		return nil, ErrUnavailable
	}
	if l.cfg.TrustFile == "" {
		return first, nil
	}
	if m.trust == nil {
		return nil, ErrUnavailable
	}
	if m.verify(first, now) == nil {
		return first, nil
	}
	if last == nil || last == first || !within(last.cert.Leaf, now) || m.verify(last, now) != nil {
		return nil, ErrUnavailable
	}
	return last, nil
}

// issuedCRL is a CRL and the fingerprint of the trusted issuer that signed it.
type issuedCRL struct {
	list   *x509.RevocationList
	issuer string
	// number is the CRL number as the floor records it.
	number string
}

// revocations is what one parse made of the CRL in use.
type revocations struct {
	fetched  bool
	lists    []issuedCRL
	byIssuer map[string]*x509.RevocationList
	// revoked are the floor's keys for the serials that the CRLs list.
	revoked map[string]bool
	// err is set when the CRL is refused whatever the time.
	err error
	// latest is the latest ThisUpdate and revocation time, and earliest the
	// earliest NextUpdate.
	latest, earliest time.Time
}

// parseCRLs checks everything about raw that does not depend on the time.
func parseCRLs(raw []byte, fetched bool, issuers []*x509.Certificate) *revocations {
	s := &revocations{fetched: fetched, byIssuer: map[string]*x509.RevocationList{}, revoked: map[string]bool{}, err: ErrUnavailable}
	if raw == nil {
		return s
	}
	if len(raw) > 0 && raw[0] != '-' {
		raw = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: raw})
	}
	for len(bytes.TrimSpace(raw)) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "X509 CRL" {
			return s
		}
		r, e := x509.ParseRevocationList(block.Bytes)
		if e != nil || r.Number == nil || r.Number.Sign() < 0 || !r.NextUpdate.After(r.ThisUpdate) {
			return s
		}
		for _, extension := range r.Extensions {
			if extension.Critical {
				return s
			}
		}
		for _, entry := range r.RevokedCertificateEntries {
			for _, extension := range entry.Extensions {
				if extension.Critical {
					return s
				}
			}
			if entry.ReasonCode == 8 {
				return s
			}
		}
		matched := false
		for _, issuer := range issuers {
			if !bytes.Equal(r.RawIssuer, issuer.RawSubject) || r.CheckSignatureFrom(issuer) != nil {
				continue
			}
			c := issuedCRL{list: r, issuer: fingerprint(issuer), number: r.Number.Text(16)}
			for _, entry := range r.RevokedCertificateEntries {
				s.revoked[c.issuer+"/"+entry.SerialNumber.Text(16)] = true
				if entry.RevocationTime.After(s.latest) {
					s.latest = entry.RevocationTime
				}
			}
			if r.ThisUpdate.After(s.latest) {
				s.latest = r.ThisUpdate
			}
			if s.earliest.IsZero() || r.NextUpdate.Before(s.earliest) {
				s.earliest = r.NextUpdate
			}
			s.lists = append(s.lists, c)
			s.byIssuer[c.issuer] = r
			matched = true
			break
		}
		if !matched {
			return s
		}
		raw = rest
	}
	if len(s.lists) > 0 {
		s.err = nil
	}
	return s
}

// admit checks the CRL in use at now, raises the floor to it and prunes the
// floor. It returns ErrUnavailable when it refuses the CRL or while failed is
// set. Otherwise, with wait set and a floor in memory that is not saved, it
// starts a save unless one is in flight, and when the CRL is from the CRL file
// and raised the floor, it returns once that floor is saved, or ErrUnavailable
// when the save fails. With wait unset, it starts no save. With
// startupFallback set, it compares the CRL's numbers with the floor before it
// checks the validity window, so that a CRL file below the floor is refused as
// below the floor even when it is outside its window.
func (l *Loader) admit(s *revocations, raw []byte, now time.Time, wait, startupFallback bool) error {
	if s.err != nil {
		if wait {
			return ErrUnavailable
		}
		return unavailable("CRL validation")
	}
	outsideWindow := s.latest.After(now) || !now.Before(s.earliest)
	if outsideWindow && !startupFallback {
		if wait {
			return ErrUnavailable
		}
		return unavailable("CRL validity window")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	numbers, revoked, firstSeen, e := l.merge(s, now)
	if e != nil {
		return e
	}
	if outsideWindow {
		return unavailable("CRL validity window")
	}
	remember := s.fetched && s != l.inUse && len(raw) <= inputLimit && !bytes.Equal(l.acceptedCRL, raw)
	l.crls, l.inUse = s.byIssuer, s
	if remember {
		l.acceptedCRL = raw
	}
	if numbers != nil || revoked != nil || remember {
		if numbers != nil {
			l.floor.Numbers = numbers
		}
		if revoked != nil {
			l.floor.Revoked, l.floor.FirstSeen = revoked, firstSeen
		}
		l.version++
	}
	l.prune(now)
	if l.failed {
		return ErrUnavailable
	}
	if l.saved == l.version || !wait {
		return nil
	}
	if l.saving == nil {
		l.startSave()
	}
	if s.fetched || (numbers == nil && revoked == nil) {
		return nil
	}
	return l.awaitSaved(l.version)
}

// merge returns the floor's numbers, and its revocations and their first-seen
// times, with those of s added, or nil for each that s leaves as it is. A
// serial it adds is first seen at now. It refuses a CRL numbered below the
// floor. l.mu is held.
func (l *Loader) merge(s *revocations, now time.Time) (map[string]string, map[string]bool, map[string]int64, error) {
	var numbers map[string]string
	belowFloor := false
	for _, c := range s.lists {
		current := l.floor.Numbers[c.issuer]
		if v, ok := numbers[c.issuer]; ok {
			current = v
		}
		if current == c.number {
			continue
		}
		if current != "" {
			n, ok := new(big.Int).SetString(current, 16)
			if !ok {
				return nil, nil, nil, unavailable("saved CRL number")
			}
			if c.list.Number.Cmp(n) < 0 {
				belowFloor = true
				continue
			}
		}
		if numbers == nil {
			numbers = maps.Clone(l.floor.Numbers)
		}
		numbers[c.issuer] = c.number
	}
	if belowFloor {
		return nil, nil, nil, errCRLBelowFloor
	}
	var revoked map[string]bool
	var firstSeen map[string]int64
	if s != l.inUse {
		for key := range s.revoked {
			if l.floor.Revoked[key] {
				continue
			}
			if revoked == nil {
				revoked, firstSeen = maps.Clone(l.floor.Revoked), maps.Clone(l.floor.FirstSeen)
			}
			revoked[key], firstSeen[key] = true, firstSeenAt(now)
		}
	}
	return numbers, revoked, firstSeen, nil
}

// prune drops from the floor each revoked serial that the CRL in use does not
// list and whose first-seen time is floorRetention or more before now. First
// it gives each serial without a first-seen time the time now. It reads the
// whole floor only when the CRL in use is not the one it last read the floor
// for, or when pruneAt has come. Like merge, it replaces the floor's maps
// rather than changing them, and it leaves version as it is, so that the next
// save that starts saves the pruned floor. l.mu is held.
func (l *Loader) prune(now time.Time) {
	s := l.inUse
	if s == nil || (s == l.pruned && (l.pruneAt.IsZero() || now.Before(l.pruneAt))) {
		return
	}
	revoked, firstSeen := l.floor.Revoked, l.floor.FirstSeen
	cloned := false
	clone := func() {
		if !cloned {
			revoked, firstSeen, cloned = maps.Clone(revoked), maps.Clone(firstSeen), true
		}
	}
	var next time.Time
	for key := range l.floor.Revoked {
		seen, ok := l.floor.FirstSeen[key]
		if !ok {
			clone()
			seen = firstSeenAt(now)
			firstSeen[key] = seen
		}
		if s.revoked[key] {
			continue
		}
		due := time.Unix(0, seen).Add(floorRetention)
		if now.Before(due) {
			if next.IsZero() || due.Before(next) {
				next = due
			}
			continue
		}
		clone()
		delete(revoked, key)
		delete(firstSeen, key)
	}
	l.floor.Revoked, l.floor.FirstSeen = revoked, firstSeen
	l.pruned, l.pruneAt = s, next
}

// check reads the clock, starts the fetch and the save that are due, and
// checks the identity and the CRL in use.
func (l *Loader) check() (*material, *pair, error) {
	f := l.fetched.Load()
	now, e := l.clock()
	if e != nil {
		return nil, nil, e
	}
	if len(l.cfg.ClientNames) > 0 {
		l.mu.Lock()
		l.tend(now)
		l.mu.Unlock()
	}
	return l.checkAt(now, f, true, false)
}

// checkAt checks the identity and, with client names, the CRL in use at now,
// parsing what the files and f hold when it differs from the current
// material.
func (l *Loader) checkAt(now time.Time, f *fetchedCRL, wait, startupFallback bool) (*material, *pair, error) {
	in := l.readInput(f)
	m := l.current.Load()
	if m == nil || !m.equal(&in.source) {
		l.parsing.Lock()
		if m = l.current.Load(); m == nil || !m.equal(&in.source) {
			m = l.parse(m, in, now)
			l.current.Store(m)
		}
		l.parsing.Unlock()
	}
	clear(in.key)
	startup := !wait && len(l.cfg.ClientNames) > 0
	if startup && l.cfg.TrustFile != "" && m.trust == nil {
		return nil, nil, unavailable("trust file")
	}
	p, e := l.identity(m, now)
	if e != nil {
		if startup {
			return nil, nil, unavailable("server certificate and key")
		}
		return nil, nil, ErrUnavailable
	}
	if m.served.Load() != p {
		m.served.Store(p)
	}
	if len(l.cfg.ClientNames) > 0 {
		if e = l.admit(m.status, m.crl, now, wait, startupFallback); e != nil {
			if !wait {
				check := "CRL file"
				if m.fetched {
					check = "fetched CRL"
				}
				return nil, nil, fmt.Errorf("%s: %w", check, e)
			}
			return nil, nil, ErrUnavailable
		}
	}
	return m, p, nil
}

func (l *Loader) Config() (*tls.Config, error) {
	m, p, e := l.check()
	if e != nil {
		return nil, ErrUnavailable
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*p.cert}, SessionTicketsDisabled: true}
	if len(l.cfg.ClientNames) > 0 {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		if m.trust != nil {
			c.ClientCAs = m.trust.pool
		}
		c.VerifyConnection = l.verify
	}
	return c, nil
}
func (l *Loader) verify(connection tls.ConnectionState) error {
	now, e := l.clock()
	if e != nil || len(connection.PeerCertificates) == 0 || len(connection.VerifiedChains) == 0 {
		return ErrUnavailable
	}
	authorized := false
	for _, name := range l.cfg.ClientNames {
		authorized = authorized || connection.PeerCertificates[0].VerifyHostname(name) == nil
	}
	if !authorized {
		return ErrUnavailable
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, chain := range connection.VerifiedChains {
		good := len(chain) > 1
		for i := 0; i+1 < len(chain); i++ {
			id := fingerprint(chain[i+1])
			r := l.crls[id]
			if r == nil || r.ThisUpdate.After(now) || !now.Before(r.NextUpdate) || l.floor.Revoked[id+"/"+chain[i].SerialNumber.Text(16)] {
				good = false
				break
			}
		}
		if good {
			return nil
		}
	}
	return ErrUnavailable
}
func (l *Loader) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return l.Config() }}
}
func (l *Loader) Ready() error { _, e := l.Config(); return e }

// RevocationFloorNearLimit reports whether the floor in memory holds
// floorNearLimit (49,152) revoked serials or more, as New or the last call of
// Config, Ready or TLSConfig's GetConfigForClient left it. The floor in memory
// can hold more than a saved floor may (floorRevokedLimit).
func (l *Loader) RevocationFloorNearLimit() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.floor.Revoked) >= floorNearLimit
}
