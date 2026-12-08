package tlsidentity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// wantRetention is floorRetention's value, 25 hours, written out here so that
// these tests fail when floorRetention changes: how long the floor keeps a
// revoked serial that the CRL in use no longer lists, counted from the call
// that added the serial.
const wantRetention = 25 * time.Hour

// stepClock is a loader clock that reads the time the test last set.
type stepClock struct{ at atomic.Int64 }

func (c *stepClock) now() time.Time  { return time.Unix(0, c.at.Load()).UTC() }
func (c *stepClock) set(t time.Time) { c.at.Store(t.UnixNano()) }

// retentionEnv is the configuration of a loader that requires client
// certificates, and the clock its loaders read. Its roots, server certificate
// and CRLs are valid from before start until a week after it, and its CRLs
// revoke as of a minute before start.
type retentionEnv struct {
	t       *testing.T
	start   time.Time
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	cfg     Config
	clock   stepClock
}

func newRetentionEnv(t *testing.T) *retentionEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	env := &retentionEnv{t: t, start: time.Now().UTC().Truncate(time.Second)}
	env.clock.set(env.start)
	env.cfg = Config{
		CertificateFile: filepath.Join(dir, "cert"), KeyFile: filepath.Join(dir, "key"), TrustFile: filepath.Join(dir, "trust"),
		CRLFile: filepath.Join(dir, "crl"), StateFile: filepath.Join(dir, "floor"),
		NodeID: "node/1", ServerName: "server.test", ClientNames: []string{"client.test"},
	}
	env.root, env.rootKey = env.newRoot("retention root")
	env.writeTrust(env.root)
	serverKey := newKey(t)
	env.write(env.cfg.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: env.issue(env.root, env.rootKey, &serverKey.PublicKey, big.NewInt(2), "server.test", x509.ExtKeyUsageServerAuth)}))
	private, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	env.write(env.cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	return env
}

func (env *retentionEnv) write(path string, data []byte) {
	env.t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		env.t.Fatal(err)
	}
}

// newRoot returns a self-signed CA certificate with the given common name, and
// its key.
func (env *retentionEnv) newRoot(name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	env.t.Helper()
	key := newKey(env.t)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: env.start.Add(-time.Hour), NotAfter: env.start.Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		env.t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		env.t.Fatal(err)
	}
	return root, key
}

// writeTrust writes the trust file: the given roots.
func (env *retentionEnv) writeTrust(roots ...*x509.Certificate) {
	env.t.Helper()
	var trust []byte
	for _, root := range roots {
		trust = append(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	}
	env.write(env.cfg.TrustFile, trust)
}

// issue returns the DER of a certificate for key from issuer, with the given
// serial, DNS name and extended key usage.
func (env *retentionEnv) issue(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, key *ecdsa.PublicKey, serial *big.Int, name string, usage x509.ExtKeyUsage) []byte {
	env.t.Helper()
	template := &x509.Certificate{SerialNumber: serial, DNSNames: []string{name}, NotBefore: env.start.Add(-time.Minute), NotAfter: env.start.Add(7 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key, issuerKey)
	if err != nil {
		env.t.Fatal(err)
	}
	return der
}

// client returns a connection state whose peer certificates and verified
// chain are a new client.test certificate from issuer with the given serial,
// followed by issuer.
func (env *retentionEnv) client(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, serial *big.Int) tls.ConnectionState {
	env.t.Helper()
	cert, err := x509.ParseCertificate(env.issue(issuer, issuerKey, &newKey(env.t).PublicKey, serial, "client.test", x509.ExtKeyUsageClientAuth))
	if err != nil {
		env.t.Fatal(err)
	}
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert, issuer}, VerifiedChains: [][]*x509.Certificate{{cert, issuer}}}
}

// crl returns, as PEM, a CRL from issuer with the given number that lists the
// given serials.
func (env *retentionEnv) crl(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, number int64, serials ...*big.Int) []byte {
	env.t.Helper()
	entries := make([]x509.RevocationListEntry, len(serials))
	for i, serial := range serials {
		entries[i] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: env.start.Add(-time.Minute)}
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: env.start.Add(-time.Second), NextUpdate: env.start.Add(7 * 24 * time.Hour), RevokedCertificateEntries: entries}, issuer, issuerKey)
	if err != nil {
		env.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

// rootCRL writes the CRL file: a CRL from the root with the given number that
// lists the given serials.
func (env *retentionEnv) rootCRL(number int64, serials ...*big.Int) {
	env.t.Helper()
	env.write(env.cfg.CRLFile, env.crl(env.root, env.rootKey, number, serials...))
}

// at sets the clock to d after start.
func (env *retentionEnv) at(d time.Duration) { env.clock.set(env.start.Add(d)) }

// restart runs newLoader on the files with the env's clock. It registers a
// cleanup that waits for the loader's save to end.
func (env *retentionEnv) restart() (*Loader, error) {
	l, err := newLoader(env.cfg, hooks{now: env.clock.now})
	if err == nil {
		env.t.Cleanup(func() { settle(env.t, l) })
	}
	return l, err
}

// mustRestart runs restart and fails the test when it fails. step names the
// moment in failure messages.
func (env *retentionEnv) mustRestart(step string) *Loader {
	env.t.Helper()
	l, err := env.restart()
	if err != nil {
		env.t.Fatalf("restart %s: %v", step, err)
	}
	return l
}

// settle returns once no save of l's floor is in flight, or after five seconds
// with a test error.
func settle(t *testing.T, l *Loader) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		idle := l.saving == nil
		l.mu.Unlock()
		if idle {
			return
		}
	}
	t.Error("a save of the floor did not end")
}

// revokes reports whether the TLS configuration that Config returns at the
// clock's time rejects revoked, and fails the test when Config fails or the
// configuration rejects other. step names the moment in failure messages.
func (env *retentionEnv) revokes(l *Loader, step string, revoked, other tls.ConnectionState) bool {
	env.t.Helper()
	active, err := l.Config()
	if err != nil {
		env.t.Fatalf("Config %s: %v", step, err)
	}
	if err := active.VerifyConnection(other); err != nil {
		env.t.Fatalf("client that no CRL revoked rejected %s: %v", step, err)
	}
	return active.VerifyConnection(revoked) != nil
}

// A revoked serial that the CRL in use no longer lists still rejects its
// certificate just before wantRetention has passed since the call that first
// added it, and no longer does once wantRetention has passed.
func TestUnlistedRevocationLeavesFloorAfterRetention(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	l := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2)
	if !env.revokes(l, "an hour after the first sighting", revoked, other) {
		t.Fatal("serial dropped from the floor an hour after its first sighting")
	}
	env.at(wantRetention - time.Nanosecond)
	if !env.revokes(l, "just before the retention", revoked, other) {
		t.Fatal("serial dropped from the floor before the retention passed")
	}
	env.at(wantRetention)
	if env.revokes(l, "at the retention", revoked, other) {
		t.Fatal("serial that the CRL in use no longer lists still in the floor once the retention passed")
	}
}

// A restart between a serial's first sighting and wantRetention after it keeps
// the first-seen time: the restarted loader still rejects the serial's
// certificate just before wantRetention has passed, and no longer does once it
// has, whether that moment comes on the restarted loader or at a later
// restart.
func TestRestartKeepsFirstSeenTime(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	first := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2)
	if !env.revokes(first, "an hour after the first sighting", revoked, other) {
		t.Fatal("serial dropped from the floor an hour after its first sighting")
	}
	settle(t, first)
	env.at(12 * time.Hour)
	l := env.mustRestart("12 hours after the first sighting")
	if !env.revokes(l, "after the restart", revoked, other) {
		t.Fatal("serial dropped from the floor by a restart 12 hours after its first sighting")
	}
	env.at(wantRetention - time.Nanosecond)
	if !env.revokes(l, "just before the retention", revoked, other) {
		t.Fatal("restarted loader dropped the serial before the retention passed")
	}
	settle(t, l)
	if !env.revokes(env.mustRestart("just before the retention"), "after a restart just before the retention", revoked, other) {
		t.Fatal("restart just before the retention dropped the serial")
	}
	env.at(wantRetention)
	if env.revokes(l, "at the retention", revoked, other) {
		t.Fatal("restarted loader kept the serial once the retention passed")
	}
	settle(t, l)
	if env.revokes(env.mustRestart("at the retention"), "after a restart at the retention", revoked, other) {
		t.Fatal("restart once the retention passed kept the serial")
	}
}

// A revoked serial that the CRL in use still lists stays in the floor long
// after wantRetention, on the running loader and after a restart.
func TestListedRevocationStaysPastRetention(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	l := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2, serial)
	if !env.revokes(l, "with CRL number 2", revoked, other) {
		t.Fatal("serial that CRL number 2 lists accepted")
	}
	env.at(2 * wantRetention)
	if !env.revokes(l, "twice the retention after the first sighting", revoked, other) {
		t.Fatal("serial that the CRL in use lists dropped from the floor")
	}
	settle(t, l)
	if !env.revokes(env.mustRestart("twice the retention after the first sighting"), "after the restart", revoked, other) {
		t.Fatal("restart dropped a serial that the CRL in use lists")
	}
}

// A serial that left the floor and that a later CRL lists again is first seen
// at the call that admits that CRL: once a CRL no longer lists it, it stays
// until wantRetention after that call, not after its earlier sighting.
func TestRelistedRevocationCountsFromItsNewSighting(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	l := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2)
	env.at(wantRetention)
	if env.revokes(l, "at the retention", revoked, other) {
		t.Fatal("precondition: serial still in the floor once the retention passed")
	}
	relisted := wantRetention + 5*time.Hour
	env.at(relisted)
	env.rootCRL(3, serial)
	if !env.revokes(l, "with CRL number 3, which lists the serial again", revoked, other) {
		t.Fatal("serial that CRL number 3 lists again accepted")
	}
	env.at(relisted + time.Hour)
	env.rootCRL(4)
	if !env.revokes(l, "with CRL number 4, which no longer lists the serial", revoked, other) {
		t.Fatal("serial dropped from the floor an hour after its new sighting")
	}
	env.at(relisted + wantRetention - time.Nanosecond)
	if !env.revokes(l, "just before the retention after the new sighting", revoked, other) {
		t.Fatal("serial dropped from the floor before the retention after its new sighting passed")
	}
	env.at(relisted + wantRetention)
	if env.revokes(l, "at the retention after the new sighting", revoked, other) {
		t.Fatal("serial still in the floor once the retention after its new sighting passed")
	}
}

// floorWithoutFirstSeen is the state file's content as it was before the floor
// saved first-seen times.
type floorWithoutFirstSeen struct {
	NodeID  string
	At      time.Time
	Numbers map[string]string
	Revoked map[string]bool
}

// readFloorWithoutFirstSeen decodes the state file as floorWithoutFirstSeen.
func (env *retentionEnv) readFloorWithoutFirstSeen() floorWithoutFirstSeen {
	env.t.Helper()
	raw, err := os.ReadFile(env.cfg.StateFile)
	if err != nil {
		env.t.Fatal(err)
	}
	var floor floorWithoutFirstSeen
	if err := json.Unmarshal(raw, &floor); err != nil {
		env.t.Fatal(err)
	}
	return floor
}

// writeState writes floor to the state file, and its digest to the .minimum
// file.
func (env *retentionEnv) writeState(floor any) {
	env.t.Helper()
	raw, err := json.Marshal(floor)
	if err != nil {
		env.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	env.write(env.cfg.StateFile, raw)
	env.write(env.cfg.StateFile+".minimum", []byte(hex.EncodeToString(sum[:])))
}

// A revoked serial from a state file without first-seen times is first seen
// at the first load of that file: it stays in the floor until wantRetention
// after that load, across a restart too, and then leaves it.
func TestFloorWithoutFirstSeenTimesCountsFromFirstLoad(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	settle(t, env.mustRestart("with CRL number 1"))
	env.writeState(env.readFloorWithoutFirstSeen())
	loaded := 10 * time.Hour
	env.at(loaded)
	env.rootCRL(2)
	l := env.mustRestart("from the state file without first-seen times")
	if !env.revokes(l, "after the first load", revoked, other) {
		t.Fatal("serial from the state file without first-seen times accepted")
	}
	settle(t, l)
	env.at(loaded + 12*time.Hour)
	l = env.mustRestart("12 hours after the first load")
	env.at(loaded + wantRetention - time.Nanosecond)
	if !env.revokes(l, "just before the retention after the first load", revoked, other) {
		t.Fatal("serial dropped from the floor before the retention after the first load passed")
	}
	env.at(loaded + wantRetention)
	if env.revokes(l, "at the retention after the first load", revoked, other) {
		t.Fatal("serial still in the floor once the retention after the first load passed")
	}
}

// writeCRLs writes the CRL file: the given CRLs, one after another.
func (env *retentionEnv) writeCRLs(crls ...[]byte) {
	env.t.Helper()
	var all []byte
	for _, crl := range crls {
		all = append(all, crl...)
	}
	env.write(env.cfg.CRLFile, all)
}

// A revoked serial from an issuer that left the trust file stays in the floor
// until wantRetention after its first sighting, and then leaves it. Once the
// issuer is in the trust file again, a CRL from it numbered below its last one
// is refused, by the running loader and at a restart, and a higher-numbered
// one that no longer lists the serial is accepted.
func TestRemovedIssuerRevocationLeavesFloorAfterRetention(t *testing.T) {
	env := newRetentionEnv(t)
	issuer, issuerKey := env.newRoot("second root")
	serial := newSerial(t, 20)
	revoked, other := env.client(issuer, issuerKey, serial), env.client(issuer, issuerKey, newSerial(t, 20))
	key := fingerprint(issuer) + "/" + serial.Text(16)
	env.writeTrust(env.root, issuer)
	env.writeCRLs(env.crl(env.root, env.rootKey, 1), env.crl(issuer, issuerKey, 5, serial))
	l := env.mustRestart("with both issuers")
	if !env.revokes(l, "with both issuers", revoked, other) {
		t.Fatal("serial that the second root's CRL lists accepted")
	}
	env.at(time.Hour)
	env.writeTrust(env.root)
	env.rootCRL(2)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config without the second root:", err)
	}
	// The next two root CRLs have higher numbers and so raise the floor, so
	// Config returns once the floor is saved.
	env.at(wantRetention - time.Nanosecond)
	env.rootCRL(3)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config just before the retention:", err)
	}
	if !env.readFloorWithoutFirstSeen().Revoked[key] {
		t.Fatal("serial of the removed issuer dropped from the saved floor before the retention passed")
	}
	env.at(wantRetention)
	env.rootCRL(4)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config at the retention:", err)
	}
	if env.readFloorWithoutFirstSeen().Revoked[key] {
		t.Fatal("serial of the removed issuer still in the saved floor once the retention passed")
	}
	env.at(wantRetention + time.Hour)
	env.writeTrust(env.root, issuer)
	env.writeCRLs(env.crl(env.root, env.rootKey, 4), env.crl(issuer, issuerKey, 4))
	if _, err := l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with a CRL from the re-added issuer numbered below its last one:", err)
	}
	settle(t, l)
	if _, err := env.restart(); err == nil {
		t.Fatal("restart accepted a CRL from the re-added issuer numbered below its last one")
	}
	env.writeCRLs(env.crl(env.root, env.rootKey, 4), env.crl(issuer, issuerKey, 6))
	if env.revokes(l, "with a higher-numbered CRL from the re-added issuer", revoked, other) {
		t.Fatal("serial that left the floor while its issuer was removed still rejected")
	}
}

// The state file keeps the floor's CRL numbers and revocations in the fields
// they had before first-seen times were saved, so a decoder that knows only
// those fields reads the numbers and revocations that the loader reads.
func TestStateFileKeepsFormerNumbersAndRevoked(t *testing.T) {
	env := newRetentionEnv(t)
	first, second := newSerial(t, 20), newSerial(t, 20)
	env.rootCRL(1, first)
	l := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2, second)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config with CRL number 2:", err)
	}
	raw, err := os.ReadFile(env.cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["FirstSeen"]; !ok {
		t.Fatal("precondition: the state file holds no first-seen times")
	}
	var current statusFloor
	if err := json.Unmarshal(raw, &current); err != nil {
		t.Fatal(err)
	}
	former := env.readFloorWithoutFirstSeen()
	issuer := fingerprint(env.root)
	want := map[string]bool{issuer + "/" + first.Text(16): true, issuer + "/" + second.Text(16): true}
	if !reflect.DeepEqual(former.Revoked, want) || !reflect.DeepEqual(former.Numbers, map[string]string{issuer: "2"}) {
		t.Fatalf("decoded without first-seen times, the state file holds %v %v, want CRL number 2 and both serials", former.Numbers, former.Revoked)
	}
	if !reflect.DeepEqual(former.Revoked, current.Revoked) || !reflect.DeepEqual(former.Numbers, current.Numbers) {
		t.Fatalf("decoded without first-seen times, the state file holds %v %v; the loader's decoding holds %v %v", former.Numbers, former.Revoked, current.Numbers, current.Revoked)
	}
}

// After the floor drops a serial, a CRL numbered below the last one admitted
// is still refused, by the running loader and at a restart.
func TestLowerCRLRefusedAfterFloorDropsSerial(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	revoked, other := env.client(env.root, env.rootKey, serial), env.client(env.root, env.rootKey, newSerial(t, 20))
	env.rootCRL(1, serial)
	l := env.mustRestart("with CRL number 1")
	env.at(time.Hour)
	env.rootCRL(2)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config with CRL number 2:", err)
	}
	env.at(wantRetention)
	if env.revokes(l, "at the retention", revoked, other) {
		t.Fatal("precondition: serial still in the floor once the retention passed")
	}
	env.rootCRL(1)
	if _, err := l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with CRL number 1 after CRL number 2:", err)
	}
	settle(t, l)
	if _, err := env.restart(); err == nil {
		t.Fatal("restart accepted CRL number 1 after CRL number 2")
	}
}

// A loader fed successive CRLs, wantRetention apart, each of which lists new
// serials and no longer lists the previous one's, stays available, saves a
// floor that holds the CRL's number and only the serials it lists, and
// restarts, after the CRLs have listed more than floorRevokedLimit serials in
// all.
func TestFloorStaysWithinLimitAcrossCRLGenerations(t *testing.T) {
	env := newRetentionEnv(t)
	const generations, perGeneration = 5, 1 << 14
	if generations*perGeneration <= floorRevokedLimit {
		t.Fatal("precondition: the CRLs list no more serials than floorRevokedLimit in all")
	}
	other := env.client(env.root, env.rootKey, newSerial(t, 20))
	var l *Loader
	for g := range generations {
		env.at(time.Duration(g) * wantRetention)
		serials := make([]*big.Int, perGeneration)
		listed := map[string]bool{}
		for i := range serials {
			serials[i] = big.NewInt(int64(1<<20 + g*perGeneration + i))
			listed[fingerprint(env.root)+"/"+serials[i].Text(16)] = true
		}
		env.rootCRL(int64(g+1), serials...)
		step := fmt.Sprintf("with CRL number %d", g+1)
		if l == nil {
			l = env.mustRestart(step)
		}
		if !env.revokes(l, step, env.client(env.root, env.rootKey, serials[0]), other) {
			t.Fatalf("serial that CRL number %d lists accepted", g+1)
		}
		if floor := env.readFloorWithoutFirstSeen(); !reflect.DeepEqual(floor.Revoked, listed) || floor.Numbers[fingerprint(env.root)] != strconv.FormatInt(int64(g+1), 16) {
			t.Fatalf("saved floor %s holds CRL number %q and %d serials, want CRL number %x and exactly the %d serials it lists", step, floor.Numbers[fingerprint(env.root)], len(floor.Revoked), g+1, perGeneration)
		}
		settle(t, l)
		if !env.revokes(env.mustRestart(step), "after a restart "+step, env.client(env.root, env.rootKey, serials[0]), other) {
			t.Fatalf("serial that CRL number %d lists accepted after a restart", g+1)
		}
	}
}

// addRevoked adds n serials from the root that no CRL lists to l's floor,
// without first-seen times. The next full scan of the floor by prune, such as
// at a call that admits a CRL other than the one in use, gives them that
// call's time.
func (env *retentionEnv) addRevoked(l *Loader, n int) {
	env.t.Helper()
	issuer := fingerprint(env.root)
	l.mu.Lock()
	defer l.mu.Unlock()
	revoked := maps.Clone(l.floor.Revoked)
	for added := 0; added < n; {
		key := issuer + "/" + newSerial(env.t, 20).Text(16)
		if !revoked[key] {
			revoked[key] = true
			added++
		}
	}
	l.floor.Revoked = revoked
}

// atEntryLimit starts a loader whose saved floor holds floorRevokedLimit
// serials, all first seen at start: two that CRL number 2 lists and others
// that no CRL lists. It returns the loader and the two listed serials.
func (env *retentionEnv) atEntryLimit() (*Loader, *big.Int, *big.Int) {
	env.t.Helper()
	first, second := newSerial(env.t, 20), newSerial(env.t, 20)
	env.rootCRL(1, first)
	l := env.mustRestart("with CRL number 1")
	env.addRevoked(l, floorRevokedLimit-2)
	env.rootCRL(2, first, second)
	if _, err := l.Config(); err != nil {
		env.t.Fatal("Config with a floor at the entry limit:", err)
	}
	if n := len(env.readFloorWithoutFirstSeen().Revoked); n != floorRevokedLimit {
		env.t.Fatalf("precondition: the saved floor holds %d serials", n)
	}
	return l, first, second
}

// A floor of floorRevokedLimit serials is saved and served. One that a CRL
// would raise past that limit is refused. Once enough serials meet the
// retention rule, the first call made when another attempt to save is due
// starts a save of the floor without them, and once that save ends the running
// loader serves again with no other change.
func TestFloorOverEntryLimitServesAgainOnceSerialsLeave(t *testing.T) {
	env := newRetentionEnv(t)
	l, first, second := env.atEntryLimit()
	if err := l.Ready(); err != nil {
		t.Fatal("Ready with a floor at the entry limit:", err)
	}
	third := newSerial(t, 20)
	env.at(time.Hour)
	env.rootCRL(3, first, second, third)
	if _, err := l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config with a floor over the entry limit:", err)
	}
	if err := l.Ready(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Ready with a floor over the entry limit:", err)
	}
	time.Sleep(retryGap)
	env.at(wantRetention)
	_ = l.Ready()
	settle(t, l)
	if err := l.Ready(); err != nil {
		t.Fatal("Ready after the save that the first call at the retention started:", err)
	}
	if !env.revokes(l, "once serials left the floor", env.client(env.root, env.rootKey, third), env.client(env.root, env.rootKey, newSerial(t, 20))) {
		t.Fatal("serial that CRL number 3 lists accepted")
	}
	if floor := env.readFloorWithoutFirstSeen(); len(floor.Revoked) != 3 || floor.Numbers[fingerprint(env.root)] != "3" {
		t.Fatalf("saved floor holds CRL number %q and %d serials, want CRL number 3 and three serials", floor.Numbers[fingerprint(env.root)], len(floor.Revoked))
	}
}

// A restart from a saved floor of floorRevokedLimit serials, with a CRL that
// would raise it past that limit, is refused until enough serials meet the
// retention rule, and then saves the floor and serves.
func TestRestartOverEntryLimitServesOnceSerialsLeave(t *testing.T) {
	env := newRetentionEnv(t)
	l, first, second := env.atEntryLimit()
	settle(t, l)
	third := newSerial(t, 20)
	env.at(time.Hour)
	env.rootCRL(3, first, second, third)
	if _, err := env.restart(); err == nil {
		t.Fatal("restart succeeded with a floor over the entry limit")
	}
	env.at(wantRetention - time.Nanosecond)
	if _, err := env.restart(); err == nil {
		t.Fatal("restart succeeded with a floor over the entry limit just before the retention")
	}
	env.at(wantRetention)
	restarted := env.mustRestart("once the retention passed")
	if err := restarted.Ready(); err != nil {
		t.Fatal("Ready after the restart:", err)
	}
	if !env.revokes(restarted, "after the restart", env.client(env.root, env.rootKey, third), env.client(env.root, env.rootKey, newSerial(t, 20))) {
		t.Fatal("serial that CRL number 3 lists accepted")
	}
	if n := len(env.readFloorWithoutFirstSeen().Revoked); n != 3 {
		t.Fatalf("saved floor holds %d serials, want three", n)
	}
}

// New refuses a state file whose first-seen times name a serial that its floor
// does not hold, or give a time before 1970, and reads one whose first-seen
// times are consistent with its floor.
func TestNewRefusesInconsistentFirstSeenTimes(t *testing.T) {
	env := newRetentionEnv(t)
	serial := newSerial(t, 20)
	env.rootCRL(1, serial)
	settle(t, env.mustRestart("with CRL number 1"))
	saved := env.readFloorWithoutFirstSeen()
	key := fingerprint(env.root) + "/" + serial.Text(16)
	type withFirstSeen struct {
		floorWithoutFirstSeen
		FirstSeen map[string]int64
	}
	for _, c := range []struct {
		name      string
		firstSeen map[string]int64
	}{
		{"a serial that the floor does not hold", map[string]int64{key: env.start.UnixNano(), fingerprint(env.root) + "/1": env.start.UnixNano()}},
		{"a time before 1970", map[string]int64{key: -1}},
	} {
		env.writeState(withFirstSeen{saved, c.firstSeen})
		if _, err := env.restart(); err == nil {
			t.Fatalf("state file whose first-seen times hold %s accepted", c.name)
		}
	}
	env.writeState(withFirstSeen{saved, map[string]int64{key: env.start.UnixNano()}})
	if _, err := env.restart(); err != nil {
		t.Fatal("restart with first-seen times consistent with the floor:", err)
	}
}
