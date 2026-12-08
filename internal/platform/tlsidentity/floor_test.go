package tlsidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// floorEnv holds the configuration, root and keys of a loader that requires
// client certificates. One root signs its server certificate, the client
// certificates and the CRL.
type floorEnv struct {
	t         *testing.T
	now       time.Time
	root      *x509.Certificate
	rootKey   *ecdsa.PrivateKey
	serverKey *ecdsa.PrivateKey
	cfg       Config
}

func newFloorEnv(t *testing.T) *floorEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	env := &floorEnv{t: t, now: time.Now().UTC().Truncate(time.Second), rootKey: newKey(t), serverKey: newKey(t)}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "status root"}, NotBefore: env.now.Add(-time.Hour), NotAfter: env.now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &env.rootKey.PublicKey, env.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if env.root, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	env.cfg = Config{
		CertificateFile: filepath.Join(dir, "cert"), KeyFile: filepath.Join(dir, "key"), TrustFile: filepath.Join(dir, "trust"),
		CRLFile: filepath.Join(dir, "crl"), StateFile: filepath.Join(dir, "floor"),
		NodeID: "0e7c4b1a-5d2f-4a8e-9b3c-6f1d2e4a7b90/9223372036854775807", ServerName: "server.test", ClientNames: []string{"client.test"},
	}
	env.write(env.cfg.TrustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	env.write(env.cfg.CertificateFile, env.serverCertificate(big.NewInt(2)))
	private, err := x509.MarshalPKCS8PrivateKey(env.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	env.write(env.cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	return env
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newSerial returns a random serial of the given number of octets, whose
// hexadecimal form has twice as many digits.
func newSerial(t *testing.T, octets int) *big.Int {
	t.Helper()
	b := make([]byte, octets)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] = 0x40 | b[0]&0x3f
	return new(big.Int).SetBytes(b)
}

func (env *floorEnv) write(path string, data []byte) {
	env.t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		env.t.Fatal(err)
	}
}

func (env *floorEnv) contents(path string) []byte {
	env.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		env.t.Fatal(err)
	}
	return data
}

// serverCertificate returns, as PEM, a server certificate for the server key
// with the given serial.
func (env *floorEnv) serverCertificate(serial *big.Int) []byte {
	env.t.Helper()
	template := &x509.Certificate{SerialNumber: serial, DNSNames: []string{"server.test"}, NotBefore: env.now.Add(-time.Minute), NotAfter: env.now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, env.root, &env.serverKey.PublicKey, env.rootKey)
	if err != nil {
		env.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// client returns a connection state whose peer certificates and verified
// chain are a new client.test certificate with the given serial, signed by the
// root, followed by the root.
func (env *floorEnv) client(serial *big.Int) tls.ConnectionState {
	env.t.Helper()
	key := newKey(env.t)
	template := &x509.Certificate{SerialNumber: serial, DNSNames: []string{"client.test"}, NotBefore: env.now.Add(-time.Minute), NotAfter: env.now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, env.root, &key.PublicKey, env.rootKey)
	if err != nil {
		env.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		env.t.Fatal(err)
	}
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert, env.root}, VerifiedChains: [][]*x509.Certificate{{cert, env.root}}}
}

// crl writes the CRL file: a CRL from the root with the given number that
// lists the given serials.
func (env *floorEnv) crl(number *big.Int, serials ...*big.Int) {
	env.t.Helper()
	entries := make([]x509.RevocationListEntry, len(serials))
	for i, serial := range serials {
		entries[i] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: env.now.Add(-time.Minute)}
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: number, ThisUpdate: env.now.Add(-time.Second), NextUpdate: env.now.Add(20 * time.Minute), RevokedCertificateEntries: entries}, env.root, env.rootKey)
	if err != nil {
		env.t.Fatal(err)
	}
	env.write(env.cfg.CRLFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

// checkRestart runs New on the files and checks that the TLS configuration of
// the new loader rejects the revoked client and accepts the other. step names
// the files in failure messages.
func (env *floorEnv) checkRestart(step string, revoked, other tls.ConnectionState) {
	env.t.Helper()
	l, err := New(env.cfg)
	if err != nil {
		env.t.Fatalf("restart with %s: %v", step, err)
	}
	active, err := l.Config()
	if err != nil {
		env.t.Fatalf("Config after restart with %s: %v", step, err)
	}
	if active.VerifyConnection(revoked) == nil {
		env.t.Fatalf("client revoked in the saved floor accepted after restart with %s", step)
	}
	if err := active.VerifyConnection(other); err != nil {
		env.t.Fatalf("client that is not revoked rejected after restart with %s: %v", step, err)
	}
}

// refusesLowerCRL writes a CRL with the given number, below the saved one, that
// lists no serial, and checks that New fails on the files.
func (env *floorEnv) refusesLowerCRL(number *big.Int) {
	env.t.Helper()
	env.crl(number)
	if _, err := New(env.cfg); err == nil {
		env.t.Fatal("restart accepted a CRL numbered below the saved one")
	}
}

// startLarge starts a loader on CRL number 1, which lists the revoked serial,
// adds other serials to the loader's floor, writes CRL number 2, which lists
// no serial, and calls Config, which saves the floor. It checks that the state
// file is then larger than 1 MiB.
func (env *floorEnv) startLarge(revoked *big.Int) {
	env.t.Helper()
	env.crl(big.NewInt(1), revoked)
	l, err := New(env.cfg)
	if err != nil {
		env.t.Fatal("first start:", err)
	}
	issuer := fingerprint(env.root)
	for {
		raw, err := json.Marshal(l.floor)
		if err != nil {
			env.t.Fatal(err)
		}
		if len(raw) > 1<<20 {
			break
		}
		for range 1000 {
			l.floor.Revoked[issuer+"/"+newSerial(env.t, 20).Text(16)] = true
		}
	}
	env.crl(big.NewInt(2))
	if _, err := l.Config(); err != nil {
		env.t.Fatal("Config with CRL number 2:", err)
	}
	if len(env.contents(env.cfg.StateFile)) <= 1<<20 {
		env.t.Fatal("precondition: the state file is not larger than 1 MiB")
	}
}

// A saved floor larger than 1 MiB reloads with its revocations and its CRL
// number. The restarts come well within floorRetention of the serials' first
// sighting, so the serial that the later CRLs no longer list stays revoked.
func TestFloorStateLargerThanOneMiBReloads(t *testing.T) {
	env := newFloorEnv(t)
	revokedSerial := newSerial(t, 20)
	revoked, other := env.client(revokedSerial), env.client(newSerial(t, 20))
	env.startLarge(revokedSerial)
	env.checkRestart("CRL number 2", revoked, other)
	env.crl(big.NewInt(3))
	env.checkRestart("CRL number 3", revoked, other)
	env.refusesLowerCRL(big.NewInt(1))
}

// A floor at both entry limits, with serials and CRL numbers of 20 octets, a
// node ID of a UUID and the largest epoch, and a first-seen time of 19 digits
// for every serial, is saved by the loader and reloads with its revocations
// and its CRL number. The restart comes well within floorRetention of the
// serials' first sighting.
func TestFloorAtEntryLimitsReloads(t *testing.T) {
	env := newFloorEnv(t)
	revokedSerial := newSerial(t, 20)
	revoked, other := env.client(revokedSerial), env.client(newSerial(t, 20))
	number := new(big.Int).Lsh(big.NewInt(1), 158)
	env.crl(number)
	l, err := New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	issuer := fingerprint(env.root)
	for len(l.floor.Revoked) < 1<<16-1 {
		l.floor.Revoked[issuer+"/"+newSerial(t, 20).Text(16)] = true
	}
	for len(l.floor.Numbers) < 64 {
		id := make([]byte, sha256.Size)
		if _, err := rand.Read(id); err != nil {
			t.Fatal(err)
		}
		l.floor.Numbers[hex.EncodeToString(id)] = newSerial(t, 20).Text(16)
	}
	// A CRL with the same number that lists the revoked serial raises the
	// floor, and Config saves it with a first-seen time for every serial.
	env.crl(number, revokedSerial)
	if _, err := l.Config(); err != nil {
		t.Fatal("Config with a floor at the entry limits:", err)
	}
	raw := env.contents(env.cfg.StateFile)
	var saved statusFloor
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Revoked) != 1<<16 || len(saved.Numbers) != 64 || saved.Numbers[issuer] != number.Text(16) {
		t.Fatalf("precondition: the saved floor has %d serials and %d CRL numbers, %q for the root", len(saved.Revoked), len(saved.Numbers), saved.Numbers[issuer])
	}
	var times struct{ FirstSeen map[string]json.Number }
	if err := json.Unmarshal(raw, &times); err != nil {
		t.Fatal(err)
	}
	for key := range saved.Revoked {
		if len(times.FirstSeen[key]) != 19 {
			t.Fatalf("precondition: the saved floor gives serial %s the first-seen time %q, want 19 digits", key, times.FirstSeen[key])
		}
	}
	env.crl(number)
	env.checkRestart("a CRL with the same number that lists no serial", revoked, other)
	env.refusesLowerCRL(new(big.Int).Sub(number, big.NewInt(1)))
}

// New refuses a saved floor larger than 1 MiB when one byte of its state file
// has changed since the save, so that the file no longer matches the digest in
// its .minimum file, and when the configured node ID differs from the one it
// was saved for.
func TestFloorStateLargerThanOneMiBKeepsIntegrityChecks(t *testing.T) {
	env := newFloorEnv(t)
	env.startLarge(newSerial(t, 20))
	if _, err := New(env.cfg); err != nil {
		t.Fatal("restart with the saved files:", err)
	}
	saved := env.contents(env.cfg.StateFile)
	changed := bytes.Clone(saved)
	i := bytes.Index(changed, []byte(`":true`)) - 1
	if changed[i] == '0' {
		changed[i] = '1'
	} else {
		changed[i] = '0'
	}
	env.write(env.cfg.StateFile, changed)
	if _, err := New(env.cfg); err == nil {
		t.Fatal("state file with one changed byte accepted")
	}
	env.write(env.cfg.StateFile, saved)
	other := env.cfg
	other.NodeID = "0e7c4b1a-5d2f-4a8e-9b3c-6f1d2e4a7b90/1"
	if _, err := New(other); err == nil {
		t.Fatal("state file saved for another node ID accepted")
	}
	if _, err := New(env.cfg); err != nil {
		t.Fatal("restart with the restored state file:", err)
	}
}
