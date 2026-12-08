package tlsidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testClock is a loader clock that runs with the real clock from an offset
// that the test sets.
type testClock struct{ offset atomic.Int64 }

func (c *testClock) now() time.Time {
	return time.Now().UTC().Add(time.Duration(c.offset.Load()))
}

// move moves the clock by d.
func (c *testClock) move(d time.Duration) { c.offset.Add(int64(d)) }

// set moves the clock so that it reads t now.
func (c *testClock) set(t time.Time) { c.offset.Store(int64(t.Sub(time.Now().UTC()))) }

// gate holds the first call that passes it after arm until release, or until
// the call's context ends. Calls that pass it while it is not armed go on at
// once.
type gate struct {
	armed atomic.Bool
	held  chan struct{}
	open  chan struct{}
	once  sync.Once
}

func newGate() *gate { return &gate{held: make(chan struct{}, 1), open: make(chan struct{})} }

func (g *gate) arm() { g.armed.Store(true) }

func (g *gate) pass(ctx context.Context) {
	if !g.armed.CompareAndSwap(true, false) {
		return
	}
	g.held <- struct{}{}
	select {
	case <-g.open:
	case <-ctx.Done():
	}
}

func (g *gate) release() { g.once.Do(func() { close(g.open) }) }

// waitHeld returns once the gate holds a call, and fails the test when no call
// is held within d.
func (g *gate) waitHeld(t *testing.T, d time.Duration, what string) {
	t.Helper()
	select {
	case <-g.held:
	case <-time.After(d):
		t.Fatalf("%s was not held within %v", what, d)
	}
}

// fetchReply is what the loader's FetchCRL returns.
type fetchReply struct {
	body []byte
	err  error
}

// listenerEnv is a loader that requires client certificates, served through
// its TLSConfig on a TCP listener. One root signs the server certificate, the
// client certificates and the CRL. After a completed handshake the server
// writes "ok", so that a client learns the server's verdict under TLS 1.3 too.
//
// The loader reads clock. Each gate holds the first call after arm: saves an
// attempt to save the floor, reads a call of readInput, and fetches a call of
// FetchCRL, when withFetch configures one. newLoader's save hook records the
// start of every attempt to save the floor.
type listenerEnv struct {
	t       *testing.T
	start   time.Time
	dir     string
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	roots   *x509.CertPool
	cfg     Config
	// client is a client certificate that no CRL the loader accepts in these
	// tests revokes.
	client tls.Certificate

	clock                 testClock
	saves, reads, fetches *gate
	mu                    sync.Mutex
	attempts              []time.Time
	reply                 atomic.Pointer[fetchReply]
	fetchCalls            atomic.Int32
	fetchReturned         chan struct{}

	l     *Loader
	addr  string
	conns sync.WaitGroup
}

func newListenerEnv(t *testing.T) *listenerEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	env := &listenerEnv{t: t, start: time.Now().UTC().Truncate(time.Second), dir: dir, saves: newGate(), reads: newGate(), fetches: newGate(), fetchReturned: make(chan struct{}, 1)}
	env.cfg = Config{
		CertificateFile: filepath.Join(dir, "cert"), KeyFile: filepath.Join(dir, "key"), TrustFile: filepath.Join(dir, "trust"),
		CRLFile: filepath.Join(dir, "crl"), StateFile: filepath.Join(dir, "floor"),
		NodeID: "node/1", ServerName: "server.test", ClientNames: []string{"client.test"},
	}
	env.useRoot(env.start.Add(time.Hour))
	return env
}

// useRoot makes a new root valid until notAfter the only trusted one, and
// writes a server certificate and CRL number 1 from it, and issues a client
// certificate from it: the server certificate valid for 30 minutes and the
// CRL for 20 minutes from the test's start.
func (env *listenerEnv) useRoot(notAfter time.Time) {
	env.t.Helper()
	env.root, env.rootKey = env.newRoot(notAfter)
	env.roots = x509.NewCertPool()
	env.roots.AddCert(env.root)
	env.writeTrust(env.root)
	env.writeServer(env.root, env.rootKey, newKey(env.t), big.NewInt(2), env.start.Add(30*time.Minute))
	env.client = env.issueClient(env.root, env.rootKey, big.NewInt(3))
	env.write(env.cfg.CRLFile, env.crl(env.root, env.rootKey, big.NewInt(1), env.start.Add(-time.Second), env.start.Add(20*time.Minute)))
}

func (env *listenerEnv) write(path string, data []byte) {
	env.t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		env.t.Fatal(err)
	}
}

// newRoot returns a self-signed CA certificate valid from an hour before the
// test started until notAfter, and its key.
func (env *listenerEnv) newRoot(notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	env.t.Helper()
	key := newKey(env.t)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "listener root"}, NotBefore: env.start.Add(-time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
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

func (env *listenerEnv) writeTrust(root *x509.Certificate) {
	env.t.Helper()
	env.write(env.cfg.TrustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
}

// certificate returns, as PEM, a certificate for key signed by issuer, valid
// from a minute before the test started until notAfter.
func (env *listenerEnv) certificate(issuer *x509.Certificate, issuerKey, key *ecdsa.PrivateKey, serial *big.Int, name string, usage x509.ExtKeyUsage, notAfter time.Time) []byte {
	env.t.Helper()
	template := &x509.Certificate{SerialNumber: serial, DNSNames: []string{name}, NotBefore: env.start.Add(-time.Minute), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		env.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (env *listenerEnv) keyPEM(key *ecdsa.PrivateKey) []byte {
	env.t.Helper()
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		env.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

// writeServer writes the certificate and key files: a server.test
// certificate for key from issuer with the given serial, valid until
// notAfter.
func (env *listenerEnv) writeServer(issuer *x509.Certificate, issuerKey, key *ecdsa.PrivateKey, serial *big.Int, notAfter time.Time) {
	env.t.Helper()
	env.write(env.cfg.CertificateFile, env.certificate(issuer, issuerKey, key, serial, "server.test", x509.ExtKeyUsageServerAuth, notAfter))
	env.write(env.cfg.KeyFile, env.keyPEM(key))
}

// issueClient returns a client.test client certificate from issuer with the
// given serial, valid for 30 minutes from the test's start.
func (env *listenerEnv) issueClient(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, serial *big.Int) tls.Certificate {
	env.t.Helper()
	key := newKey(env.t)
	pair, err := tls.X509KeyPair(env.certificate(issuer, issuerKey, key, serial, "client.test", x509.ExtKeyUsageClientAuth, env.start.Add(30*time.Minute)), env.keyPEM(key))
	if err != nil {
		env.t.Fatal(err)
	}
	return pair
}

// crl returns, as PEM, a CRL from issuer with the given number, ThisUpdate
// and NextUpdate that revokes the given serials as of a minute before the
// test started.
func (env *listenerEnv) crl(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, number *big.Int, thisUpdate, nextUpdate time.Time, serials ...*big.Int) []byte {
	env.t.Helper()
	entries := make([]x509.RevocationListEntry, len(serials))
	for i, serial := range serials {
		entries[i] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: env.start.Add(-time.Minute)}
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: number, ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries}, issuer, issuerKey)
	if err != nil {
		env.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

// rootCRL returns a CRL from the root with the given number, valid from a
// second before the test started until 20 minutes after it, that revokes the
// given serials.
func (env *listenerEnv) rootCRL(number int64, serials ...*big.Int) []byte {
	env.t.Helper()
	return env.crl(env.root, env.rootKey, big.NewInt(number), env.start.Add(-time.Second), env.start.Add(20*time.Minute), serials...)
}

// withFetch configures FetchCRL. Each call counts itself, passes the fetches
// gate, returns the reply that setReply last set, and then reports that it
// returned. body is the first reply.
func (env *listenerEnv) withFetch(body []byte) {
	env.setReply(body, nil)
	env.cfg.FetchCRL = func(ctx context.Context) ([]byte, error) {
		env.fetchCalls.Add(1)
		env.fetches.pass(ctx)
		reply := env.reply.Load()
		defer func() {
			select {
			case env.fetchReturned <- struct{}{}:
			default:
			}
		}()
		return reply.body, reply.err
	}
}

func (env *listenerEnv) setReply(body []byte, err error) {
	env.reply.Store(&fetchReply{body: body, err: err})
}

// awaitFetchReturn returns once a call of FetchCRL is returning its reply, or
// one has since serve or the last awaitFetchReturn, and fails the test when
// none does within d.
func (env *listenerEnv) awaitFetchReturn(d time.Duration) {
	env.t.Helper()
	select {
	case <-env.fetchReturned:
	case <-time.After(d):
		env.t.Fatalf("no fetch returned within %v", d)
	}
}

// attemptTimes returns the start times of the attempts to save the floor
// since the loader started.
func (env *listenerEnv) attemptTimes() []time.Time {
	env.mu.Lock()
	defer env.mu.Unlock()
	return append([]time.Time(nil), env.attempts...)
}

// newLoader starts a loader on the files with the test's clock, its gates and
// its record of save attempts.
func (env *listenerEnv) newLoader() (*Loader, error) {
	return newLoader(env.cfg, hooks{
		now: env.clock.now,
		save: func(write func() error) error {
			env.mu.Lock()
			env.attempts = append(env.attempts, time.Now())
			env.mu.Unlock()
			env.saves.pass(context.Background())
			return write()
		},
		read: func() { env.reads.pass(context.Background()) },
	})
}

// serve starts the loader and serves its TLSConfig on a TCP listener on the
// loopback address. It registers cleanups that, when the test ends, release the
// gates, close the listener and wait for the loader's fetch and save to end.
func (env *listenerEnv) serve() {
	env.t.Helper()
	l, err := env.newLoader()
	if err != nil {
		env.t.Fatal(err)
	}
	env.l = l
	select {
	case <-env.fetchReturned:
	default:
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		env.t.Fatal(err)
	}
	env.addr = ln.Addr().String()
	listener := tls.NewListener(ln, l.TLSConfig())
	env.conns.Add(1)
	go func() {
		defer env.conns.Done()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			env.conns.Add(1)
			go func() {
				defer env.conns.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if c.(*tls.Conn).Handshake() == nil {
					_, _ = c.Write([]byte("ok"))
				}
			}()
		}
	}()
	env.t.Cleanup(func() {
		ln.Close()
		env.conns.Wait()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			l.mu.Lock()
			idle := l.saving == nil && !l.fetching
			l.mu.Unlock()
			if idle {
				return
			}
		}
		env.t.Error("the loader's fetch or save did not end")
	})
	env.t.Cleanup(env.releaseGates)
}

func (env *listenerEnv) releaseGates() {
	env.saves.release()
	env.reads.release()
	env.fetches.release()
}

func (env *listenerEnv) dial(config *tls.Config, deadline time.Duration) (*tls.Conn, error) {
	conn, err := net.DialTimeout("tcp", env.addr, deadline)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(deadline))
	return tls.Client(conn, config), nil
}

// handshake runs a handshake that presents cert, then reads the server's
// "ok", within one second. It returns the certificate the server presented.
func (env *listenerEnv) handshake(cert tls.Certificate) (*x509.Certificate, error) {
	c, err := env.dial(&tls.Config{RootCAs: env.roots, ServerName: "server.test", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := c.Handshake(); err != nil {
		return nil, err
	}
	ok := make([]byte, 2)
	if _, err := io.ReadFull(c, ok); err != nil {
		return nil, err
	}
	if string(ok) != "ok" {
		return nil, errors.New("server did not write ok")
	}
	return c.ConnectionState().PeerCertificates[0], nil
}

var errServerAnswered = errors.New("server answered the hello")

// hello sends a ClientHello and ends the connection once the server has
// answered it, within five seconds. It reports whether the server answered.
func (env *listenerEnv) hello() bool {
	answered := false
	c, err := env.dial(&tls.Config{RootCAs: env.roots, ServerName: "server.test", MinVersion: tls.VersionTLS12, VerifyConnection: func(tls.ConnectionState) error {
		answered = true
		return errServerAnswered
	}}, 5*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.Handshake()
	return answered
}

// connection returns a connection state for cert, built as one that a
// handshake verified against the root would be.
func (env *listenerEnv) connection(cert tls.Certificate) tls.ConnectionState {
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf, env.root}, VerifiedChains: [][]*x509.Certificate{{cert.Leaf, env.root}}}
}

// stateFiles returns the state file's and its .minimum file's FileInfo and
// the floor the state file holds.
func (env *listenerEnv) stateFiles() (os.FileInfo, os.FileInfo, statusFloor) {
	env.t.Helper()
	state, err := os.Stat(env.cfg.StateFile)
	if err != nil {
		env.t.Fatal(err)
	}
	minimum, err := os.Stat(env.cfg.StateFile + ".minimum")
	if err != nil {
		env.t.Fatal(err)
	}
	raw, err := os.ReadFile(env.cfg.StateFile)
	if err != nil {
		env.t.Fatal(err)
	}
	var floor statusFloor
	if err := json.Unmarshal(raw, &floor); err != nil {
		env.t.Fatal(err)
	}
	return state, minimum, floor
}

// savedFloor returns the floor the state file holds.
func (env *listenerEnv) savedFloor() statusFloor {
	env.t.Helper()
	_, _, floor := env.stateFiles()
	return floor
}

// revokedKey returns the floor's key for a serial the root revoked.
func (env *listenerEnv) revokedKey(serial *big.Int) string {
	return fingerprint(env.root) + "/" + serial.Text(16)
}

// inTime runs call and returns its error, or an error when it has not
// returned within d.
func inTime(d time.Duration, call func() error) error {
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return fmt.Errorf("no result within %v", d)
	}
}

// eventually returns once check returns nil, and fails the test with the last
// error check returned when that does not happen within d.
func eventually(t *testing.T, d time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not met within %v: %v", what, d, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// readyCall is one Ready call of a readiness loop.
type readyCall struct {
	start time.Time
	took  time.Duration
	err   error
}

// readinessLoop calls Ready, waiting 100 ms after each call returns, until the
// test ends or end is called.
type readinessLoop struct {
	mu    sync.Mutex
	calls []readyCall
	stop  chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (env *listenerEnv) readiness() *readinessLoop {
	r := &readinessLoop{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		for {
			start := time.Now()
			err := env.l.Ready()
			r.mu.Lock()
			r.calls = append(r.calls, readyCall{start: start, took: time.Since(start), err: err})
			r.mu.Unlock()
			select {
			case <-r.stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	env.t.Cleanup(func() {
		env.releaseGates()
		r.end()
	})
	return r
}

func (r *readinessLoop) end() {
	r.once.Do(func() { close(r.stop) })
	<-r.done
}

// since returns the calls that started at or after t.
func (r *readinessLoop) since(t time.Time) []readyCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	var calls []readyCall
	for _, call := range r.calls {
		if !call.start.Before(t) {
			calls = append(calls, call)
		}
	}
	return calls
}

// burstHellos is the number of hellos that burst starts at once.
const burstHellos = 16

// burst starts burstHellos hellos at once and returns once each has ended. It
// reports whether the server answered every one.
func (env *listenerEnv) burst() bool {
	var wg sync.WaitGroup
	var unanswered atomic.Bool
	start := make(chan struct{})
	for range burstHellos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if !env.hello() {
				unanswered.Store(true)
			}
		}()
	}
	close(start)
	wg.Wait()
	return !unanswered.Load()
}

// Handshakes and readiness checks leave the state file and its .minimum file
// in place while the CRL is unchanged and the floor's time is not due, and
// none of them parses the unchanged files again.
func TestHandshakesAndReadinessKeepFloorFiles(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	if _, err := env.handshake(env.client); err != nil {
		t.Fatal("handshake with the client certificate:", err)
	}
	state, minimum, floor := env.stateFiles()
	parsed := env.l.current.Load()
	from := time.Now()
	readiness := env.readiness()
	if !env.burst() {
		t.Error("the server left a hello unanswered")
	}
	for range 5 {
		if _, err := env.handshake(env.client); err != nil {
			t.Error("handshake with the client certificate:", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	readiness.end()
	calls := readiness.since(from)
	if len(calls) < 3 {
		t.Error("precondition: fewer than three readiness checks ran")
	}
	for _, call := range calls {
		if call.err != nil {
			t.Error("Ready:", call.err)
		}
	}
	if env.l.current.Load() != parsed {
		t.Error("a call parsed the unchanged files again")
	}
	gotState, gotMinimum, gotFloor := env.stateFiles()
	if !reflect.DeepEqual(gotFloor.Numbers, floor.Numbers) || !reflect.DeepEqual(gotFloor.Revoked, floor.Revoked) {
		t.Fatalf("precondition: the saved CRL numbers or revocations changed: %v %v", gotFloor.Numbers, gotFloor.Revoked)
	}
	if !os.SameFile(state, gotState) || !os.SameFile(minimum, gotMinimum) {
		t.Fatal("handshakes or readiness checks replaced the state file or its .minimum file")
	}
}

// Before a fetch is due, concurrent hellos and readiness checks start no fetch
// and leave the state file and its .minimum file in place. While a fetch is
// held, they start no other fetch.
func TestConcurrentCallsStartOneFetch(t *testing.T) {
	env := newListenerEnv(t)
	env.withFetch(env.rootCRL(1))
	env.serve()
	state, minimum, _ := env.stateFiles()
	env.readiness()
	if !env.burst() {
		t.Error("the server left a hello unanswered")
	}
	time.Sleep(300 * time.Millisecond)
	if env.fetchCalls.Load() != 1 {
		t.Fatal("FetchCRL ran again before a fetch was due")
	}
	gotState, gotMinimum, _ := env.stateFiles()
	if !os.SameFile(state, gotState) || !os.SameFile(minimum, gotMinimum) {
		t.Fatal("hellos or readiness checks replaced the state file or its .minimum file")
	}
	env.fetches.arm()
	env.clock.move(refreshInterval)
	env.burst()
	env.fetches.waitHeld(t, time.Second, "a fetch")
	if !env.burst() {
		t.Error("the server left a hello unanswered while a fetch was held")
	}
	time.Sleep(300 * time.Millisecond)
	if env.fetchCalls.Load() != 2 {
		t.Fatal("another fetch started while one was held")
	}
}

// While one call is held in readInput, handshakes, Config and Ready complete,
// and the held call completes once released. No call parses the unchanged
// files again.
func TestCallHeldInFileReadsDelaysNoOtherCall(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	parsed := env.l.current.Load()
	env.reads.arm()
	answered := make(chan bool, 1)
	go func() { answered <- env.hello() }()
	env.reads.waitHeld(t, 3*time.Second, "the hello's reads of the files")
	if err := inTime(time.Second, func() error { _, err := env.handshake(env.client); return err }); err != nil {
		t.Fatal("handshake while another call's reads are held:", err)
	}
	if err := inTime(time.Second, func() error { _, err := env.l.Config(); return err }); err != nil {
		t.Fatal("Config while another call's reads are held:", err)
	}
	if err := inTime(time.Second, env.l.Ready); err != nil {
		t.Fatal("Ready while another call's reads are held:", err)
	}
	env.reads.release()
	if !<-answered {
		t.Fatal("the server did not answer the held hello once its reads were released")
	}
	if env.l.current.Load() != parsed {
		t.Fatal("a call parsed the unchanged files again")
	}
}

// While the save of a floor that a new CRL file raised is held, the call that
// read the CRL waits for it, other handshakes complete, and a client that the
// CRL revokes is refused.
func TestHandshakesProceedWhileRaisedFloorIsSaved(t *testing.T) {
	env := newListenerEnv(t)
	revokedSerial := big.NewInt(4)
	revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
	env.serve()
	env.write(env.cfg.CRLFile, env.rootCRL(2, revokedSerial))
	env.saves.arm()
	configured := make(chan error, 1)
	go func() { _, err := env.l.Config(); configured <- err }()
	env.saves.waitHeld(t, 3*time.Second, "the save of the raised floor")
	if err := inTime(time.Second, func() error { _, err := env.handshake(env.client); return err }); err != nil {
		t.Fatal("handshake while the save is held:", err)
	}
	if _, err := env.handshake(revoked); err == nil {
		t.Fatal("client revoked by the new CRL accepted while its save is held")
	}
	select {
	case err := <-configured:
		t.Fatal("Config that read the new CRL returned before its save:", err)
	default:
	}
	env.saves.release()
	if err := <-configured; err != nil {
		t.Fatal("Config that read the new CRL, once its save was released:", err)
	}
}

// While the save that moves the floor's time forward is held, handshakes,
// Config and Ready complete, the Ready call that started the save included.
// Once released, the save records a time no earlier than the moment it was
// due, and the same CRL numbers and revocations.
func TestHeldTimeFloorSaveDelaysNoCall(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	before := env.savedFloor()
	readiness := env.readiness()
	env.saves.arm()
	due := time.Now()
	env.clock.move(refreshInterval)
	env.saves.waitHeld(t, 3*time.Second, "the save of the floor's time")
	if err := inTime(time.Second, func() error { _, err := env.handshake(env.client); return err }); err != nil {
		t.Fatal("handshake while the save is held:", err)
	}
	if err := inTime(time.Second, func() error { _, err := env.l.Config(); return err }); err != nil {
		t.Fatal("Config while the save is held:", err)
	}
	time.Sleep(500 * time.Millisecond)
	calls := readiness.since(due)
	if len(calls) < 3 {
		t.Fatal("fewer than three Ready calls that started since the save was due returned")
	}
	for _, call := range calls {
		if call.err != nil || call.took >= time.Second {
			t.Fatalf("Ready since the save was due returned %v or took a second or more", call.err)
		}
	}
	env.saves.release()
	eventually(t, 3*time.Second, "the saved floor's time reaches the moment the save was due", func() error {
		if floor := env.savedFloor(); floor.At.Before(before.At.Add(refreshInterval)) {
			return fmt.Errorf("saved time %v", floor.At)
		}
		return nil
	})
	after := env.savedFloor()
	if !reflect.DeepEqual(after.Numbers, before.Numbers) || !reflect.DeepEqual(after.Revoked, before.Revoked) {
		t.Fatalf("the save of the floor's time changed its CRL numbers or revocations: %v %v", after.Numbers, after.Revoked)
	}
}

// A Ready call that starts a fetch returns before that fetch does, and a
// handshake made while the fetch is held completes.
func TestReadinessDoesNotWaitForFetch(t *testing.T) {
	env := newListenerEnv(t)
	env.withFetch(env.rootCRL(1))
	env.serve()
	env.fetches.arm()
	env.clock.move(refreshInterval)
	if err := inTime(time.Second, env.l.Ready); err != nil {
		t.Fatal("Ready that starts a fetch:", err)
	}
	env.fetches.waitHeld(t, time.Second, "the fetch")
	if err := inTime(time.Second, func() error { _, err := env.handshake(env.client); return err }); err != nil {
		t.Fatal("handshake while the fetch is held:", err)
	}
}

// A fetch that returns while handshakes run concurrently, with the CRL in use,
// makes none of them fail.
func TestFetchReturningDuringHandshakesRefusesNone(t *testing.T) {
	env := newListenerEnv(t)
	crl := env.rootCRL(1)
	env.withFetch(crl)
	env.serve()
	env.fetches.arm()
	env.clock.move(refreshInterval)
	if err := env.l.Ready(); err != nil {
		t.Fatal(err)
	}
	env.fetches.waitHeld(t, time.Second, "the fetch")
	var failures atomic.Int32
	var wg sync.WaitGroup
	end := time.Now().Add(2 * time.Second)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				if _, err := env.handshake(env.client); err != nil {
					failures.Add(1)
					t.Log("handshake:", err)
				}
			}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	env.fetches.release()
	env.awaitFetchReturn(time.Second)
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatal("handshakes failed")
	}
}

// Once the validity window that a case below names closes, Config, Ready and
// new handshakes are refused, with no file change and, with FetchCRL, while
// fetches return the same CRL or fail. Once the CRL's window closes, a
// tls.Config that Config returned earlier rejects the client too.
func TestValidityWindowsCloseWithoutFileChanges(t *testing.T) {
	cases := []struct {
		name string
		// setup prepares the files, and the fetch, before the loader starts. It
		// returns the time to move the loader's clock to.
		setup func(env *listenerEnv) time.Time
		// fetch is set when FetchCRL is configured, and failing when its calls
		// after New's fail. verify is set when the CRL's window closes, so a
		// tls.Config kept from before must reject the client.
		fetch, failing, verify bool
	}{
		{"CRL file past NextUpdate", func(env *listenerEnv) time.Time { return env.start.Add(25 * time.Minute) }, false, false, true},
		{"fetched CRL past NextUpdate", func(env *listenerEnv) time.Time {
			env.withFetch(env.rootCRL(1))
			return env.start.Add(25 * time.Minute)
		}, true, false, true},
		{"fetched CRL past NextUpdate while fetches fail", func(env *listenerEnv) time.Time {
			env.withFetch(env.rootCRL(1))
			return env.start.Add(25 * time.Minute)
		}, true, true, true},
		{"server certificate past NotAfter", func(env *listenerEnv) time.Time {
			env.write(env.cfg.CRLFile, env.crl(env.root, env.rootKey, big.NewInt(1), env.start.Add(-time.Second), env.start.Add(50*time.Minute)))
			return env.start.Add(35 * time.Minute)
		}, false, false, false},
		{"root past NotAfter", func(env *listenerEnv) time.Time {
			env.useRoot(env.start.Add(10 * time.Minute))
			return env.start.Add(15 * time.Minute)
		}, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env := newListenerEnv(t)
			target := c.setup(env)
			env.serve()
			if err := env.l.Ready(); err != nil {
				t.Fatal("precondition: Ready before the window closes:", err)
			}
			if _, err := env.handshake(env.client); err != nil {
				t.Fatal("precondition: handshake before the window closes:", err)
			}
			kept, err := env.l.Config()
			if err != nil {
				t.Fatal(err)
			}
			if c.failing {
				env.setReply(nil, errors.New("status endpoint unavailable"))
			}
			env.clock.set(target)
			if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
				t.Fatal("first Ready after the window closed:", err)
			}
			if _, err := env.l.Config(); !errors.Is(err, ErrUnavailable) {
				t.Fatal("first Config after the window closed:", err)
			}
			if _, err := env.handshake(env.client); err == nil {
				t.Fatal("handshake accepted after the window closed")
			}
			if c.verify && kept.VerifyConnection(env.connection(env.client)) == nil {
				t.Fatal("a tls.Config returned before the window closed accepted the client after it")
			}
			if c.fetch {
				env.awaitFetchReturn(3 * time.Second)
			}
			end := time.Now().Add(2 * time.Second)
			for n := 0; time.Now().Before(end); n++ {
				if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
					t.Fatal("Ready after the window closed:", err)
				}
				if n%5 == 0 {
					if _, err := env.handshake(env.client); err == nil {
						t.Fatal("handshake accepted after the window closed")
					}
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// Once a certificate that replaced another passes its NotAfter, with no file
// change, Config, Ready and handshakes are refused, although the certificate
// it replaced is still valid.
func TestReplacementCertificatePastNotAfterIsRefused(t *testing.T) {
	env := newListenerEnv(t)
	env.serve()
	env.writeServer(env.root, env.rootKey, newKey(t), big.NewInt(10), env.start.Add(10*time.Minute))
	leaf, err := env.handshake(env.client)
	if err != nil {
		t.Fatal("precondition: handshake with the replacement certificate:", err)
	}
	if leaf.SerialNumber.Int64() != 10 {
		t.Fatal("precondition: the server did not present the replacement certificate")
	}
	env.clock.set(env.start.Add(15 * time.Minute))
	if err := env.l.Ready(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Ready after the replacement certificate's NotAfter:", err)
	}
	if _, err := env.l.Config(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Config after the replacement certificate's NotAfter:", err)
	}
	if _, err := env.handshake(env.client); err == nil {
		t.Fatal("handshake accepted after the replacement certificate's NotAfter")
	}
}

// Each change below, written completely before a handshake starts, applies to
// that handshake: a new certificate and key, a CRL rewritten in place with the
// same size and modification time, a new root with its certificate and CRL,
// and a renewed certificate. A partial key file keeps the certificate in use.
func TestFileChangesApplyToNextHandshake(t *testing.T) {
	env := newListenerEnv(t)
	env.cfg.RenewedCertificateFile = filepath.Join(env.dir, "renewed")
	// pad appends newlines to a CRL up to one size for every CRL file here.
	pad := func(crl []byte) []byte {
		t.Helper()
		if len(crl) > 4096 {
			t.Fatal("precondition: a CRL larger than the padded size")
		}
		return append(crl, bytes.Repeat([]byte("\n"), 4096-len(crl))...)
	}
	env.write(env.cfg.CRLFile, pad(env.rootCRL(1)))
	env.serve()
	presents := func(serial int64) {
		t.Helper()
		leaf, err := env.handshake(env.client)
		if err != nil {
			t.Fatal("handshake:", err)
		}
		if leaf.SerialNumber.Int64() != serial {
			t.Fatalf("the server presented serial %d, want %d", leaf.SerialNumber.Int64(), serial)
		}
	}
	presents(2)

	env.writeServer(env.root, env.rootKey, newKey(t), big.NewInt(10), env.start.Add(30*time.Minute))
	presents(10)

	env.write(env.cfg.KeyFile, []byte("-----BEGIN PRIVATE KEY-----\nMIGHAgEA"))
	presents(10)

	revokedSerial := big.NewInt(11)
	revoked := env.issueClient(env.root, env.rootKey, revokedSerial)
	if _, err := env.handshake(revoked); err != nil {
		t.Fatal("precondition: handshake of a client the CRL does not revoke yet:", err)
	}
	before, err := os.Stat(env.cfg.CRLFile)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(env.cfg.CRLFile, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(pad(env.rootCRL(2, revokedSerial))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(env.cfg.CRLFile, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(env.cfg.CRLFile)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("precondition: the CRL file changed inode, size or modification time")
	}
	if _, err := env.handshake(revoked); err == nil {
		t.Fatal("client revoked by the CRL rewritten in place accepted")
	}
	presents(10)

	oldClient := env.client
	root, rootKey := env.newRoot(env.start.Add(time.Hour))
	env.roots.AddCert(root)
	env.writeTrust(root)
	key := newKey(t)
	env.writeServer(root, rootKey, key, big.NewInt(12), env.start.Add(30*time.Minute))
	env.write(env.cfg.CRLFile, pad(env.crl(root, rootKey, big.NewInt(1), env.start.Add(-time.Second), env.start.Add(20*time.Minute))))
	if _, err := env.handshake(oldClient); err == nil {
		t.Fatal("client from the replaced root accepted")
	}
	env.client = env.issueClient(root, rootKey, big.NewInt(3))
	presents(12)

	env.write(env.cfg.RenewedCertificateFile, env.certificate(root, rootKey, key, big.NewInt(13), "server.test", x509.ExtKeyUsageServerAuth, env.start.Add(30*time.Minute)))
	presents(13)
}
