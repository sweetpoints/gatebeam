package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startServer serves newServer on a loopback port with a new self-signed
// certificate for backend.test. It returns the port's address, a client
// configuration that trusts that certificate, and a channel that receives a
// value once the server has accepted a connection and run its ConnContext.
func startServer(t *testing.T) (string, *tls.Config, <-chan struct{}) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"backend.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	certificate, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := newServer(listener.Addr().String(), func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	})
	accepted := make(chan struct{}, 1)
	// net/http calls ConnState with StateNew after ConnContext.
	server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}
	go server.ServeTLS(listener, "", "")
	t.Cleanup(func() { server.Close() })
	return listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "backend.test"}, accepted
}

// dial opens a TCP connection to address with a five-second deadline.
func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, e := net.Dial("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.Close() })
	if e := conn.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	return conn
}

// get writes a GET request for path on conn and returns the response that
// reader reads from conn.
func get(t *testing.T, conn net.Conn, reader *bufio.Reader, path string) *http.Response {
	t.Helper()
	if _, e := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: backend.test\r\n\r\n", path); e != nil {
		t.Fatal(e)
	}
	response, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatal(e)
	}
	return response
}

// firstEventID reads an SSE response body through its "data: first" line and
// returns the value of the id: line before it.
func firstEventID(t *testing.T, response *http.Response) string {
	t.Helper()
	body := bufio.NewReader(response.Body)
	idLine, e := body.ReadString('\n')
	if e != nil || !strings.HasPrefix(idLine, "id: ") {
		t.Fatalf("SSE id line %q %v", idLine, e)
	}
	data, e := body.ReadString('\n')
	if e != nil || data != "data: first\n" {
		t.Fatalf("SSE first event data line %q %v", data, e)
	}
	return strings.TrimSuffix(strings.TrimPrefix(idLine, "id: "), "\n")
}

// The id: value of a connection's first SSE response is a whole number of
// nanoseconds no shorter than a pause between the server accepting the
// connection and the client starting the TLS handshake, and no longer than the
// client's span from starting the dial to reading the event.
func TestSSEIDIsTheSpanFromAcceptToTheFirstEvent(t *testing.T) {
	const pause = 100 * time.Millisecond
	for _, path := range []string{"/sse", "/sse-buffered"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			address, config, accepted := startServer(t)
			dialing := time.Now()
			raw := dial(t, address)
			select {
			case <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("the server did not accept the connection")
			}
			time.Sleep(pause)
			conn := tls.Client(raw, config)
			id := firstEventID(t, get(t, conn, bufio.NewReader(conn), path))
			span := time.Since(dialing)
			nanos, e := strconv.ParseInt(id, 10, 64)
			if e != nil {
				t.Fatalf("SSE id %q is not a whole number of nanoseconds: %v", id, e)
			}
			if backend := time.Duration(nanos); backend < pause || backend > span {
				t.Fatalf("SSE id %s is shorter than the pause %s or longer than the client's dial-to-read span %s", backend, pause, span)
			}
		})
	}
}

// On a connection that already served a request for / or /sse, the id: value
// of an SSE response is not a whole number.
func TestSSEIDOnAConnectionThatServedARequestIsNotAWholeNumber(t *testing.T) {
	for _, c := range []struct{ earlier, path string }{{"/", "/sse"}, {"/", "/sse-buffered"}, {"/sse", "/sse"}} {
		t.Run(c.path+" after "+c.earlier, func(t *testing.T) {
			t.Parallel()
			address, config, _ := startServer(t)
			conn := tls.Client(dial(t, address), config)
			reader := bufio.NewReader(conn)
			earlier := get(t, conn, reader, c.earlier)
			if _, e := io.Copy(io.Discard, earlier.Body); e != nil || earlier.Close {
				t.Fatalf("earlier %s response read %v, connection closing %t", c.earlier, e, earlier.Close)
			}
			id := firstEventID(t, get(t, conn, reader, c.path))
			if _, e := strconv.ParseInt(id, 10, 64); e == nil {
				t.Fatalf("SSE id %q after %s on the same connection is a whole number", id, c.earlier)
			}
		})
	}
}
