package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"gatebeam/internal/modules/notification/domain"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNetwork answers every lookup with answers and records each address it
// is asked to dial. It connects to server, or fails when server is empty.
type fakeNetwork struct {
	answers []netip.Addr
	server  string
	lookups atomic.Int32
	mu      sync.Mutex
	dialed  []string
}

func (s *fakeNetwork) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	s.lookups.Add(1)
	return s.answers, nil
}

func (s *fakeNetwork) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, address)
	s.mu.Unlock()
	if s.server == "" {
		return nil, errors.New("no server")
	}
	return (&net.Dialer{}).DialContext(ctx, network, s.server)
}

func (s *fakeNetwork) dials() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.dialed)
}

// toServer returns a fakeNetwork that answers every lookup with a
// documentation address and connects every dial to listener.
func toServer(listener net.Listener) *fakeNetwork {
	return &fakeNetwork{answers: []netip.Addr{netip.MustParseAddr("192.0.2.25")}, server: listener.Addr().String()}
}

func TestImplicitTLSAndNoPlaintextAUTH(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates
	roots := fixture.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	fixture.Close()
	for _, secure := range []bool{false, true} {
		t.Run(strconv.FormatBool(secure), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var auth atomic.Bool
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if secure {
					conn = tls.Server(conn, &tls.Config{Certificates: cert, MinVersion: tls.VersionTLS12})
				}
				fmt.Fprint(conn, "220 local fake SMTP\r\n")
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						fmt.Fprint(conn, "250-local\r\n250 AUTH PLAIN\r\n")
					case strings.HasPrefix(line, "AUTH"):
						auth.Store(true)
						fmt.Fprint(conn, "235 authenticated\r\n")
					case strings.HasPrefix(line, "DATA"):
						fmt.Fprint(conn, "354 data\r\n")
						for {
							v, e := reader.ReadString('\n')
							if e != nil {
								return
							}
							if v == ".\r\n" {
								break
							}
						}
						fmt.Fprint(conn, "250 accepted\r\n")
					case strings.HasPrefix(line, "QUIT"):
						fmt.Fprint(conn, "221 bye\r\n")
						return
					default:
						fmt.Fprint(conn, "250 okay\r\n")
					}
				}
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			// The implicit case names example.com, which the httptest
			// certificate holds. The plaintext case names localhost, to which
			// net/smtp's PlainAuth sends credentials without TLS, so only
			// Send's own checks keep AUTH off that connection.
			mode, host := "starttls", "localhost"
			if secure {
				mode, host = "implicit", "example.com"
			}
			c := domain.Channel{Host: host, Port: port, TLSMode: mode, From: "sender@example.test", Recipient: "receiver@example.test", Username: "test-user"}
			network := toServer(listener)
			sender := Sender{Roots: roots, Resolver: network, Dialer: network}
			err = sender.Send(t.Context(), c, []byte("SECRET"), "fixed safe notification")
			if secure && err != nil {
				t.Fatal(err)
			}
			if !secure && (err != domain.ErrDelivery || auth.Load()) {
				t.Fatal("plaintext authentication allowed", err)
			}
			<-done
		})
	}
}

func TestUntrustedTLSNeverAuthenticates(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates
	fixture.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprint(c, "220 owned\r\n")
	}()
	c := domain.Channel{Host: "example.com", Port: listener.Addr().(*net.TCPAddr).Port, TLSMode: "implicit", From: "sender@example.test", Recipient: "receiver@example.test", Username: "test"}
	network := toServer(listener)
	if err = (Sender{Resolver: network, Dialer: network}).Send(t.Context(), c, []byte("SECRET"), "safe"); err != domain.ErrDelivery {
		t.Fatal("untrusted TLS accepted", err)
	}
	<-done
}

func TestSTARTTLSAuthenticatesOnlyAfterVerifiedUpgrade(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates
	roots := fixture.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	fixture.Close()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	done := make(chan struct{})
	var secured atomic.Bool
	var authenticated atomic.Bool
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, "220 owned SMTP\r\n")
		reader := bufio.NewReader(conn)
		for {
			line, e := reader.ReadString('\n')
			if e != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if secured.Load() {
					fmt.Fprint(conn, "250-owned\r\n250 AUTH PLAIN\r\n")
				} else {
					fmt.Fprint(conn, "250-owned\r\n250 STARTTLS\r\n")
				}
			case strings.HasPrefix(line, "STARTTLS"):
				fmt.Fprint(conn, "220 begin TLS\r\n")
				upgraded := tls.Server(conn, &tls.Config{Certificates: cert, MinVersion: tls.VersionTLS12})
				if e = upgraded.Handshake(); e != nil {
					return
				}
				conn = upgraded
				reader = bufio.NewReader(conn)
				secured.Store(true)
			case strings.HasPrefix(line, "AUTH"):
				if !secured.Load() {
					t.Error("AUTH before TLS")
				}
				authenticated.Store(true)
				fmt.Fprint(conn, "235 accepted\r\n")
			case strings.HasPrefix(line, "DATA"):
				fmt.Fprint(conn, "354 data\r\n")
				for {
					line, e = reader.ReadString('\n')
					if e != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
				}
				fmt.Fprint(conn, "250 accepted\r\n")
			case strings.HasPrefix(line, "QUIT"):
				fmt.Fprint(conn, "221 bye\r\n")
				return
			default:
				fmt.Fprint(conn, "250 okay\r\n")
			}
		}
	}()
	c := domain.Channel{Host: "example.com", Port: listener.Addr().(*net.TCPAddr).Port, TLSMode: "starttls", From: "sender@example.test", Recipient: "receiver@example.test", Username: "test"}
	network := toServer(listener)
	if e = (Sender{Roots: roots, Resolver: network, Dialer: network}).Send(t.Context(), c, []byte("SECRET"), "safe"); e != nil {
		t.Fatal(e)
	}
	<-done
	if !secured.Load() || !authenticated.Load() {
		t.Fatal("TLS/auth exchange missing")
	}
}

func TestZeroSenderRefusesLocalHostsBeforeConnecting(t *testing.T) {
	// The localhost case goes through the system resolver. The listener counts
	// connections to 127.0.0.1 only, so the test needs that answer for
	// localhost.
	loopback := func(a netip.Addr) bool { return a.Unmap() == netip.MustParseAddr("127.0.0.1") }
	if answers, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", "localhost"); err != nil || !slices.ContainsFunc(answers, loopback) {
		t.Fatalf("localhost resolves to %v, %v; want 127.0.0.1 among the answers", answers, err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	for _, mode := range []string{"starttls", "implicit"} {
		for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0"} {
			c := domain.Channel{Host: host, Port: port, TLSMode: mode, From: "sender@example.test", Recipient: "receiver@example.test", Username: "test"}
			if err := (Sender{}).Send(t.Context(), c, []byte("SECRET"), "safe"); err != domain.ErrDelivery {
				t.Errorf("%s %s: %v", mode, host, err)
			}
		}
	}
	listener.Close()
	<-done
	if n := accepted.Load(); n != 0 {
		t.Fatalf("listener accepted %d connections", n)
	}
}

func TestSenderRefusesDeniedAnswersBeforeDialling(t *testing.T) {
	protected := []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")}
	for _, tc := range []struct {
		answers   []string
		protected bool
	}{
		{answers: []string{"127.0.0.1"}},
		{answers: []string{"::1"}},
		{answers: []string{"0.0.0.0"}},
		{answers: []string{"::"}},
		{answers: []string{"169.254.169.254"}},
		{answers: []string{"fe80::1"}},
		{answers: []string{"fd00:ec2::254"}},
		{answers: []string{"fd20:ce::254"}},
		{answers: []string{"224.0.0.1"}},
		{answers: []string{"ff02::1"}},
		{answers: []string{"::ffff:127.0.0.1"}},
		{answers: []string{"::ffff:0.0.0.0"}},
		{answers: []string{"192.0.2.25", "127.0.0.1"}},
		{answers: []string{"10.1.2.3"}, protected: true},
		{answers: []string{"::ffff:10.1.2.3"}, protected: true},
	} {
		for _, mode := range []string{"starttls", "implicit"} {
			network := &fakeNetwork{}
			for _, raw := range tc.answers {
				network.answers = append(network.answers, netip.MustParseAddr(raw))
			}
			sender := Sender{Resolver: network, Dialer: network}
			if tc.protected {
				sender.Protected = protected
			}
			c := domain.Channel{Host: "mail.example.test", Port: 25, TLSMode: mode, From: "sender@example.test", Recipient: "receiver@example.test", Username: "test"}
			if err := sender.Send(t.Context(), c, []byte("SECRET"), "safe"); err != domain.ErrDelivery || len(network.dials()) != 0 {
				t.Errorf("%s answers %v: err %v, dialled %v", mode, tc.answers, err, network.dials())
			}
		}
	}
}

func TestSenderDialsTheCheckedAddressAndVerifiesTheHostName(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates
	roots := fixture.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	fixture.Close()
	for _, answer := range []string{"192.0.2.25", "::ffff:192.0.2.25"} {
		t.Run(answer, func(t *testing.T) {
			var serverName atomic.Value
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				serverName.Store(hello.ServerName)
				return &tls.Config{Certificates: cert, MinVersion: tls.VersionTLS12}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var authenticated atomic.Bool
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(conn, "220 local fake SMTP\r\n")
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						fmt.Fprint(conn, "250-local\r\n250 AUTH PLAIN\r\n")
					case strings.HasPrefix(line, "AUTH"):
						authenticated.Store(true)
						fmt.Fprint(conn, "235 authenticated\r\n")
					case strings.HasPrefix(line, "DATA"):
						fmt.Fprint(conn, "354 data\r\n")
						for {
							v, e := reader.ReadString('\n')
							if e != nil {
								return
							}
							if v == ".\r\n" {
								break
							}
						}
						fmt.Fprint(conn, "250 accepted\r\n")
					case strings.HasPrefix(line, "QUIT"):
						fmt.Fprint(conn, "221 bye\r\n")
						return
					default:
						fmt.Fprint(conn, "250 okay\r\n")
					}
				}
			}()
			network := &fakeNetwork{answers: []netip.Addr{netip.MustParseAddr(answer)}, server: listener.Addr().String()}
			c := domain.Channel{Host: "example.com", Port: 587, TLSMode: "implicit", From: "sender@example.test", Recipient: "receiver@example.test", Username: "test"}
			if err = (Sender{Roots: roots, Resolver: network, Dialer: network}).Send(t.Context(), c, []byte("SECRET"), "safe"); err != nil {
				t.Fatal(err)
			}
			<-done
			if n := network.lookups.Load(); n != 1 {
				t.Errorf("host resolved %d times, want 1", n)
			}
			if dialed := network.dials(); !slices.Equal(dialed, []string{"192.0.2.25:587"}) {
				t.Errorf("dialled %v, want [192.0.2.25:587]", dialed)
			}
			if name, _ := serverName.Load().(string); name != "example.com" || !authenticated.Load() {
				t.Errorf("TLS server name %q, authenticated %t", name, authenticated.Load())
			}
		})
	}
}
