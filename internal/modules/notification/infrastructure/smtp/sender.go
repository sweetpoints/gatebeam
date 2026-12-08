// Package smtp provides TLS-only mail submission, with no AUTH before verified TLS.
package smtp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"gatebeam/internal/modules/notification/domain"
	"gatebeam/internal/platform/egress"
	"net"
	"net/mail"
	"net/netip"
	mailsmtp "net/smtp"
	"strings"
	"time"
)

// Sender resolves the channel host once and connects only when no answer is an
// address that egress.Denied refuses for Protected; it then dials those
// answers. TLS verification and AUTH use the channel host as the server name.
// The zero value applies the rule with no Protected networks.
type Sender struct {
	Roots     *x509.CertPool
	Protected []netip.Prefix
	// Resolver and Dialer, when not nil, replace the system resolver and TCP
	// dialer.
	Resolver Resolver
	Dialer   Dialer
}

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// connect resolves host, where a literal address is its only answer, refuses
// the whole answer set when egress.Denied refuses any answer, and dials the
// answers in turn. Resolving and connecting share the 5 second dial budget.
func (s Sender) connect(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	answers := []netip.Addr{}
	if literal, err := netip.ParseAddr(host); err == nil {
		answers = append(answers, literal)
	} else {
		resolver := s.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		if answers, err = resolver.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, err
		}
	}
	if len(answers) == 0 {
		return nil, domain.ErrDelivery
	}
	for _, answer := range answers {
		if egress.Denied(answer, s.Protected) {
			return nil, domain.ErrDelivery
		}
	}
	dialer := s.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	var err error
	for i, answer := range answers {
		// Split what remains of the budget between the answers left, as
		// net.Dialer does for the addresses it dials in turn.
		deadline, _ := ctx.Deadline()
		left := time.Until(deadline)
		part := left / time.Duration(len(answers)-i)
		if part < 2*time.Second {
			part = min(left, 2*time.Second)
		}
		attempt, cancelAttempt := context.WithTimeout(ctx, part)
		var conn net.Conn
		conn, err = dialer.DialContext(attempt, "tcp", netip.AddrPortFrom(answer.Unmap(), port).String())
		cancelAttempt()
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}

func (s Sender) Send(ctx context.Context, c domain.Channel, secret []byte, message string) (err error) {
	// Every protocol/peer error is collapsed before returning to application code.
	defer func() {
		if err != nil {
			err = domain.ErrDelivery
		}
	}()
	if strings.ContainsAny(c.From+c.Recipient+c.Username, "\r\n\x00") || strings.ContainsAny(c.Host, " /:@\r\n") || c.Port < 1 || c.Port > 65535 || len(secret) > 4096 || len(message) > 4096 {
		return domain.ErrDelivery
	}
	from, e := mail.ParseAddress(c.From)
	if e != nil || from.Address != c.From {
		return domain.ErrDelivery
	}
	to, e := mail.ParseAddress(c.Recipient)
	if e != nil || to.Address != c.Recipient {
		return domain.ErrDelivery
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, e := s.connect(ctx, c.Host, uint16(c.Port))
	if e != nil {
		return e
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	rawConnection := conn
	stop := context.AfterFunc(ctx, func() { rawConnection.Close() })
	defer stop()
	policy := &tls.Config{ServerName: c.Host, RootCAs: s.Roots, MinVersion: tls.VersionTLS12}
	if c.TLSMode == "implicit" {
		secured := tls.Client(conn, policy)
		if e = secured.HandshakeContext(ctx); e != nil {
			return e
		}
		conn = secured
	} else if c.TLSMode != "starttls" {
		return domain.ErrDelivery
	}
	client, e := mailsmtp.NewClient(conn, c.Host)
	if e != nil {
		return e
	}
	defer client.Close()
	if c.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return domain.ErrDelivery
		}
		if e = client.StartTLS(policy); e != nil {
			return e
		}
	}
	state, ok := client.TLSConnectionState()
	if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		return domain.ErrDelivery
	}
	if c.Username != "" {
		if e = client.Auth(mailsmtp.PlainAuth("", c.Username, string(secret), c.Host)); e != nil {
			return e
		}
	}
	if e = client.Mail(from.Address); e != nil {
		return e
	}
	if e = client.Rcpt(to.Address); e != nil {
		return e
	}
	writer, e := client.Data()
	if e != nil {
		return e
	}
	_, e = fmt.Fprintf(writer, "From: %s\r\nTo: %s\r\nSubject: Gatebeam notification\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", from.Address, to.Address, message)
	if e != nil {
		writer.Close()
		return e
	}
	if e = writer.Close(); e != nil {
		return e
	}
	// DATA acceptance is success even if the optional QUIT exchange fails.
	_ = client.Quit()
	return nil
}
