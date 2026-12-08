// Command backend is an exclusively owned test fixture, never production input.
package main

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

func main() {
	root := os.Args[1]
	if len(os.Args) > 2 && os.Args[2] == "revocation" {
		runRevocation(root)
		return
	}
	for i, port := range []string{"9443", "9444"} {
		name := []string{"a", "b"}[i]
		server := newServer(":"+port, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, e := tls.LoadX509KeyPair(root+"/"+name+".pem", root+"/"+name+".key")
			return &pair, e
		})
		go func() {
			if e := server.ListenAndServeTLS("", ""); e != nil {
				panic(e)
			}
		}()
	}
	select {}
}

// connection records when the server accepted a connection, and whether a
// request on it has called firstRequest.
type connection struct {
	accepted time.Time
	served   atomic.Bool
}

// connectionKey is the context key of a request's *connection.
type connectionKey struct{}

// firstRequest returns the time the server accepted r's connection, and
// whether r is the first request on that connection to call it.
func firstRequest(r *http.Request) (time.Time, bool) {
	c := r.Context().Value(connectionKey{}).(*connection)
	return c.accepted, c.served.CompareAndSwap(false, true)
}

// newServer returns the fixture's HTTPS server for addr, which presents the
// certificate that getCertificate returns.
func newServer(addr string, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *http.Server {
	return &http.Server{TLSConfig: &tls.Config{GetCertificate: getCertificate}, Addr: addr, Handler: http.HandlerFunc(handle), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		// ConnContext runs after Accept and before the TLS handshake.
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, &connection{accepted: time.Now()})
		}}
}

func handle(w http.ResponseWriter, r *http.Request) {
	// Every request, whatever its path, marks its connection as served.
	accepted, first := firstRequest(r)
	if r.URL.Path == "/ws" && r.Header.Get("Upgrade") == "websocket" {
		conn, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		rw.Flush()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		frame := make([]byte, 8)
		if _, e := io.ReadFull(rw, frame); e == nil {
			rw.Write([]byte{0x81, 2, frame[6] ^ frame[2], frame[7] ^ frame[3]})
			rw.Flush()
		}
		return
	}
	if r.URL.Path == "/sse" || r.URL.Path == "/sse-buffered" {
		w.Header().Set("Content-Type", "text/event-stream")
		// The standard SSE id carries, in nanoseconds, this fixture's span on its
		// monotonic clock from accepting the connection to writing this first
		// event, the connection's TLS handshake included. probeSSE in
		// tests/integration/edge subtracts it from a span it reads on its own
		// clock, so the latency it reports does not depend on the offset between
		// the two clocks. Only the first request on a connection gets the span:
		// probeSSE relies on nginx opening one upstream connection per request,
		// as it does while the upstream blocks that the nginx compiler writes
		// have no keepalive. A later request on a connection gets the id
		// reused-connection, which is not a number, and probeSSE returns an
		// error for it.
		id := "reused-connection"
		if first {
			id = strconv.FormatInt(time.Since(accepted).Nanoseconds(), 10)
		}
		fmt.Fprintf(w, "id: %s\ndata: first\n\n", id)
		if r.URL.Path == "/sse-buffered" {
			// Negative control: even headers are withheld until Flush. A
			// probe timed only after client.Get would falsely accept this.
			time.Sleep(400 * time.Millisecond)
		}
		w.(http.Flusher).Flush()
		time.Sleep(400 * time.Millisecond)
		fmt.Fprint(w, "data: second\n\n")
		return
	}
	if r.URL.Path == "/ordinary429" {
		w.WriteHeader(429)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	sni := ""
	if r.TLS != nil {
		sni = r.TLS.ServerName
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"sni": sni, "host": r.Host, "uri": r.RequestURI, "method": r.Method, "body": string(body), "xff": r.Header.Get("X-Forwarded-For"), "cf": r.Header.Get("CF-Connecting-IP"), "forwarded": r.Header.Get("Forwarded")})
}
