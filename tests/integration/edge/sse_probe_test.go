package edge_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sseFirstEvent times the first event of one SSE response as two spans, each
// read on one clock.
type sseFirstEvent struct {
	// client is the probe's span, on this process's monotonic clock, from its
	// TLS connection being ready to reading the event.
	client time.Duration
	// backend is the span in nanoseconds that the event's id: line carries.
	// The fixture backend writes there its span, on its own monotonic clock,
	// from accepting the connection to writing the event.
	backend time.Duration
}

// latency is the client span minus the backend span. When the backend's
// connection carries only this request, the latency is the time from the
// client's connection being ready to the backend accepting its connection,
// plus the time from the backend writing the event to the client reading it.
func (event sseFirstEvent) latency() time.Duration { return event.client - event.backend }

func (event sseFirstEvent) String() string {
	return fmt.Sprintf("latency=%s: the client's connection-ready-to-first-event span %s minus the backend's accept-to-first-event span %s", event.latency(), event.client, event.backend)
}

// probeSSE sends a GET request for url through client and times the first
// event of the response. It returns an error when the request fails, the
// response is not a 200 event stream, its first line is not an id: line whose
// value strconv.ParseInt reads as a base-10 int64, the next line is not
// "data: first", or the latency is negative.
func probeSSE(client *http.Client, url string) (sseFirstEvent, error) {
	var ready time.Time
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { ready = time.Now() }}
	request, e := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, url, nil)
	if e != nil {
		return sseFirstEvent{}, e
	}
	response, e := client.Do(request)
	if e != nil {
		return sseFirstEvent{}, e
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		return sseFirstEvent{}, fmt.Errorf("SSE response contract %d %v", response.StatusCode, response.Header)
	}
	stream := bufio.NewReader(response.Body)
	idLine, e := stream.ReadString('\n')
	if e != nil || !strings.HasPrefix(idLine, "id: ") {
		return sseFirstEvent{}, fmt.Errorf("SSE id line %q %v", idLine, e)
	}
	id := strings.TrimSpace(strings.TrimPrefix(idLine, "id: "))
	backend, e := strconv.ParseInt(id, 10, 64)
	if e != nil {
		return sseFirstEvent{}, fmt.Errorf("SSE id %q is not the backend's accept-to-first-event span in nanoseconds: %v", id, e)
	}
	line, e := stream.ReadString('\n')
	event := sseFirstEvent{client: time.Since(ready), backend: time.Duration(backend)}
	if e != nil || line != "data: first\n" {
		return event, fmt.Errorf("SSE first event %q %v", line, e)
	}
	if event.latency() < 0 {
		return event, fmt.Errorf("SSE first event has a negative %s", event)
	}
	return event, nil
}

// newFirstEventServer returns an unstarted server whose every response, after
// hold, is an event stream that opens with the lines "id: <id>" and
// "data: first".
func newFirstEventServer(t *testing.T, hold time.Duration, id string) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(hold)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "id: %s\ndata: first\n\n", id)
	}))
	t.Cleanup(server.Close)
	return server
}

// The probe's latency is the client's span from its TLS connection being
// ready to reading the first event, minus the span in nanoseconds that the
// event's id: line carries. The client span leaves out the client's TLS
// handshake and covers the server's hold before it responds.
func TestSSEProbeLatencyIsTheClientSpanAfterTheHandshakeMinusTheIDSpan(t *testing.T) {
	const handshake, hold, idSpan = 100 * time.Millisecond, 200 * time.Millisecond, 150 * time.Millisecond
	server := newFirstEventServer(t, hold, strconv.FormatInt(int64(idSpan), 10))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		time.Sleep(handshake)
		return nil, nil
	}}
	server.StartTLS()
	started := time.Now()
	event, e := probeSSE(server.Client(), server.URL)
	call := time.Since(started)
	if e != nil {
		t.Fatal(e)
	}
	if low, high := hold-idSpan, call-handshake-idSpan; event.backend != idSpan || event.latency() < low || event.latency() > high {
		t.Fatalf("probe %s in a call of %s, want backend span %s and latency from %s to %s", event, call, idSpan, low, high)
	}
}

// The probe fails on an id: value that is not a whole number, and its error
// quotes the value and names what it should be.
func TestSSEProbeRejectsANonNumericID(t *testing.T) {
	server := newFirstEventServer(t, 0, "reused-connection")
	server.StartTLS()
	_, e := probeSSE(server.Client(), server.URL)
	if e == nil || !strings.Contains(e.Error(), `"reused-connection"`) || !strings.Contains(e.Error(), "accept-to-first-event span") {
		t.Fatalf("probe error %v, want one that quotes \"reused-connection\" and names the backend's accept-to-first-event span", e)
	}
}

// The probe fails when the id: span exceeds the client's span, and its error
// names the negative latency.
func TestSSEProbeRejectsANegativeLatency(t *testing.T) {
	server := newFirstEventServer(t, 0, strconv.FormatInt(int64(time.Hour), 10))
	server.StartTLS()
	if event, e := probeSSE(server.Client(), server.URL); e == nil || !strings.Contains(e.Error(), "latency=-") {
		t.Fatalf("probe of %s returned error %v, want one that names the negative latency", event, e)
	}
}
