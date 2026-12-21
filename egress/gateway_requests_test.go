// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// gatewayFor starts an upstream serving h, over HTTP/2 when h2 says so, and a
// gateway in front of it that holds one secret for the principal p-1.
func gatewayFor(t *testing.T, h http.Handler, h2 bool) (*upstream, *CA, *Registry, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u := &upstream{server: srv}
	ca, _, _, err := GenerateCA("")
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	reg.Set("p-1", []Entry{secretEntry(t, u, "sk-first")})
	return u, ca, reg, newGateway(t, reg, ca, u, staticAuth{"Bearer allow": "p-1"})
}

func secretEntry(t *testing.T, u *upstream, secret string) Entry {
	t.Helper()
	return Entry{Placeholder: []byte("cph_placeholder"), Secret: []byte(secret), AllowedHosts: []string{u.hostIP(t)}}
}

// eachProtocol runs f with a client that speaks HTTP/1.1 to the gateway and
// with one that speaks HTTP/2.
func eachProtocol(t *testing.T, f func(t *testing.T, h2 bool)) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) { f(t, h2) })
	}
}

func clientFor(t *testing.T, h2 bool, u *upstream, ca *CA, proxy *httptest.Server) *http.Client {
	t.Helper()
	if h2 {
		return h2ClientThrough(t, proxy.URL, "Bearer allow", bothRoots(ca, u))
	}
	return clientThrough(t, proxy.URL, "Bearer allow", bothRoots(ca, u))
}

// TestGateway_OpenTunnelFollowsTheSecret: a tunnel stays open over many
// requests, and each of them carries the secret as it is then.
func TestGateway_OpenTunnelFollowsTheSecret(t *testing.T) {
	eachProtocol(t, func(t *testing.T, h2 bool) {
		u, ca, reg, proxy := gatewayFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("Authorization"))
		}), h2)
		client := clientFor(t, h2, u, ca, proxy)
		sent := func() string { return doGet(t, client, u.server.URL+"/", "Bearer cph_placeholder") }
		if got := sent(); got != "Bearer sk-first" {
			t.Fatalf("the first request carried %q", got)
		}
		reg.Set("p-1", []Entry{secretEntry(t, u, "sk-second")})
		if got := sent(); got != "Bearer sk-second" {
			t.Errorf("after the rotation the request carried %q", got)
		}
		reg.Delete("p-1")
		if got := sent(); got != "Bearer cph_placeholder" {
			t.Errorf("after the delete the request carried %q", got)
		}
	})
}

// rawTunnel opens a tunnel to u and returns the TLS connection inside it,
// which speaks HTTP/1.1, for a test that writes the requests itself.
func rawTunnel(t *testing.T, u *upstream, ca *CA, proxy *httptest.Server) *tls.Conn {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer allow\r\n\r\n", u.host(), u.host()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	tc := tls.Client(c, &tls.Config{RootCAs: bothRoots(ca, u), ServerName: u.hostIP(t), NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := tc.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return tc
}

// TestGateway_AnswerBeforeTheBodyKeepsTheConnectionInStep: an upstream may
// refuse an upload without reading it. The workload gets that answer and,
// after the body it still sends, the answer to its next request.
func TestGateway_AnswerBeforeTheBodyKeepsTheConnectionInStep(t *testing.T) {
	for range 5 {
		u, ca, _, proxy := gatewayFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/upload" {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			_, _ = io.WriteString(w, "the next answer")
		}), true)
		tc := rawTunnel(t, u, ca, proxy)
		body := strings.Repeat("x", 4<<20)
		go func() {
			_, _ = fmt.Fprintf(tc, "POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", u.host(), len(body), body)
			_, _ = fmt.Fprintf(tc, "GET /next HTTP/1.1\r\nHost: %s\r\n\r\n", u.host())
		}()
		br := bufio.NewReader(tc)
		for i, want := range []struct {
			status int
			body   string
		}{{http.StatusRequestEntityTooLarge, ""}, {http.StatusOK, "the next answer"}} {
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("answer %d: %v", i+1, err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != want.status || string(got) != want.body {
				t.Fatalf("answer %d = %d %q %v, want %d %q", i+1, resp.StatusCode, got, err, want.status, want.body)
			}
		}
	}
}

// TestGateway_AnswerInPlaceOfAnExpectedBodyClosesTheConnection: a workload
// that asked before sending its body does not send it after a final answer, so
// the connection says it is over and closes.
func TestGateway_AnswerInPlaceOfAnExpectedBodyClosesTheConnection(t *testing.T) {
	u, ca, _, proxy := gatewayFor(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}), true)
	tc := rawTunnel(t, u, ca, proxy)
	if _, err := fmt.Fprintf(tc, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n", u.host()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("answer = %v %v, want 401 and Connection: close", resp, err)
	}
}

// TestGateway_H1RequestHeadIsBounded: a head has a bound, a body does not count
// toward it, and each request on the connection has its own.
func TestGateway_H1RequestHeadIsBounded(t *testing.T) {
	u, ca, _, proxy := gatewayFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprint(w, n, err)
	}), false)
	tc := rawTunnel(t, u, ca, proxy)
	br := bufio.NewReader(tc)
	head := "X-A: " + strings.Repeat("a", maxHeadBytes*3/4) + "\r\n"
	body := strings.Repeat("x", 3*maxHeadBytes)
	for i := range 3 {
		if _, err := fmt.Fprintf(tc, "POST / HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %d\r\n\r\n%s", u.host(), head, len(body), body); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		if want := fmt.Sprint(len(body), nil); err != nil || string(got) != want {
			t.Fatalf("request %d: %d %q %v, want %q", i+1, resp.StatusCode, got, err, want)
		}
	}
	go func() { // a head that has not ended, which only the gateway can answer
		_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nX-A: %s", u.host(), strings.Repeat("a", 2*maxHeadBytes))
	}()
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("a head above the bound = %v %v, want 431", resp, err)
	}
}

// TestGateway_BrokenOffResponseIsNotComplete: the workload can tell half an
// answer from a whole one, whichever protocol it speaks.
func TestGateway_BrokenOffResponseIsNotComplete(t *testing.T) {
	eachProtocol(t, func(t *testing.T, h2 bool) {
		u, ca, _, proxy := gatewayFor(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "the first half")
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}), false)
		resp, err := clientFor(t, h2, u, ca, proxy).Get(u.server.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if got, err := io.ReadAll(resp.Body); err == nil {
			t.Fatalf("read %q as a whole answer", got)
		}
	})
}

// stubBody is a body whose end the test decides.
type stubBody struct {
	io.Reader
	close func() error
}

func (b stubBody) Close() error { return b.close() }

func TestRequestBodyFinish(t *testing.T) {
	var none *requestBody
	if !none.finish(0) {
		t.Error("a request without a body leaves nothing to read")
	}
	release := make(chan struct{})
	defer close(release)
	never := &requestBody{ReadCloser: stubBody{close: func() error { <-release; return nil }}}
	if never.finish(time.Millisecond) {
		t.Error("a body that never ended was taken for one that did")
	}
	broken := &requestBody{ReadCloser: stubBody{close: func() error { return io.ErrUnexpectedEOF }}}
	if broken.finish(time.Minute) {
		t.Error("a body that broke off was taken for one that ended")
	}
	if err := broken.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a second Close = %v, want the first one's answer", err)
	}
}
