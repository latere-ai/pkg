// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// DefaultRealm is the Proxy-Authenticate realm a Gateway answers 407 with
// when none is configured.
const DefaultRealm = "egress"

// Authenticator maps a CONNECT request's Proxy-Authorization header to a
// principal. The production implementation verifies a per-workload JWT
// against the issuer's JWKS ([TokenAuth]); tests use a static map. Returning
// ok=false yields a 407.
type Authenticator interface {
	Authenticate(proxyAuthorization string) (principal string, ok bool)
}

// StaticAuth is a trivial Authenticator for tests and local runs: it maps a full
// Proxy-Authorization header value to a principal.
type StaticAuth map[string]string

// Authenticate implements Authenticator.
func (s StaticAuth) Authenticate(h string) (string, bool) {
	id, ok := s[strings.TrimSpace(h)]
	return id, ok
}

// Gateway is the TLS-terminating egress substitution proxy. It accepts HTTPS
// CONNECT tunnels from workloads, terminates TLS for hosts that have a bound
// secret (minting a CA-signed leaf per SNI), substitutes placeholders for real
// secrets in the request, and streams the upstream response back untouched.
// Hosts with no bound secret are passthrough tunnels the gateway never decrypts.
type Gateway struct {
	Registry *Registry
	CA       *CA
	Auth     Authenticator
	// UpstreamTLS configures dialing real upstreams. nil uses the system roots;
	// tests point RootCAs at a test upstream's CA.
	UpstreamTLS *tls.Config
	// BlockLoopbackTargets refuses CONNECT to the gateway's own loopback so an
	// authenticated workload cannot tunnel to in-process listeners (e.g. the
	// ingest API) on a path the network policy and any sidecar never see. The
	// production binary sets it; it defaults off so embedders and tests that
	// colocate upstreams on loopback keep working.
	BlockLoopbackTargets bool
	// Dial opens the connection to an upstream, for a passthrough tunnel and
	// for a terminated request alike, so one seam decides where the gateway
	// may connect whichever way a request arrived. nil dials directly; an
	// embedder that keeps workloads off its own network sets [PublicDialer].
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Refused is called once for each terminated request that was not sent
	// because Dial refused the address its host resolved to
	// ([ErrNonPublicDestination]), with the workload's principal and the
	// request as rebuilt toward the upstream. The workload is answered 403
	// either way; nil reports nothing. One tunnel carries many requests, so
	// it may be called many times for one CONNECT.
	Refused func(principal string, req *http.Request)
	// Realm is the Proxy-Authenticate realm on a 407. Empty means DefaultRealm.
	Realm string
	Log   *slog.Logger

	once      sync.Once
	transport *http.Transport
}

func (g *Gateway) log() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.Default()
}

func (g *Gateway) realm() string {
	if g.Realm != "" {
		return g.Realm
	}
	return DefaultRealm
}

// dial opens a connection to an upstream through Dial, or directly.
func (g *Gateway) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if g.Dial != nil {
		return g.Dial(ctx, network, address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (g *Gateway) tr() *http.Transport {
	g.once.Do(func() {
		g.transport = &http.Transport{
			DialContext:         g.dial,
			TLSClientConfig:     g.UpstreamTLS,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        100,
			IdleConnTimeout:     90e9,
			TLSHandshakeTimeout: 10e9,
		}
	})
	return g.transport
}

// ServeHTTP handles the proxy protocol. Only CONNECT is supported (the workload
// is configured with HTTPS_PROXY, so all egress arrives as CONNECT tunnels).
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "egress gateway accepts CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	g.handleConnect(w, r)
}

func (g *Gateway) handleConnect(w http.ResponseWriter, r *http.Request) {
	principal, ok := g.Auth.Authenticate(r.Header.Get("Proxy-Authorization"))
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Bearer realm="`+g.realm()+`"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	host := hostOnly(r.Host)
	// Reject CONNECT to the gateway's own loopback interface. Such a target would
	// dial from inside the gateway's own network namespace, bypassing any
	// sidecar and network policy, and could tunnel straight to the in-process
	// ingest API (a server-side request forgery onto PUT/DELETE /internal/maps).
	if g.BlockLoopbackTargets && isLoopbackTarget(host) {
		http.Error(w, "egress gateway: loopback target not allowed", http.StatusForbidden)
		return
	}
	secrets, _ := g.Registry.Get(principal)
	inspect := secrets.HostHasSecret(host)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Bytes the client pipelined after the CONNECT head (e.g. an eager TLS
	// ClientHello sent before reading the 200) sit in the server's read
	// buffer; feed them into the tunnel ahead of the socket.
	if n := rw.Reader.Buffered(); n > 0 {
		early, err := rw.Peek(n)
		if err != nil {
			return
		}
		client = &prefixedConn{Conn: client, r: io.MultiReader(bytes.NewReader(early), client)}
	}

	// Both tunnel halves run to completion inside this handler, so the
	// request context is still live and scopes the upstream dial and the
	// TLS handshake.
	if inspect {
		g.mitm(r.Context(), client, principal, r.Host)
		return
	}
	g.passthrough(r.Context(), client, r.Host)
}

// prefixedConn reads first from bytes already consumed into the HTTP server's
// buffer, then from the connection itself. Writes, Close, and deadline methods
// pass through to the underlying conn.
type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// passthrough splices the workload connection to the real upstream without
// terminating TLS. The gateway never sees plaintext for these hosts.
func (g *Gateway) passthrough(ctx context.Context, client net.Conn, hostport string) {
	up, err := g.dial(ctx, "tcp", withPort(hostport))
	if err != nil {
		g.log().WarnContext(ctx, "egress passthrough dial", "host", hostport, "err", err)
		return
	}
	// Close both ends as soon as either direction finishes so a FIN from
	// either side tears down the whole tunnel (standard CONNECT semantics).
	// Double Close on a net.Conn is safe.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, client)
		_ = up.Close()
		_ = client.Close()
	}()
	_, _ = io.Copy(client, up)
	_ = up.Close()
	_ = client.Close()
	<-done
}

// mitm terminates the workload's TLS with a CA-signed leaf and offers ALPN so
// the client can pick HTTP/2 or HTTP/1.1. The negotiated protocol chooses the
// serve path; both apply the same substitution + upstream-forward core,
// differing only in framing. hostport is the CONNECT authority (host:port):
// the bare host drives leaf minting and substitution scoping, the full
// host:port drives the upstream dial.
func (g *Gateway) mitm(ctx context.Context, client net.Conn, principal, hostport string) {
	host := hostOnly(hostport)
	tc, err := g.CA.leafFor(host)
	if err != nil {
		g.log().WarnContext(ctx, "egress leaf mint", "host", host, "err", err)
		return
	}
	serverConf := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: tc.Certificate,
			PrivateKey:  tc.PrivateKey,
			Leaf:        tc.Leaf,
		}},
		// Offer h2 so a client that requires HTTP/2 to a credential host still
		// negotiates a protocol the gateway terminates and substitutes over.
		NextProtos: []string{"h2", "http/1.1"},
	}
	tlsClient := tls.Server(client, serverConf)
	if err := tlsClient.HandshakeContext(ctx); err != nil {
		return
	}
	defer func() { _ = tlsClient.Close() }()

	if tlsClient.ConnectionState().NegotiatedProtocol == "h2" {
		g.mitmH2(tlsClient, principal, host, hostport)
		return
	}
	g.mitmH1(tlsClient, principal, host, hostport)
}

// forward substitutes placeholders in req (scoped to host) and round-trips it to
// the real upstream over the shared transport. The HTTP/1.1 loop and each HTTP/2
// stream both call it, so the substitution core is identical across framings.
// The principal's map is read for each request and not once for the tunnel, so
// a secret that is deleted or replaced while a tunnel is open is gone from the
// next request on it.
// A substitution error (a resolver that could not produce a secret) fails the
// request before it leaves, so a placeholder meant to be replaced is never
// sent upstream. A request Dial refused is reported to Refused.
func (g *Gateway) forward(principal, host, hostport string, req *http.Request) (*http.Response, error) {
	if !sameAuthority(req.Host, hostport) {
		g.log().WarnContext(req.Context(), "egress misdirected request", "host", host, "request_host", req.Host)
		return nil, errMisdirected
	}
	req.URL.Scheme = "https"
	req.URL.Host = hostport
	req.RequestURI = ""
	m, _ := g.Registry.Get(principal)
	if _, err := SubstituteHTTPRequestContext(req.Context(), host, req, m); err != nil {
		g.log().WarnContext(req.Context(), "egress substitute", "host", host, "err", err)
		return nil, err
	}
	resp, err := g.tr().RoundTrip(req)
	if errors.Is(err, ErrNonPublicDestination) && g.Refused != nil {
		g.Refused(principal, req)
	}
	return resp, err
}

// mitmH1 serves the workload's HTTP/1.1 requests, looping for keep-alive. Each
// request is substituted and forwarded; the response streams back byte-for-byte
// (SSE-safe: no buffering).
func (g *Gateway) mitmH1(tlsClient *tls.Conn, principal, host, hostport string) {
	conn := &headLimiter{r: tlsClient}
	br := bufio.NewReader(conn)
	for {
		conn.startHead()
		req, err := http.ReadRequest(br)
		if errors.Is(err, errHeadTooLarge) {
			refuseHead(tlsClient)
			return
		}
		if err != nil {
			return // EOF or client closed
		}
		conn.endHead()
		body := trackBody(req)
		resp, err := g.forward(principal, host, hostport, req)
		if errors.Is(err, errMisdirected) {
			writeMisdirected(tlsClient)
			return
		}
		if errors.Is(err, ErrNonPublicDestination) {
			writeRefused(tlsClient)
			return
		}
		if err != nil {
			writeGatewayError(tlsClient)
			return
		}
		// The shared transport may have reached the upstream over HTTP/2,
		// and the response names the version it came in. The workload
		// spoke HTTP/1.1 on this connection, and a strict client refuses
		// a status line that names another version, so it is written as
		// HTTP/1.1.
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
		// A body of no known length, such as the event stream a model
		// sends over HTTP/2, is chunked. Written as it came, it would end
		// only when the connection closed, while this loop waits on the
		// connection for the workload's next request.
		if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && req.Method != http.MethodHead && bodyAllowed(resp.StatusCode) {
			resp.TransferEncoding = []string{"chunked"}
		}
		// A workload that waits to be told to send its body does not send
		// it after a final answer, and whether it had begun is not known
		// here, so nothing after this answer can be read as a request.
		if req.Header.Get("Expect") != "" {
			resp.Close = true
		}
		werr := resp.Write(tlsClient)
		_ = resp.Body.Close()
		if werr != nil || !body.finish(earlyAnswerDrain) || req.Close || resp.Close {
			return
		}
	}
}

// maxHeadBytes bounds a request's line and headers on an HTTP/1.1 connection,
// which http.ReadRequest leaves to its caller. It is the bound an http.Server
// has, and the one the HTTP/2 side holds.
const maxHeadBytes = http.DefaultMaxHeaderBytes

// errHeadTooLarge is a request head above maxHeadBytes.
var errHeadTooLarge = errors.New("egress: the request head is too large")

// headLimiter reads a connection and refuses to read more than maxHeadBytes
// of it for one request head. A body it reads without a bound. A head starts
// only after the body before it, so the two never read at once.
type headLimiter struct {
	r      io.Reader
	inHead bool
	left   int
}

func (l *headLimiter) startHead() { l.inHead, l.left = true, maxHeadBytes }
func (l *headLimiter) endHead()   { l.inHead = false }

func (l *headLimiter) Read(p []byte) (int, error) {
	if !l.inHead {
		return l.r.Read(p)
	}
	if l.left == 0 {
		return 0, errHeadTooLarge
	}
	n, err := l.r.Read(p[:min(len(p), l.left)])
	l.left -= n
	return n, err
}

// refuseHead answers a request whose head is above maxHeadBytes. It then ends
// its own side and reads on for a moment, so that a workload still sending the
// rest gets the answer and not a reset.
func refuseHead(c *tls.Conn) {
	_, _ = io.WriteString(c, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	if c.CloseWrite() == nil && c.SetReadDeadline(time.Now().Add(500*time.Millisecond)) == nil {
		_, _ = io.Copy(io.Discard, c)
	}
}

// earlyAnswerDrain is how long the rest of a request's body is read and
// thrown away once the upstream has answered without it. Closing at once
// would reset the connection under a workload that is still sending, which
// can lose it the answer.
const earlyAnswerDrain = 5 * time.Second

// requestBody is a request's body on a connection that carries more requests.
// A transport may read and close the body after it has returned the response,
// so the connection is at the next request only once Close has returned.
type requestBody struct {
	io.ReadCloser
	once sync.Once
	err  error
}

// trackBody puts a requestBody in the place of req's body and returns it, or
// nil for a request without a body.
func trackBody(req *http.Request) *requestBody {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	b := &requestBody{ReadCloser: req.Body}
	req.Body = b
	return b
}

// Close reads the body to its end, as closing the body of http.ReadRequest
// does, and reports why it could not. Every caller waits for the first one and
// gets its answer.
func (b *requestBody) Close() error {
	b.once.Do(func() { b.err = b.ReadCloser.Close() })
	return b.err
}

// finish closes the body and reports whether that left the connection at the
// start of the next request within d. After a false the caller closes the
// connection, which ends a read that is still waiting on it.
func (b *requestBody) finish(d time.Duration) bool {
	if b == nil {
		return true
	}
	closed := make(chan error, 1)
	go func() { closed <- b.Close() }()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case err := <-closed:
		return err == nil
	case <-t.C:
		return false
	}
}

// mitmH2 serves the workload's HTTP/2 connection. Each stream is delivered as a
// decoded *http.Request to the handler, which applies the same substitution core
// as mitmH1 and copies the upstream response (status, headers, streamed body,
// trailers) back. http2.Server multiplexes streams over the one connection and
// runs the handler per stream, so forwarding state never crosses streams.
func (g *Gateway) mitmH2(tlsClient *tls.Conn, principal, host, hostport string) {
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		resp, err := g.forward(principal, host, hostport, req)
		if errors.Is(err, errMisdirected) {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if errors.Is(err, ErrNonPublicDestination) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		copyUpstreamResponse(w, resp)
	})
	(&http2.Server{}).ServeConn(tlsClient, &http2.ServeConnOpts{Handler: h}) //nolint:staticcheck // the replacement, http.Server.Serve, takes a listener; this serves one connection whose TLS handshake is already done
}

// hopByHopHeaders are connection-scoped and must not be relayed from an upstream
// response onto an HTTP/2 stream, whose framing manages them itself.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Connection",
	"Transfer-Encoding",
	"Upgrade",
}

// copyUpstreamResponse writes an upstream response to an HTTP/2 stream: it
// forwards end-to-end headers, streams the body with a flush per chunk (SSE-safe),
// and relays trailers (where gRPC-over-h2 status rides). A body the upstream
// broke off resets the stream, so the workload does not take the part it has
// for the whole.
func copyUpstreamResponse(w http.ResponseWriter, resp *http.Response) {
	if len(resp.Trailer) > 0 {
		w.Header().Set("Trailer", strings.Join(slices.Collect(maps.Keys(resp.Trailer)), ", "))
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	for _, h := range hopByHopHeaders {
		w.Header().Del(h)
	}
	w.WriteHeader(resp.StatusCode)

	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			panic(http.ErrAbortHandler)
		}
	}
	for k, vals := range resp.Trailer {
		for _, v := range vals {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
}

func writeGatewayError(w io.Writer) {
	_, _ = io.WriteString(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// errMisdirected is a request inside a terminated tunnel whose Host names
// another authority than the tunnel's. The request would be dialed to the
// tunnel's host with that host's credentials swapped in, and a front that
// routes by Host would hand them to the other one, so it is refused.
var errMisdirected = errors.New("egress: the request names another host than its tunnel")

// bodyAllowed reports whether a response with this status carries a body:
// none does when informational, 204 or 304.
func bodyAllowed(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

// writeRefused answers a request whose host resolved to an address Dial does
// not connect to: the gateway refused it, so it is a 403 and not an upstream
// that failed.
func writeRefused(w io.Writer) {
	_, _ = io.WriteString(w, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func writeMisdirected(w io.Writer) {
	_, _ = io.WriteString(w, "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// sameAuthority reports whether a request's Host names the tunnel's authority:
// the same host, compared without case, and the same port, 443 when either
// leaves it out. An empty Host is the tunnel's, since the request is then sent
// with the tunnel's authority.
func sameAuthority(requestHost, tunnel string) bool {
	if requestHost == "" {
		return true
	}
	rh, rp := splitAuthority(requestHost)
	th, tp := splitAuthority(tunnel)
	return strings.EqualFold(rh, th) && rp == tp
}

// splitAuthority splits host:port, defaulting the port to 443 and removing the
// brackets of a bare IPv6 literal.
func splitAuthority(authority string) (host, port string) {
	if h, p, err := net.SplitHostPort(authority); err == nil {
		return h, p
	}
	return strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]"), "443"
}

// isLoopbackTarget reports whether host names the local loopback (an IP in
// 127.0.0.0/8 or ::1, the unspecified address, or the literal "localhost"). Such
// a CONNECT target would reach the gateway's own listeners on a path the
// network policy and any sidecar cannot see.
func isLoopbackTarget(host string) bool {
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// hostOnly strips a :port from a host[:port] value.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// withPort ensures a host has a port, defaulting to 443.
func withPort(hostport string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, "443")
}
