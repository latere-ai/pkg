// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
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
	return u, ca, reg, newGateway(t, reg, ca, u, StaticAuth{"Bearer allow": "p-1"})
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
