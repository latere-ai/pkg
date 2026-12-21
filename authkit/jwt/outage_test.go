// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fetchTime is how long a fetch from an issuerStub takes, answered or not.
const fetchTime = 3 * time.Second

// issuerStub is a JWKS endpoint on a synctest bubble's clock whose answer the
// test decides. A nil body does not answer.
type issuerStub struct {
	body atomic.Pointer[[]byte]
	hits atomic.Int32
}

func (s *issuerStub) serve(body []byte) { s.body.Store(&body) }

func (s *issuerStub) get(string) (*http.Response, error) {
	s.hits.Add(1)
	time.Sleep(fetchTime)
	body := *s.body.Load()
	if body == nil {
		return nil, errors.New("the issuer does not answer")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// waits runs n key lookups for kid at once and returns how long each took and
// the error of the last.
func waits(c *jwksCache, kid string, n int) (took []time.Duration, err error) {
	type result struct {
		took time.Duration
		err  error
	}
	results := make(chan result, n)
	start := time.Now()
	for range n {
		go func() {
			_, err := c.getKeysForKid(kid)
			results <- result{time.Since(start), err}
		}()
	}
	for range n {
		r := <-results
		took, err = append(took, r.took), r.err
	}
	return took, err
}

// TestAnOutageCostsOneCheckTheWait: once the set is past its TTL and the
// issuer does not answer, one check waits for the refresh, the ones beside it
// and the ones soon after it do not, and the refresh is tried again later.
func TestAnOutageCostsOneCheckTheWait(t *testing.T) {
	key := genKey(t)
	kid := rsaKid(&key.PublicKey)
	set := jwksJSON(t, key)
	synctest.Test(t, func(t *testing.T) {
		issuer := &issuerStub{}
		issuer.serve(set)
		c := &jwksCache{url: "stub", ttl: time.Minute, get: issuer.get}
		if _, err := c.getKeys(); err != nil {
			t.Fatal(err)
		}
		issuer.serve(nil)
		time.Sleep(2 * time.Minute)

		took, err := waits(c, kid, 10)
		if err != nil {
			t.Fatalf("a check with its key at hand failed: %v", err)
		}
		waited := 0
		for _, d := range took {
			if d > 0 {
				waited++
			}
		}
		if waited != 1 || took[9] != fetchTime || issuer.hits.Load() != 2 {
			t.Fatalf("%d of 10 checks waited, the longest %v, over %d fetches; want one, for one fetch", waited, took[9], issuer.hits.Load()-1)
		}

		if took, err := waits(c, kid, 10); err != nil || took[9] != 0 || issuer.hits.Load() != 2 {
			t.Fatalf("right after the failure: waited %v, %v, %d fetches", took[9], err, issuer.hits.Load()-1)
		}
		time.Sleep(refreshBackoff)
		issuer.serve(set)
		if took, err := waits(c, kid, 10); err != nil || took[9] != fetchTime || issuer.hits.Load() != 3 {
			t.Fatalf("after the back-off: waited %v, %v, %d fetches", took[9], err, issuer.hits.Load()-1)
		}
	})
}

// TestAMissWaitsForTheFetchThatIsRunning: the first token signed with a new
// key fetches the set, and one that arrives meanwhile is checked against what
// that fetch brings.
func TestAMissWaitsForTheFetchThatIsRunning(t *testing.T) {
	before, after := genKey(t), genKey(t)
	kid := rsaKid(&after.PublicKey)
	first, second := jwksJSON(t, before), jwksJSON(t, before, after)
	synctest.Test(t, func(t *testing.T) {
		issuer := &issuerStub{}
		issuer.serve(first)
		c := &jwksCache{url: "stub", ttl: time.Hour, get: issuer.get}
		if _, err := c.getKeys(); err != nil {
			t.Fatal(err)
		}
		issuer.serve(second)
		found := make(chan int, 5)
		for range cap(found) {
			go func() {
				keys, err := c.getKeysForKid(kid)
				if err != nil {
					t.Error(err)
				}
				found <- len(keys)
			}()
			synctest.Wait()
		}
		for range cap(found) {
			if n := <-found; n != 2 {
				t.Errorf("a check was made against %d keys, want the 2 the fetch brought", n)
			}
		}
		if got := issuer.hits.Load(); got != 2 {
			t.Errorf("%d fetches, want the first and one for the new key", got)
		}
	})
}

// TestAColdSetSharesOneFetch: with nothing cached every check waits, for one
// fetch and not for one each, and the next check tries again.
func TestAColdSetSharesOneFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		issuer := &issuerStub{}
		issuer.serve(nil)
		c := &jwksCache{url: "stub", ttl: time.Minute, get: issuer.get}
		for want := int32(1); want <= 2; want++ {
			took, err := waits(c, "k", 10)
			if err == nil || took[9] != fetchTime || issuer.hits.Load() != want {
				t.Fatalf("waited %v, %v, %d fetches; want %v, an error and %d", took[9], err, issuer.hits.Load(), fetchTime, want)
			}
		}
	})
}

// TestAFetchThatPanicsReleasesTheWaiting: a transport that panics takes down
// its own check and leaves the others with an error, not waiting.
func TestAFetchThatPanicsReleasesTheWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &jwksCache{url: "stub", ttl: time.Minute, get: func(string) (*http.Response, error) {
			time.Sleep(fetchTime)
			panic("the transport broke")
		}}
		go func() {
			defer func() { _ = recover() }()
			_, _ = c.getKeys() // panics
		}()
		synctest.Wait()
		if _, err := c.getKeys(); !errors.Is(err, errFetchAborted) {
			t.Errorf("err = %v, want errFetchAborted", err)
		}
	})
}
