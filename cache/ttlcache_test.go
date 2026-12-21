// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"sync"
	"testing"
	"time"
)

// TestTTLCache_SetGet verifies basic set-then-get round-trip returns the stored value.
func TestTTLCache_SetGet(t *testing.T) {
	c := New[string, int](time.Minute)
	c.Set("a", 1)
	v, ok := c.Get("a")
	if !ok || v != 1 {
		t.Fatalf("Get(a) = (%d, %v), want (1, true)", v, ok)
	}
}

// TestTTLCache_Miss verifies that Get returns false for a key that was never set.
func TestTTLCache_Miss(t *testing.T) {
	c := New[string, int](time.Minute)
	_, ok := c.Get("missing")
	if ok {
		t.Fatal("expected miss for nonexistent key")
	}
}

// TestTTLCache_Expiry verifies that entries become inaccessible after their TTL expires,
// using an injectable clock to advance time deterministically.
func TestTTLCache_Expiry(t *testing.T) {
	now := time.Now()
	c := New[string, int](10*time.Millisecond, WithClock[string, int](func() time.Time { return now }))

	c.Set("k", 42)
	if v, ok := c.Get("k"); !ok || v != 42 {
		t.Fatalf("expected hit before expiry, got (%d, %v)", v, ok)
	}

	now = now.Add(20 * time.Millisecond)
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected miss after expiry")
	}
}

// TestTTLCache_SetPermanent verifies that permanent entries survive past the TTL.
func TestTTLCache_SetPermanent(t *testing.T) {
	now := time.Now()
	c := New[string, int](10*time.Millisecond, WithClock[string, int](func() time.Time { return now }))

	c.SetPermanent("p", 99)

	// Advance time way past TTL.
	now = now.Add(time.Hour)

	v, ok := c.Get("p")
	if !ok || v != 99 {
		t.Fatalf("permanent entry should not expire, got (%d, %v)", v, ok)
	}
}

// TestTTLCache_MaxSize_EvictsLRU verifies that exceeding MaxSize evicts
// the least recently used permanent entry.
func TestTTLCache_MaxSize_EvictsLRU(t *testing.T) {
	c := New[string, int](time.Minute, WithMaxSize[string, int](2))

	c.SetPermanent("a", 1)
	c.SetPermanent("b", 2)
	c.SetPermanent("c", 3) // should evict "a"

	if _, ok := c.Get("a"); ok {
		t.Fatal("expected 'a' to be evicted")
	}
	if v, ok := c.Get("b"); !ok || v != 2 {
		t.Fatalf("expected 'b' to survive, got (%d, %v)", v, ok)
	}
	if v, ok := c.Get("c"); !ok || v != 3 {
		t.Fatalf("expected 'c' to exist, got (%d, %v)", v, ok)
	}
}

// TestTTLCache_MaxSize_GetPromotes verifies that accessing a permanent entry
// promotes it to most-recently-used, preventing eviction.
func TestTTLCache_MaxSize_GetPromotes(t *testing.T) {
	c := New[string, int](time.Minute, WithMaxSize[string, int](3))

	c.SetPermanent("a", 1)
	c.SetPermanent("b", 2)
	c.SetPermanent("c", 3)

	// Access "a" to promote it — now "b" is LRU.
	if _, ok := c.Get("a"); !ok {
		t.Fatal("expected hit for 'a'")
	}

	// Insert "d" — should evict "b" (LRU), not "a" (recently accessed).
	c.SetPermanent("d", 4)

	if _, ok := c.Get("a"); !ok {
		t.Fatal("expected 'a' to survive (was promoted by Get), but it was evicted")
	}
	if _, ok := c.Get("b"); ok {
		t.Fatal("expected 'b' to be evicted (LRU), but it survived")
	}
	if _, ok := c.Get("c"); !ok {
		t.Fatal("expected 'c' to survive")
	}
	if _, ok := c.Get("d"); !ok {
		t.Fatal("expected 'd' to survive")
	}
}

// TestTTLCache_MaxSize_UpdateDoesNotEvict verifies that updating an existing
// permanent entry does not count as a new insertion for eviction purposes.
func TestTTLCache_MaxSize_UpdateDoesNotEvict(t *testing.T) {
	c := New[string, int](time.Minute, WithMaxSize[string, int](2))

	c.SetPermanent("a", 1)
	c.SetPermanent("b", 2)
	c.SetPermanent("a", 10) // update, not a new entry

	if v, ok := c.Get("a"); !ok || v != 10 {
		t.Fatalf("expected updated 'a'=10, got (%d, %v)", v, ok)
	}
	if _, ok := c.Get("b"); !ok {
		t.Fatal("expected 'b' to survive update of 'a'")
	}
}

// TestTTLCache_SetOverPermanentKeepsOneSlot verifies that overwriting a
// permanent key with Set keeps a single LRU slot for the key rather than
// orphaning the old element, so the cap counts each key once. The Set also
// promotes the key, so the next eviction takes the older permanent entry.
func TestTTLCache_SetOverPermanentKeepsOneSlot(t *testing.T) {
	c := New[string, int](time.Minute, WithMaxSize[string, int](2))

	c.SetPermanent("a", 1)
	c.SetPermanent("b", 2)
	c.Set("a", 11) // a becomes volatile and most recently used
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}
	c.SetPermanent("c", 3) // over the cap: b is now the least recently used

	if v, ok := c.Get("a"); !ok || v != 11 {
		t.Fatalf("expected volatile 'a'=11 to survive, got (%d, %v)", v, ok)
	}
	if _, ok := c.Get("b"); ok {
		t.Fatal("expected 'b' to be evicted as least recently used")
	}
	if v, ok := c.Get("c"); !ok || v != 3 {
		t.Fatalf("expected permanent 'c' to exist, got (%d, %v)", v, ok)
	}
}

// TestTTLCache_MaxSize_BoundsTTLEntries verifies that the cap applies to TTL
// entries, not only permanent ones. Before this, a cache keyed by
// caller-supplied values grew without bound until each key expired and was
// read again or swept, which is the shape of a memory leak per distinct
// caller.
func TestTTLCache_MaxSize_BoundsTTLEntries(t *testing.T) {
	c := New[int, int](time.Minute, WithMaxSize[int, int](100))
	for i := range 1000 {
		c.Set(i, i)
	}
	if c.Len() != 100 {
		t.Fatalf("Len = %d, want 100", c.Len())
	}
	if _, ok := c.Get(0); ok {
		t.Fatal("the oldest entry should have been evicted")
	}
	if v, ok := c.Get(999); !ok || v != 999 {
		t.Fatalf("newest entry = (%d, %v), want (999, true)", v, ok)
	}
}

// TestTTLCache_GetExpiredReleasesLRUSlot verifies that a Get that evicts an
// expired entry also drops its LRU element, so the cap is not consumed by
// keys that are no longer in the map.
func TestTTLCache_GetExpiredReleasesLRUSlot(t *testing.T) {
	now := time.Unix(0, 0)
	c := New[string, int](time.Minute, WithMaxSize[string, int](2), WithClock[string, int](func() time.Time { return now }))
	c.Set("a", 1)
	now = now.Add(2 * time.Minute)
	if _, ok := c.Get("a"); ok {
		t.Fatal("expired entry served")
	}
	c.SetPermanent("b", 2)
	c.SetPermanent("c", 3)
	if _, ok := c.Get("b"); !ok {
		t.Fatal("'b' evicted although the cache held only two live entries")
	}
}

// TestTTLCache_SetPermanentSweepsExpiredBeforeEviction verifies that a
// permanent insert does not let an expired TTL entry consume the size cap and
// evict a live key instead.
func TestTTLCache_SetPermanentSweepsExpiredBeforeEviction(t *testing.T) {
	now := time.Unix(0, 0)
	c := New[string, int](time.Minute, WithMaxSize[string, int](2), WithClock[string, int](func() time.Time { return now }))

	c.SetPermanent("live", 1)
	c.Set("expired", 2) // most recently used, so "live" is the LRU
	now = now.Add(2 * time.Minute)

	c.SetPermanent("new", 3)

	if _, ok := c.Get("live"); !ok {
		t.Fatal("'live' was evicted even though only one non-expired entry remained")
	}
	if _, ok := c.Get("expired"); ok {
		t.Fatal("expired TTL entry survived a later permanent insert")
	}
	if v, ok := c.Get("new"); !ok || v != 3 {
		t.Fatalf("Get(new) = (%d, %v), want (3, true)", v, ok)
	}
}

// TestTTLCache_InsertAtTheCapLooksAtAFewEntries checks that an insert into a
// full cache does not go through all of it for an expired entry. The scan
// starts anywhere in the map, so it can come upon the one expired entry of
// 4096: three caches in a row is one run in ten million.
func TestTTLCache_InsertAtTheCapLooksAtAFewEntries(t *testing.T) {
	const size = 4096
	for range 3 {
		now := time.Unix(0, 0)
		c := New[int, int](time.Minute, WithMaxSize[int, int](size), WithClock[int, int](func() time.Time { return now }))
		c.SetPermanent(0, 0) // the least recently used
		c.Set(1, 1)
		now = now.Add(2 * time.Minute)
		for i := 2; i < size; i++ {
			c.SetPermanent(i, i)
		}
		c.SetPermanent(size, size)
		if c.Len() != size {
			t.Fatalf("Len = %d, want %d", c.Len(), size)
		}
		if _, ok := c.Get(0); !ok {
			return // evicted, the expired entry was not looked for further
		}
	}
	t.Fatal("every insert at the cap found the one expired entry")
}

// TestTTLCache_Invalidate verifies that Invalidate removes a TTL-based entry.
func TestTTLCache_Invalidate(t *testing.T) {
	c := New[string, int](time.Minute)

	c.Set("k", 1)
	c.Invalidate("k")
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected miss after invalidate")
	}
}

// TestTTLCache_Invalidate_Permanent verifies that Invalidate removes a permanent
// entry and also drops its element from the LRU list, so subsequent
// insertions up to MaxSize do not trigger spurious evictions.
func TestTTLCache_Invalidate_Permanent(t *testing.T) {
	c := New[string, int](time.Minute, WithMaxSize[string, int](10))

	c.SetPermanent("p", 1)
	c.Invalidate("p")
	if _, ok := c.Get("p"); ok {
		t.Fatal("expected miss after invalidating permanent entry")
	}

	// Verify permanent key was removed from tracking.
	// Adding maxSize entries should not evict anything spuriously.
	for i := range 10 {
		c.SetPermanent(string(rune('A'+i)), i)
	}
	// All should exist.
	for i := range 10 {
		if _, ok := c.Get(string(rune('A' + i))); !ok {
			t.Fatalf("expected key %c to exist", 'A'+i)
		}
	}
}

// TestTTLCache_SweepReclaimsExpiredOnSet verifies that expired non-permanent
// entries that are never re-accessed via Get are eventually reclaimed by the
// amortized sweep-on-Set path, so the map does not grow without bound. Without
// the sweep, each distinct key leaves a permanently retained map slot.
func TestTTLCache_SweepReclaimsExpiredOnSet(t *testing.T) {
	now := time.Now()
	c := New[int, int](time.Second, WithClock[int, int](func() time.Time { return now }))

	// Insert many distinct keys that all expire, never reading them back.
	const n = 5000
	for i := range n {
		c.Set(i, i)
		now = now.Add(2 * time.Second) // each entry is expired by the next Set
	}

	// With the sweep, the live map stays bounded near sweepThreshold rather
	// than retaining all n expired slots. Allow generous headroom.
	if got := c.Len(); got > sweepThreshold*4 {
		t.Fatalf("expired entries not reclaimed: Len()=%d, want <= %d", got, sweepThreshold*4)
	}
}

// TestTTLCache_SweepKeepsLiveAndPermanent verifies the sweep never evicts live
// (unexpired) non-permanent entries or permanent entries.
func TestTTLCache_SweepKeepsLiveAndPermanent(t *testing.T) {
	c := New[int, int](time.Hour)

	c.SetPermanent(-1, 999)
	for i := range 1000 {
		c.Set(i, i) // long TTL, all still live
	}

	if v, ok := c.Get(-1); !ok || v != 999 {
		t.Fatalf("permanent entry evicted by sweep: (%d, %v)", v, ok)
	}
	if v, ok := c.Get(500); !ok || v != 500 {
		t.Fatalf("live entry evicted by sweep: (%d, %v)", v, ok)
	}
}

// TestTTLCache_Concurrent exercises concurrent Set and Get operations to verify
// the mutex-based thread safety does not cause data races.
func TestTTLCache_Concurrent(_ *testing.T) {
	c := New[int, int](time.Minute)
	const n = 50
	var wg sync.WaitGroup
	wg.Add(n * 2)

	for i := range n {
		go func(i int) {
			defer wg.Done()
			c.Set(i, i*10)
		}(i)
		go func(i int) {
			defer wg.Done()
			c.Get(i)
		}(i)
	}
	wg.Wait()
}
