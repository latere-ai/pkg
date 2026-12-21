// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package pubsub

import (
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestHub_PublishSubscribe verifies that a subscriber receives published values
// with correct monotonic sequence numbers.
func TestHub_PublishSubscribe(t *testing.T) {
	h := NewHub[string]()
	id, ch := h.Subscribe()
	defer h.Unsubscribe(id)

	h.Publish("hello")

	select {
	case msg := <-ch:
		if msg.Seq != 1 {
			t.Fatalf("expected seq=1, got %d", msg.Seq)
		}
		if msg.Value != "hello" {
			t.Fatalf("expected 'hello', got %q", msg.Value)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for message")
	}
}

// TestHub_OverflowEviction verifies that a subscriber whose channel buffer is
// full gets evicted (channel closed) rather than blocking the publisher.
func TestHub_OverflowEviction(t *testing.T) {
	h := NewHub[int]()
	id, ch := h.Subscribe()
	defer h.Unsubscribe(id)

	// Never read from ch, so the buffer fills; one publish past capacity must
	// evict rather than block the publisher.
	for i := range DefaultChannelSize + 1 {
		h.Publish(i)
	}

	// Drain: the buffered items come through, then the channel reads closed.
	for range DefaultChannelSize {
		if _, ok := <-ch; !ok {
			// Closed early with items still buffered — also fine.
			return
		}
	}
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to be closed after overflow")
		}
	case <-time.After(time.Second):
		t.Fatal("overflowing subscriber was neither closed nor evicted")
	}
}

// TestHub_UnsubscribeDrains verifies that Unsubscribe drains buffered items
// without blocking and removes the subscriber from the active set.
func TestHub_UnsubscribeDrains(t *testing.T) {
	h := NewHub[int]()
	id, _ := h.Subscribe()

	h.Publish(1)
	h.Publish(2)

	// Unsubscribe should drain without blocking.
	h.Unsubscribe(id)

	if n := len(h.subscribers); n != 0 {
		t.Fatalf("expected 0 subscribers after unsubscribe, got %d", n)
	}
}

// TestHub_Since_NoGap verifies that Since returns only entries after the given
// sequence number when the replay buffer contains the full history.
func TestHub_Since_NoGap(t *testing.T) {
	h := NewHub[int]()

	for i := range 5 {
		h.Publish(i)
	}

	items, gap := h.Since(2)
	if gap {
		t.Fatal("expected no gap")
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 items, got %d", len(items))
	}
	if items[0].Seq != 3 || items[2].Seq != 5 {
		t.Fatalf("unexpected seqs: %d, %d", items[0].Seq, items[2].Seq)
	}
}

// TestHub_Since_Gap verifies that Since reports a gap when the requested sequence
// has been evicted from the bounded replay buffer.
func TestHub_Since_Gap(t *testing.T) {
	h := NewHub[int](WithReplayCapacity[int](3))

	for i := range 10 {
		h.Publish(i)
	}

	// Requesting from seq 1 should be a gap since buffer only has last 3.
	_, gap := h.Since(1)
	if !gap {
		t.Fatal("expected gap for old seq")
	}
}

// TestHub_Since_Empty verifies that Since on an empty hub returns nil with no gap.
func TestHub_Since_Empty(t *testing.T) {
	h := NewHub[int]()
	items, gap := h.Since(0)
	if gap {
		t.Fatal("expected no gap on empty hub")
	}
	if items != nil {
		t.Fatalf("expected nil items, got %v", items)
	}
}

// TestHub_Since_AllCurrent verifies that Since returns nil when the caller is
// already up to date with the latest sequence number.
func TestHub_Since_AllCurrent(t *testing.T) {
	h := NewHub[int]()
	h.Publish(1)
	h.Publish(2)

	items, gap := h.Since(2)
	if gap {
		t.Fatal("expected no gap")
	}
	if items != nil {
		t.Fatalf("expected nil items when all current, got %v", items)
	}
}

// TestHub_LatestSeq verifies that LatestSeq starts at 0 and increments with
// each Publish call.
func TestHub_LatestSeq(t *testing.T) {
	h := NewHub[int]()
	if h.LatestSeq() != 0 {
		t.Fatalf("expected 0, got %d", h.LatestSeq())
	}
	h.Publish(42)
	if h.LatestSeq() != 1 {
		t.Fatalf("expected 1, got %d", h.LatestSeq())
	}
}

// TestHub_ConcurrentSafe stress-tests that concurrent Publish, Subscribe, and
// Since operations do not race (validated by -race detector).
func TestHub_ConcurrentSafe(_ *testing.T) {
	h := NewHub[int]()
	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)

	for i := range n {
		go func() {
			defer wg.Done()
			switch i % 3 {
			case 0:
				h.Publish(i)
			case 1:
				id, _ := h.Subscribe()
				h.Unsubscribe(id)
			case 2:
				h.Since(int64(i))
			}
		}()
	}
	wg.Wait()
}

func TestHubConcurrentPublishOrder(t *testing.T) {
	const n = 128
	for range 10 {
		h := NewHub[int](WithReplayCapacity[int](n))
		id, ch := h.Subscribe()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { <-start; h.Publish(i) })
		}
		close(start)
		wg.Wait()
		items, gap := h.Since(0)
		if gap || len(items) != n {
			t.Fatalf("replay has %d entries, gap=%v", len(items), gap)
		}
		for i, item := range items {
			want := int64(i + 1)
			if item.Seq != want {
				t.Fatalf("replay entry %d has sequence %d, want %d", i, item.Seq, want)
			}
			select {
			case live := <-ch:
				if live != item {
					t.Fatalf("live entry %+v differs from replay %+v", live, item)
				}
			default:
				t.Fatalf("missing live event %d", want)
			}
			suffix, gap := h.Since(want)
			if gap || len(suffix) != n-i-1 {
				t.Fatalf("Since(%d) has %d entries, gap=%v", want, len(suffix), gap)
			}
		}
		h.Unsubscribe(id)
	}
}

func TestHubLatestSeqExcludesUnpublishedValue(t *testing.T) {
	h := NewHub[int]()
	h.subMu.Lock() // delivery waits
	done := make(chan struct{})
	go func() { defer close(done); h.Publish(1) }()
	for h.replayMu.TryRLock() { // until Publish holds it
		h.replayMu.RUnlock()
		runtime.Gosched()
	}
	for range 1000 {
		if got := h.LatestSeq(); got != 0 {
			t.Errorf("LatestSeq = %d before the value was delivered", got)
			break
		}
		runtime.Gosched()
	}
	h.subMu.Unlock()
	<-done
	if got := h.LatestSeq(); got != 1 {
		t.Fatalf("LatestSeq after publication = %d", got)
	}
}
