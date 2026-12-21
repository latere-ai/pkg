// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package pubsub

import (
	"slices"
	"sync"
	"sync/atomic"
)

const (
	// DefaultReplayCapacity is the replay buffer size for the pub/sub hub.
	DefaultReplayCapacity = 512

	// DefaultChannelSize is the per-subscriber channel buffer size.
	DefaultChannelSize = 256
)

// Sequenced wraps a value with a monotonic sequence number assigned by the hub.
type Sequenced[T any] struct {
	Seq   int64
	Value T
}

// Hub is a fan-out pub/sub hub. Published values are sent to all active
// subscribers, which share the value and must not change it. A bounded replay
// buffer allows reconnecting clients to catch up on missed events via [Since].
type Hub[T any] struct {
	deltaSeq atomic.Int64 // monotonically increasing sequence counter

	// Replay buffer: bounded ring of recent messages for reconnecting clients.
	// replayMu serializes publication through fanout as well as guarding replay;
	// readers call Since under its read lock.
	replayMu  sync.RWMutex
	replayBuf []Sequenced[T]
	replayCap int

	// Full subscribers: each gets a buffered channel receiving every published message.
	subMu       sync.Mutex
	subscribers map[int]chan Sequenced[T]
	nextSubID   int
	channelSize int
}

// Option configures a [Hub].
type Option[T any] func(*Hub[T])

// WithReplayCapacity sets the replay buffer size (default: 512).
func WithReplayCapacity[T any](n int) Option[T] {
	return func(h *Hub[T]) { h.replayCap = n }
}

// NewHub creates a Hub with the given options.
func NewHub[T any](opts ...Option[T]) *Hub[T] {
	h := &Hub[T]{
		replayCap:   DefaultReplayCapacity,
		channelSize: DefaultChannelSize,
		subscribers: make(map[int]chan Sequenced[T]),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Publish assigns a monotonic sequence number to value, appends it to the
// replay buffer, and fans out to all subscribers. Overflowed subscribers have
// their channel closed and are evicted.
func (h *Hub[T]) Publish(value T) {
	// Sequence allocation, replay, and delivery must share one order. A
	// publisher overtaking another would invalidate Since's binary search
	// and let live consumers advance past events they have not received.
	h.replayMu.Lock()
	defer h.replayMu.Unlock()
	seq := h.deltaSeq.Load() + 1

	// Append to the bounded replay buffer.
	h.replayBuf = append(h.replayBuf, Sequenced[T]{Seq: seq, Value: value})
	if len(h.replayBuf) > h.replayCap {
		h.replayBuf = h.replayBuf[len(h.replayBuf)-h.replayCap:]
	}

	// Fan out to live subscribers. Non-blocking send: if a subscriber's
	// channel is full, close it and mark for eviction to prevent a slow
	// consumer from blocking all publishers.
	var overflowed []int
	h.subMu.Lock()
	for id, ch := range h.subscribers {
		select {
		case ch <- Sequenced[T]{Seq: seq, Value: value}:
		default:
			close(ch)
			overflowed = append(overflowed, id)
		}
	}
	// Remove evicted subscribers in a second pass to avoid mutating the map
	// during iteration.
	for _, id := range overflowed {
		delete(h.subscribers, id)
	}
	h.subMu.Unlock()

	// Expose the cursor only after the value is retained and delivered.
	h.deltaSeq.Store(seq)
}

// Subscribe registers a channel that receives a [Sequenced] value on each
// [Publish]. The caller must call [Unsubscribe] with the returned ID when done.
func (h *Hub[T]) Subscribe() (int, <-chan Sequenced[T]) {
	h.subMu.Lock()
	defer h.subMu.Unlock()
	id := h.nextSubID
	h.nextSubID++
	ch := make(chan Sequenced[T], h.channelSize)
	h.subscribers[id] = ch
	return id, ch
}

// Unsubscribe removes a subscriber and drains any buffered items.
func (h *Hub[T]) Unsubscribe(id int) {
	h.subMu.Lock()
	ch, ok := h.subscribers[id]
	delete(h.subscribers, id)
	h.subMu.Unlock()
	// Drain any buffered items so that a concurrent Publish racing with
	// this Unsubscribe does not block on a full channel that nobody reads.
	if ok {
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	}
}

// LatestSeq returns the most recent sequence number (0 if nothing published).
func (h *Hub[T]) LatestSeq() int64 {
	return h.deltaSeq.Load()
}

// Since returns all buffered entries with Seq > seq. The bool is true when
// there is a gap (caller must fall back to a full snapshot).
func (h *Hub[T]) Since(seq int64) ([]Sequenced[T], bool) {
	h.replayMu.RLock()
	defer h.replayMu.RUnlock()

	if len(h.replayBuf) == 0 {
		return nil, false
	}

	// If the oldest buffered entry is beyond seq+1, there are entries
	// the caller missed that have already been evicted from the ring.
	// Signal a gap so the caller falls back to a full snapshot.
	oldest := h.replayBuf[0].Seq
	if oldest > seq+1 {
		return nil, true
	}

	// Binary search for first entry with Seq > seq.
	lo, hi := 0, len(h.replayBuf)
	for lo < hi {
		mid := (lo + hi) / 2
		if h.replayBuf[mid].Seq <= seq {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	if lo >= len(h.replayBuf) {
		return nil, false
	}

	return slices.Clone(h.replayBuf[lo:]), false
}
