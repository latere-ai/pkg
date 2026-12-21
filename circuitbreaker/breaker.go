// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package circuitbreaker

import (
	"sync/atomic"
	"time"
)

// State represents the three states of a circuit breaker.
type State int32

// Circuit breaker states.
const (
	Closed   State = 0 // normal: allow operations
	Open     State = 1 // tripped: block operations
	HalfOpen State = 2 // probing: allow one operation
)

// String returns the human-readable name of the state.
func (s State) String() string {
	switch s {
	case Closed:
		return "closed"
	case Open:
		return "open"
	case HalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

// Breaker is a three-state circuit breaker using lock-free atomic operations.
//
// All state transitions use atomic CAS (Compare-And-Swap) for high-throughput
// concurrent access without mutex contention.
type Breaker struct {
	state        atomic.Int32
	failures     atomic.Int32
	threshold    int           // consecutive failures required to open circuit
	openDuration time.Duration // how long to stay open before probing (half-open)
	now          func() time.Time
	openAt       atomic.Int64 // unix nanoseconds when circuit was last opened
}

// Option configures a Breaker at construction.
type Option func(*Breaker)

// WithClock supplies the clock used for cooldowns. Nil keeps time.Now.
// The clock must be safe for concurrent calls and must not move backward.
func WithClock(now func() time.Time) Option {
	return func(b *Breaker) {
		if now != nil {
			b.now = now
		}
	}
}

// New creates a Breaker that opens after threshold consecutive failures and
// stays open for openDuration before probing.
func New(threshold int, openDuration time.Duration, opts ...Option) *Breaker {
	b := &Breaker{
		now:          time.Now,
		threshold:    threshold,
		openDuration: openDuration,
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Allow reports whether an operation should be permitted.
//
//   - Closed state: always returns true.
//   - Open state: returns false unless openDuration has elapsed, in which
//     case the circuit transitions to half-open and returns true (the probe).
//   - Half-open state: returns false until the active probe reports success
//     or failure through RecordSuccess or RecordFailure, or gives its slot
//     back through Release.
//
// Every admitted operation must end in one of the three.
func (b *Breaker) Allow() bool {
	state := State(b.state.Load())
	switch state {
	case Closed:
		return true

	case Open:
		elapsed := b.now().UnixNano() - b.openAt.Load()
		if elapsed < b.openDuration.Nanoseconds() {
			return false
		}
		// Try to grab the single probe slot via CAS.
		if b.state.CompareAndSwap(int32(Open), int32(HalfOpen)) {
			return true
		}
		return false

	case HalfOpen:
		// Keep the probe slot occupied until its result arrives. Reopening
		// here would admit another probe after the cooldown while this one
		// is still running.
		return false

	default:
		return false
	}
}

// RecordSuccess resets the failure counter and closes the circuit.
// State is set before failures so that concurrent Allow calls see Closed
// immediately, even if the failure counter is momentarily stale.
func (b *Breaker) RecordSuccess() {
	b.state.Swap(int32(Closed))
	b.failures.Store(0)
}

// RecordFailure increments the consecutive failure counter and trips the
// circuit to open when the threshold is reached. If the circuit is in
// half-open state (probe failed), it transitions directly back to open.
func (b *Breaker) RecordFailure() {
	f := int(b.failures.Add(1))
	state := State(b.state.Load())

	switch state {
	case Closed:
		if f >= b.threshold {
			if b.state.CompareAndSwap(int32(Closed), int32(Open)) {
				b.openAt.Store(b.now().UnixNano())
			}
		}

	case HalfOpen:
		if b.state.CompareAndSwap(int32(HalfOpen), int32(Open)) {
			b.openAt.Store(b.now().UnixNano())
		}
	}
}

// Release gives the probe slot back without a verdict, for a probe that ended
// before the dependency answered, such as one whose caller went away. The
// circuit is open again with its cooldown already spent, so the next Allow
// probes. In the other states Release does nothing, so every operation that
// Allow admitted may call it when it has neither result to record. One that
// was admitted before the circuit opened and ends during a later probe can let
// a second probe start beside it.
func (b *Breaker) Release() {
	b.state.CompareAndSwap(int32(HalfOpen), int32(Open))
}

// State returns the current circuit state.
func (b *Breaker) State() State {
	return State(b.state.Load())
}

// Failures returns the current consecutive failure count.
func (b *Breaker) Failures() int {
	return int(b.failures.Load())
}

// Admits reports whether Allow could admit work without taking the probe slot.
// The answer is a snapshot; callers must still use Allow before starting work.
func (b *Breaker) Admits() bool {
	switch b.State() {
	case Closed:
		return true
	case Open:
		return b.RetryAfter() == 0
	default:
		return false
	}
}

// RetryAfter reports the cooldown remaining, zero when closed or elapsed.
// A half-open probe can still be active when this reaches zero; consult Allow
// for admission. Protocol-specific rounding belongs to the caller.
func (b *Breaker) RetryAfter() time.Duration {
	if b.State() == Closed {
		return 0
	}
	return max(b.openDuration-time.Duration(b.now().UnixNano()-b.openAt.Load()), 0)
}
