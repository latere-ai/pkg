// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package circuitbreaker provides two fault isolation implementations for
// protecting against cascading failures.
//
// [Breaker] is a lock-free, three-state (closed/open/half-open) circuit breaker
// using atomic operations for high-throughput paths. [BackoffBreaker] is a
// simpler mutex-based implementation with exponential backoff for cases where
// per-caller isolation is needed. Both track consecutive failures and
// temporarily block operations when the failure threshold is exceeded.
//
// # Usage
//
//	cb := circuitbreaker.New(5, 30*time.Second)
//	if cb.Allow() {
//	    err := launch(ctx)
//	    switch {
//	    case err == nil: cb.RecordSuccess()
//	    case ctx.Err() != nil: cb.Release() // the caller left; no verdict
//	    default: cb.RecordFailure()
//	    }
//	}
package circuitbreaker
