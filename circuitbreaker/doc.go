// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package circuitbreaker isolates a fault, so that it does not cascade.
//
// [Breaker] is a lock-free, three-state (closed/open/half-open) circuit breaker
// using atomic operations for high-throughput paths. It counts consecutive
// failures and blocks operations for a while once they reach the threshold.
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
