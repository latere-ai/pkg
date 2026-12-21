// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package envutil reads the values people give to environment variables.
package envutil

import "strings"

// IsTruthy reports whether v is one of the affirmative spellings a boolean
// environment variable is conventionally set to: "1", "true", "yes", or "on",
// in any case and with surrounding space ignored. Everything else, the empty
// string included, is false, so an unset variable reads as off.
func IsTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
