// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package cmdexec provides a fluent command builder.
//
// [Cmd] wraps os/exec.Cmd with a builder pattern for common operations: setting
// the working directory, capturing stdout/stderr, and running with context. The
// [Git] constructor provides a shorthand for git -C commands.
//
// # Usage
//
//	out, err := cmdexec.Git(repoDir, "status", "--porcelain").Output()
package cmdexec
