// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package ui

import "io"

// termWidth falls back to the COLUMNS environment variable on platforms
// without a TIOCGWINSZ ioctl.
func termWidth(io.Writer) int { return envWidth() }
