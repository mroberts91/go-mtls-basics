//go:build !windows

package env

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2015-2026 Carlos Alexandro Becker

import "strings"

func toMap(env []string) map[string]string {
	r := map[string]string{}
	for _, e := range env {
		p := strings.SplitN(e, "=", 2)
		if len(p) == 2 {
			r[p[0]] = p[1]
		}
	}
	return r
}
