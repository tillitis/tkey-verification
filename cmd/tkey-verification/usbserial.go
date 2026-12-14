// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"slices"
	"strings"
)

// sameSerial returns whether a and b are the same USB serial number.
// They're UUIDs, written with "-" or with "_" between the groups: the
// CH552 firmware is programmed with either, and configurations have
// either, so the two are interchangeable.
func sameSerial(a, b string) bool {
	return strings.ReplaceAll(a, "_", "-") == strings.ReplaceAll(b, "_", "-")
}

// serialIn returns whether serial is one of list, with "-" and "_"
// interchangeable.
func serialIn(list []string, serial string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return sameSerial(s, serial) })
}
