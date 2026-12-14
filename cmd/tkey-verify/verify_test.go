// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import "testing"

func TestSigsumFor(t *testing.T) {
	for _, tc := range []struct {
		productID     uint8
		sigsum, known bool
	}{
		{2, false, true}, // Bellatrix
		{3, true, true},  // Castor TK-1Q
		{4, true, true},  // Castor TK-1.1
		{0, false, false},
		{8, false, false},
	} {
		sigsum, known := sigsumFor(tc.productID)
		if sigsum != tc.sigsum || known != tc.known {
			t.Errorf("product %d: sigsum %v, known %v, want %v, %v", tc.productID, sigsum, known, tc.sigsum, tc.known)
		}
	}
}
