// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"testing"

	"github.com/tillitis/tkeyclient"
)

// activeserial, ignoreserials and the app vendor TKey's USB serial
// number match the TKeys' with "-" and "_" interchangeable.
func TestSerialSeparators(t *testing.T) {
	const (
		sigsum = "8e7473ea-e464-45a4-8096-2e61ed0a748e"
		fido   = "72b5b348_06c4_4e10_af82_0f8a280928c8"
		app    = "c23e9662_91d3_4dc9_9d54_6c812fc235d8"
		newKey = "68de5d27-e223-4874-bc76-a54d6e84068f"
	)

	if !sameSerial(fido, "72b5b348-06c4-4e10-af82-0f8a280928c8") || sameSerial(fido, sigsum) {
		t.Error("sameSerial")
	}

	devices := []tkeyclient.SerialPort{
		{DevPath: "/dev/ttyACM0", SerialNumber: "8e7473ea_e464_45a4_8096_2e61ed0a748e"},
		{DevPath: "/dev/ttyACM1", SerialNumber: "72b5b348-06c4-4e10-af82-0f8a280928c8"},
		{DevPath: "/dev/ttyACM2", SerialNumber: newKey},
	}
	sub, auth, err := selectTKeys(devices, sigsum, []string{fido})
	if err != nil || sub.DevPath != "/dev/ttyACM0" || auth.SerialNumber != newKey {
		t.Errorf("selectTKeys: %v %v %v", sub, auth, err)
	}

	ports := []tkeyclient.SerialPort{{DevPath: "/dev/ttyACM3", SerialNumber: "c23e9662-91d3-4dc9-9d54-6c812fc235d8"}}
	if p, err := appVendorPort(ports, "", app); err != nil || p.DevPath != "/dev/ttyACM3" {
		t.Errorf("appVendorPort: %v %v", p, err)
	}
}
