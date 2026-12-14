// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"

	"github.com/tillitis/tkeyclient"
)

func TestAppVendorPort(t *testing.T) {
	const serial = "a62d11b5-dc12-4840-abbb-f66685f07179"
	app := tkeyclient.SerialPort{DevPath: "/dev/ttyACM0", SerialNumber: serial}
	sigsum := tkeyclient.SerialPort{DevPath: "/dev/ttyACM1", SerialNumber: "8e7473ea-e464-45a4-8096-2e61ed0a748e"}

	for _, tc := range []struct {
		ports []tkeyclient.SerialPort
		path  string
	}{
		{[]tkeyclient.SerialPort{app}, ""},
		{[]tkeyclient.SerialPort{sigsum, app}, ""},
		{[]tkeyclient.SerialPort{sigsum, app}, "/dev/ttyACM0"},
	} {
		got, err := appVendorPort(tc.ports, tc.path, serial)
		if err != nil || got != app {
			t.Errorf("%v %q: %v %v", tc.ports, tc.path, got, err)
		}
	}

	for _, tc := range []struct {
		ports []tkeyclient.SerialPort
		path  string
		want  string
	}{
		{nil, "", "isn't plugged in"},
		{[]tkeyclient.SerialPort{sigsum}, "", "isn't plugged in"},
		{[]tkeyclient.SerialPort{sigsum, app}, "/dev/ttyACM1", "not the app vendor TKey's"},
		{[]tkeyclient.SerialPort{app}, "/dev/ttyACM7", "isn't plugged in"},
		{[]tkeyclient.SerialPort{app, {DevPath: "/dev/ttyACM2", SerialNumber: serial}}, "", "more than one"},
	} {
		if _, err := appVendorPort(tc.ports, tc.path, serial); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v %q: %v, want %q", tc.ports, tc.path, err, tc.want)
		}
	}
}
