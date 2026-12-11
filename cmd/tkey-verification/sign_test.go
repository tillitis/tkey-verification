// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/tillitis/tkeyclient"
)

func port(serial string) tkeyclient.SerialPort {
	return tkeyclient.SerialPort{DevPath: "/dev/tty-" + serial, SerialNumber: serial}
}

func TestSelectTKeys(t *testing.T) {
	tests := []struct {
		name    string
		devices []tkeyclient.SerialPort
		ignore  []string
		ver     string
		wantErr string
	}{
		{
			name:    "vendor and new",
			devices: []tkeyclient.SerialPort{port("new"), port("vendor")},
			ver:     "new",
		},
		{
			name:    "FIDO2 vendor TKey ignored",
			devices: []tkeyclient.SerialPort{port("fido"), port("new"), port("vendor")},
			ignore:  []string{"fido"},
			ver:     "new",
		},
		{
			name:    "ignored TKey not plugged in",
			devices: []tkeyclient.SerialPort{port("vendor"), port("new")},
			ignore:  []string{"fido"},
			ver:     "new",
		},
		{
			name:    "three TKeys, none ignored",
			devices: []tkeyclient.SerialPort{port("fido"), port("new"), port("vendor")},
			wantErr: "too many devices",
		},
		{
			name:    "no vendor",
			devices: []tkeyclient.SerialPort{port("fido"), port("new")},
			ignore:  []string{"fido"},
			wantErr: "no vendor device",
		},
		{
			name:    "only vendor and ignored",
			devices: []tkeyclient.SerialPort{port("fido"), port("vendor")},
			ignore:  []string{"fido"},
			wantErr: "no device under verification",
		},
		{
			name:    "two vendors",
			devices: []tkeyclient.SerialPort{port("vendor"), port("vendor"), port("new")},
			wantErr: "more than one vendor device",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vendor, ver, err := selectTKeys(tt.devices, "vendor", tt.ignore)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got error %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if vendor.SerialNumber != "vendor" || ver.SerialNumber != tt.ver {
				t.Errorf("got vendor %s, device under verification %s", vendor.SerialNumber, ver.SerialNumber)
			}
		})
	}
}

func writeConfig(t *testing.T, dir string, data []byte) string {
	t.Helper()

	f, err := os.CreateTemp(dir, "conf-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}

	return f.Name()
}

func TestLoadConfigIgnoreSerials(t *testing.T) {
	base, err := os.ReadFile("../../tkey-verification.yaml")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	load := func(extra string) (Conf, error) {
		return loadConfig(writeConfig(t, dir, append(append([]byte{}, base...), extra...)))
	}

	conf, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(conf.IgnoreSerials) != 0 {
		t.Errorf("ignoreserials %v without any configured", conf.IgnoreSerials)
	}

	conf, err = load("ignoreserials:\n  - fido\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(conf.IgnoreSerials) != 1 || conf.IgnoreSerials[0] != "fido" {
		t.Errorf("ignoreserials %v", conf.IgnoreSerials)
	}

	if _, err := load("ignoreserials:\n  - \"8e7473ea-e464-45a4-8096-2e61ed0a748e\"\n"); err == nil ||
		!strings.Contains(err.Error(), "activeserial is in ignoreserials") {
		t.Errorf("activeserial ignored: %v", err)
	}

	if _, err := load("ignoreserials:\n  - \"\"\n"); err == nil {
		t.Error("empty serial accepted")
	}
}
