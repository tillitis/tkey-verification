// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/tillitis/tkey-verification/internal/appbins"
	"github.com/tillitis/tkey-verification/internal/data"
	"github.com/tillitis/tkey-verification/internal/sigsum"
	"github.com/tillitis/tkey-verification/internal/tkey"
	"github.com/tillitis/tkeyclient"
)

func signTokens(dev Device, domain string, tokensPath string, verbose bool) error {
	var log sigsum.Log
	log.MustDecodeEmbedded()

	app, err := rateLimitApp()
	if err != nil {
		return err
	}

	if err = sigsum.CheckDomain(domain); err != nil {
		return fmt.Errorf("%w", err)
	}

	if _, err = os.Lstat(tokensPath); err == nil {
		return fmt.Errorf("%s already exists", tokensPath)
	}

	ports, err := tkeyclient.GetSerialPorts()
	if err != nil {
		return fmt.Errorf("listing TKeys: %w", err)
	}
	port, err := appVendorPort(ports, dev.Path, data.AppVendorSerial)
	if err != nil {
		return err
	}

	tk, err := tkey.NewTKey(port.DevPath, dev.Speed, verbose)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	defer tk.Close()

	if _, err = tk.LoadSignerWithUSS(app.Bin, []byte(data.RateLimitUSSPhrase)); err != nil {
		return fmt.Errorf("%w", err)
	}
	le.Printf("Signing the submit tokens with %s on the TKey with UDI %s\n", app.Tag, tk.Udi.String())

	tokens, err := sigsum.MakeTokens(TkeySigsumSigner{*tk}, domain, log.Policy)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	f, err := os.OpenFile(tokensPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if _, err = tokens.WriteTo(f); err != nil {
		f.Close()
		return fmt.Errorf("%w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("%w", err)
	}

	le.Printf("Wrote the submit tokens for the %d logs of the policy %s to %s\n", len(tokens.Tokens), data.PolicyName, tokensPath)
	le.Printf("The logs look up the rate-limit key in this DNS record:\n")
	fmt.Println(tokens.DNSRecord())

	return nil
}

func appVendorPort(ports []tkeyclient.SerialPort, path string, serial string) (tkeyclient.SerialPort, error) {
	var found []tkeyclient.SerialPort
	for _, p := range ports {
		if path != "" && p.DevPath != path {
			continue
		}
		if sameSerial(p.SerialNumber, serial) {
			found = append(found, p)
		} else if path != "" {
			return tkeyclient.SerialPort{}, fmt.Errorf("the TKey on %s has the USB serial number %s, not the app vendor TKey's %s", path, p.SerialNumber, serial)
		}
	}

	switch len(found) {
	case 0:
		return tkeyclient.SerialPort{}, fmt.Errorf("the app vendor TKey, with the USB serial number %s, isn't plugged in", serial)
	case 1:
		return found[0], nil
	}

	return tkeyclient.SerialPort{}, fmt.Errorf("more than one TKey has the app vendor TKey's USB serial number %s; choose one with --port", serial)
}

func rateLimitApp() (appbins.AppBin, error) {
	bins, err := appbins.NewAppBins()
	if err != nil {
		return appbins.AppBin{}, fmt.Errorf("%w", err)
	}

	for _, bin := range bins.Bins {
		if bin.Tag == data.RateLimitAppTag {
			return bin, nil
		}
	}

	return appbins.AppBin{}, errors.New("the rate-limit app " + data.RateLimitAppTag + " isn't embedded")
}
