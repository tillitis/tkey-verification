// SPDX-FileCopyrightText: 2024 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"
	"github.com/tillitis/tkey-verification/internal/appbins"
	"github.com/tillitis/tkey-verification/internal/data"
	"github.com/tillitis/tkey-verification/internal/firmware"
	"github.com/tillitis/tkey-verification/internal/sigsum"
	"github.com/tillitis/tkey-verification/internal/vendorkey"
)

func builtWith() {
	var appBins appbins.AppBins
	var err error

	appBins, err = appbins.NewAppBins()
	if err != nil {
		fmt.Printf("Failed to init embedded device apps: %v\n", err)
		os.Exit(1)
	}

	var vendorKeys vendorkey.VendorKeys
	if err = vendorKeys.FromEmbedded(appBins); err != nil {
		le.Printf("Found no usable embedded vendor signing public key\n")
		os.Exit(1)
	}

	var log sigsum.Log
	log.MustDecodeEmbedded()

	var firmwares firmware.Firmwares
	firmwares, err = firmware.NewFirmwares()
	if err != nil {
		le.Printf("Found no usable firmwares\n")
		os.Exit(1)
	}

	fmt.Printf(`Built with:
Supported verisigner-app tags:
  %s
Known vendor signing keys:
  %s

Known Sigsum configuration:
%s
Known firmwares:
  %s
`,
		strings.Join(appBins.Tags(), " \n  "),
		vendorKeys.String(),
		log.String(),
		strings.Join(firmwares.List(), " \n  "))

}

func usage() {

	desc := fmt.Sprintf(`Usage: %s command [flags...]

Commands:
  sign		Sign an assertion about a new device with a Sigsum submit key.

  show-pubkey	Prints the info needed for the embedded vendor pubkeys to stdout.
		This includes public key, app tag, and app hash in the right format.

		Use the flag --app to specify the path o the desired app to use, i.e.,
		tkey-verification show-pubkey --app /path/to/app

  sign-tokens	Signs a Sigsum submit token for each log in the policy with
		the rate-limit key, made by %s with a USS on the app
		vendor TKey, and writes them for tkey-sigsum-submit --tokens.
		Prints the DNS TXT record with the rate-limit public key.
		Never use the Sigsum vendor TKey for it.

		tkey-verification sign-tokens --domain sigsum.tillitis.se --tokens PATH`, progname, data.RateLimitAppTag)

	le.Printf("%s\n\nFlags:\n%s\n", desc, pflag.CommandLine.FlagUsagesWrapped(86))
}
