// SPDX-FileCopyrightText: 2022 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/spf13/pflag"
	"github.com/tillitis/tkey-verification/internal/util"
	"github.com/tillitis/tkeyclient"
)

const progname = "tkey-verification"

const signaturesDir = "signatures"

const (
	defaultConfigFile = "./tkey-verification.yaml"
)

var version string

// Use when printing err/diag msgs
var le = log.New(os.Stderr, "", 0)

type Device struct {
	Path  string
	Speed int
}

func main() {
	var dev Device
	var configFile, binPath, domain, tokensPath string
	var checkConfigOnly, verbose, versionOnly, build, helpOnly bool

	pflag.CommandLine.SetOutput(os.Stderr)
	pflag.CommandLine.SortFlags = false
	pflag.StringVar(&dev.Path, "port", "",
		"Set serial port device `PATH`. If this is not passed, auto-detection will be attempted.")
	pflag.IntVarP(&dev.Speed, "speed", "s", tkeyclient.SerialSpeed,
		"Set serial port `SPEED` in bits per second.")
	pflag.BoolVar(&verbose, "verbose", false,
		"Enable verbose output.")
	pflag.StringVar(&configFile, "config", defaultConfigFile,
		"`PATH` to configuration file (commands: serve-signer, remote-sign).")
	pflag.BoolVar(&checkConfigOnly, "check-config", false,
		"Only check that the configuration is usable, then exit (commands: serve-signer, remote-sign).")
	pflag.StringVarP(&binPath, "app", "a", "",
		"`PATH` to the device app to show vendor signing pubkey (command: show-pubkey).")
	pflag.StringVar(&domain, "domain", "",
		"`DOMAIN` with the rate-limit key in its DNS TXT record _sigsum_v1.DOMAIN (command: sign-tokens).")
	pflag.StringVar(&tokensPath, "tokens", "",
		"`PATH` to write the Sigsum submit tokens to (command: sign-tokens).")
	pflag.BoolVar(&versionOnly, "version", false, "Output version information.")
	pflag.BoolVar(&build, "build", false, "Output build data about included device apps and firmwares")
	pflag.BoolVar(&helpOnly, "help", false, "Output this help.")
	pflag.Usage = usage
	pflag.Parse()

	if helpOnly {
		pflag.Usage()
		os.Exit(0)
	}
	if versionOnly {
		fmt.Printf("%s %s\n", progname, util.Version(version))
		os.Exit(0)
	}

	if build {
		builtWith()
		os.Exit(0)
	}

	if pflag.NArg() != 1 {
		if pflag.NArg() > 1 {
			le.Printf("Unexpected argument: %s\n\n", strings.Join(pflag.Args()[1:], " "))
		} else {
			le.Printf("Please pass a command: sign, show-pubkey or sign-tokens\n\n")
		}
		pflag.Usage()
		os.Exit(2)
	}

	cmd := pflag.Args()[0]

	// Command funcs exit to OS themselves for now
	switch cmd {
	case "sign":
		signConf, err := loadConfig(configFile)
		if err != nil {
			le.Printf("Couldn't load config: %v\n", err)
			os.Exit(1)
		}

		if err = sign(signConf, verbose); err != nil {
			le.Printf("Couldn't sign: %v\n", err)
			os.Exit(1)
		}

	case "show-pubkey":
		if binPath == "" {
			le.Printf("Needs the path to an app, use `--app PATH`\n")
			os.Exit(2)
		}
		if err := showPubkey(binPath, dev, verbose); err != nil {
			le.Printf("Couldn't show public key: %v\n", err)
			os.Exit(1)
		}

	case "sign-tokens":
		if domain == "" || tokensPath == "" {
			le.Printf("Needs the domain and where to write the tokens, use `--domain DOMAIN --tokens PATH`\n")
			os.Exit(2)
		}
		if err := signTokens(dev, domain, tokensPath, verbose); err != nil {
			le.Printf("Couldn't sign the submit tokens: %v\n", err)
			os.Exit(1)
		}

	default:
		le.Printf("%s is not a valid command.\n", cmd)
		pflag.Usage()
		os.Exit(2)
	}
}
