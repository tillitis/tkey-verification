// Copyright (C) 2022-2024 - Tillitis AB
// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/tillitis/tkey-verification/internal/tkey"
)

const verifyInfoURL = "https://www.tillitis.se/verify"

func verify(dev Device, verbose bool, showURLOnly bool, baseDir string, verifyBaseURL string) {
	appBins, err := NewAppBins()
	if err != nil {
		missing(fmt.Sprintf("no embedded device apps: %v", err))
		os.Exit(1)
	}

	vendorKeys, err := NewVendorKeys(appBins)
	if err != nil {
		missing(fmt.Sprintf("no vendor signing public key: %v", err))
		os.Exit(1)
	}

	firmwares, err := NewFirmwares()
	if err != nil {
		missing("no firmware digests")
		os.Exit(1)
	}

	tk, err := tkey.NewTKey(dev.Path, dev.Speed, verbose)
	if err != nil {
		commFailed(err.Error())
		os.Exit(1)
	}

	exit := func(code int) {
		tk.Close()
		os.Exit(code)
	}

	le.Printf("TKey UDI: %s\n", tk.Udi.String())

	verifyURL := fmt.Sprintf("%s/%s", verifyBaseURL, hex.EncodeToString(tk.Udi.Bytes))

	if showURLOnly {
		le.Printf("URL to verification data follows on stdout:\n")
		fmt.Printf("%s\n", verifyURL)
		exit(0)
	}

	var verification Verification

	if baseDir != "" {
		p := path.Join(baseDir, hex.EncodeToString(tk.Udi.Bytes))
		verification, err = verificationFromFile(p)
		if err != nil {
			commFailed(err.Error())
			exit(1)
		}
	} else {
		if verbose {
			le.Printf("Fetching verification data from %s ...\n", verifyURL)
		}

		verification, err = verificationFromURL(verifyURL)
		if err != nil {
			commFailed(err.Error())
			exit(1)
		}
	}

	if verbose {
		le.Printf("Verification data was created %s\n", verification.Timestamp)
	}

	if verification.AppTag == "" {
		parseFailure("app tag empty")
		exit(1)
	}

	_, err = hex.DecodeString(verification.AppHash)
	if err != nil {
		parseFailure("hex decode error")
		exit(1)
	}

	appBin, err := appBins.Get(verification.AppHash)
	if err == ErrRevokedApp {
		le.Printf("ERROR: Support for verifying this TKey is dropped due to a vulnerability, see Security Bulletin 261208-1\nTo verify this TKey use version 1.0.0.\n")
		exit(1)
	}

	if err != nil {
		notFound("upstream app digest unknown")
		exit(1)
	}

	pubKey, err := tk.LoadSigner(appBin.Bin)
	if err != nil {
		commFailed(err.Error())
		exit(1)
	}

	expectedFw, err := firmwares.GetFirmware(tk.Udi)
	if err != nil {
		notFound("no known firmware for UDI")
		exit(1)
	}

	fw, err := verifyFirmwareHash(*expectedFw, *tk)
	if err != nil {
		verificationFailed("unexpected firmware")
		exit(1)
	}
	if verbose {
		le.Printf("TKey firmware was verified, size:%d hash:%0x…\n", fw.Size, fw.Hash[:16])
	}

	vSignature, err := hex.DecodeString(verification.Signature)
	if err != nil {
		parseFailure(err.Error())
		exit(1)
	}

	// Verify vendor's signature over known message.
	msg, err := buildMessage(tk.Udi.Bytes, fw.Hash[:], pubKey)
	if err != nil {
		parseFailure(err.Error())
		exit(1)
	}

	// We allow for any of the known vendor keys.
	var verified = false

	for _, vendorPubKey := range vendorKeys.Keys {
		if ed25519.Verify(vendorPubKey.PubKey[:], msg, vSignature) {
			le.Printf("Verified with vendor key %x\n", vendorPubKey.PubKey)
			verified = true
			break
		}
	}

	if !verified {
		verificationFailed("vendor signature not verified")
		exit(1)
	}

	// Get a device signature over a random challenge
	challenge := make([]byte, 32)
	if _, err = rand.Read(challenge); err != nil {
		le.Printf("rand.Read failed: %s", err)
		exit(1)
	}

	signature, err := tk.Sign(challenge)
	if err != nil {
		commFailed(err.Error())
		exit(1)
	}

	// Verify device signature against device public key
	if !ed25519.Verify(pubKey, challenge, signature) {
		verificationFailed("challenge not verified")
		exit(1)
	}

	fmt.Printf("TKey is genuine!\n")

	exit(0)
}

// commFailed describes an I/O failure of some kind, perhaps between
// the client and the TKey, an HTTP request that didn't succeed, or
// perhaps reading a file.
func commFailed(msg string) {
	fmt.Printf("I/O FAILED: %s\n", msg)
}

// parseFailure describes an error where we have tried to parse
// something from external sources but failed.
func parseFailure(msg string) {
	fmt.Printf("PARSE ERROR: %s\n", msg)
}

// missing describes an error where something is missing from the
// binary to even complete a verification.
func missing(msg string) {
	fmt.Printf("MISSING IN PROGRAM: %s\n", msg)
	fmt.Printf("It seems tkey-verification is not built correctly.\n")
}

// notFound describes an error where we with data from external source
// can't find something, perhaps not finding something on a web
// server, or not finding the device app digest.
func notFound(msg string) {
	fmt.Printf("NOT FOUND: %s\n", msg)
}

// verificationFailed describes a real problem with a manipulated
// TKey.
func verificationFailed(msg string) {
	fmt.Printf("VERIFICATION FAILED: %s\n", msg)
	fmt.Printf("Please visit %s to understand what this might mean.\n", verifyInfoURL)
}

func verificationFromURL(verifyURL string) (Verification, error) {
	var verification Verification

	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(verifyURL) // #nosec G107
	if err != nil {
		return verification, IOError{path: verifyURL, err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		le.Printf("HTTP GET status code: %d (%s)", resp.StatusCode, resp.Status)
		return verification, ErrIO
	}

	verificationJSON, err := io.ReadAll(resp.Body)
	if err != nil {
		return verification, IOError{path: verifyURL, err: err}
	}

	if err = json.Unmarshal(verificationJSON, &verification); err != nil {
		return verification, ParseError{what: "JSON Unmarshal", err: err}
	}

	return verification, nil
}

func verificationFromFile(fn string) (Verification, error) {
	var verification Verification

	le.Printf("Reading verification data from file %s ...\n", fn)
	verificationJSON, err := os.ReadFile(fn)
	if err != nil {
		return verification, IOError{path: fn, err: err}
	}

	if err = json.Unmarshal(verificationJSON, &verification); err != nil {
		return verification, ParseError{what: "JSON unmarshal", err: err}
	}

	return verification, nil
}
