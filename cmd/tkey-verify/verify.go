// SPDX-FileCopyrightText: 2022 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path"

	"github.com/tillitis/tkey-verification/internal/appbins"
	"github.com/tillitis/tkey-verification/internal/firmware"
	"github.com/tillitis/tkey-verification/internal/sigsum"
	"github.com/tillitis/tkey-verification/internal/ssh"
	"github.com/tillitis/tkey-verification/internal/tkey"
	"github.com/tillitis/tkey-verification/internal/util"
	"github.com/tillitis/tkey-verification/internal/vendorkey"
	"github.com/tillitis/tkey-verification/internal/verification"
	"github.com/tillitis/tkeyclient"
)

const verifyInfoURL = "https://www.tillitis.se/verify"
const vendorID = 0x1337

// Hash of revoked app verisigner-0.0.3
var revokedVerisignerHash = [64]byte{
	0xf8, 0xec, 0xdc, 0xda, 0x53, 0xa2, 0x96, 0x63,
	0x6a, 0x02, 0x97, 0xc2, 0x50, 0xb2, 0x7f, 0xb6,
	0x49, 0x86, 0x06, 0x45, 0x62, 0x6c, 0xc8, 0xad,
	0x93, 0x5e, 0xab, 0xb4, 0xc4, 0x3e, 0xa3, 0xe1,
	0x84, 0x1c, 0x40, 0x30, 0x05, 0x44, 0xfa, 0xde,
	0x41, 0x89, 0xaa, 0x41, 0x43, 0xc1, 0xca, 0x8f,
	0xe8, 0x23, 0x61, 0xe3, 0xd8, 0x74, 0xb4, 0x2b,
	0x0e, 0x24, 0x04, 0x79, 0x3a, 0x17, 0x01, 0x42,
}

// productIDCastorTK11 is the UDI product ID of Castor's TK-1.1, which
// tkeyclient doesn't name yet.
const productIDCastorTK11 = 4

// sigsumFor returns whether a TKey with the UDI product ID productID
// is verified with a Sigsum proof, on Castor, or with a vendor
// signature, on Bellatrix, and false for known if it doesn't know the
// product.
func sigsumFor(productID uint8) (sigsum, known bool) {
	switch productID {
	case tkeyclient.UDIPIDBellatrix:
		return false, true
	case tkeyclient.UDIPIDCastor, productIDCastorTK11:
		return true, true
	}

	return false, false
}

func verifyShowURL(dev Device, verifyBaseURL string) {
	// Connect to a TKey
	tk, err := tkey.NewTKey(dev.Path, dev.Speed, false)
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

	le.Printf("URL to verification data follows on stdout:\n")
	fmt.Printf("%s\n", verifyURL)
	exit(0)
}

// verify verifies a Tkey by:
//
//   - Connecting to the device, retrieving the UDI
//
//   - Fetching the verification file, indexed by the UDI.
//
//   - Load the signer indicated in the verification file, which
//     returns the public key.
//
//   - Doing a challenge/response to prove the signer's identity
//     against the public key we just got.
//
//   - Verify that the device has the expected firmware.
//
//   - Recreates the vendor signed message.
//
//   - Verify the vendor signature over the message.
func verify(dev Device, verbose bool, baseDir string, verifyBaseURL string, useSigsum bool) {
	var firmwares firmware.Firmwares

	firmwares.MustDecodeEmbedded()

	appBins, err := appbins.NewAppBins()
	if err != nil {
		missing(fmt.Sprintf("no embedded device apps: %v", err))
		os.Exit(1)
	}

	var vendorKeys vendorkey.VendorKeys
	if err = vendorKeys.FromEmbedded(appBins); err != nil {
		missing(fmt.Sprintf("no vendor signing public key: %v", err))
		os.Exit(1)
	}

	var log sigsum.Log
	log.MustDecodeEmbedded()

	// Connect to a TKey
	tk, err := tkey.NewTKey(dev.Path, dev.Speed, verbose)
	if err != nil {
		commFailed(err.Error())
		os.Exit(1)
	}

	exit := func(code int) {
		tk.Close()
		os.Exit(code)
	}

	// Possibly reset to firmware
	if err = tk.MaybeResetToFW(); err != nil {
		commFailed(err.Error())
		os.Exit(1)
	}

	if tk.Udi, err = tk.GetUDI(); err != nil {
		commFailed(err.Error())
		os.Exit(1)
	}

	le.Printf("TKey UDI: %s\n", tk.Udi.String())

	if tk.Udi.VendorID != vendorID {
		le.Printf("Unknown Vendor ID: %s", tk.Udi.String())
		exit(1)
	}

	// Castor means we demand a Sigsum proof. Bellatrix means
	// vendor signature. Unless sigsum is forced.
	if !useSigsum {
		var known bool
		if useSigsum, known = sigsumFor(tk.Udi.ProductID); !known {
			// Not sure!
			le.Printf("Unknown Product ID: Don't know if we need signature or Sigsum proof.")
			exit(1)
		}
	}

	var verification verification.Verification

	if baseDir != "" {
		p := path.Join(baseDir, hex.EncodeToString(tk.Udi.Bytes))
		if err = verification.FromFile(p); err != nil {
			commFailed(err.Error())
			exit(1)
		}
	} else {
		// Verify from an URL
		verifyURL := fmt.Sprintf("%s/%s", verifyBaseURL, hex.EncodeToString(tk.Udi.Bytes))

		if verbose {
			le.Printf("Fetching verification data from %s ...\n", verifyURL)
		}

		if err = verification.FromURL(verifyURL); err != nil {
			commFailed(err.Error())
			exit(1)
		}
	}

	if verbose {
		le.Printf("Verification data was created %s\n", verification.Timestamp)
	}

	// Find the right app to run
	appBin, ok := appBins.Bins[verification.AppHash]
	if !ok {
		if bytes.Equal(verification.AppHash[:], revokedVerisignerHash[:]) {
			le.Printf("ERROR: Support for verifying this TKey is dropped due to a vulnerability, see Security Bulletin 261208-1\nTo verify this TKey use version 1.0.0.\n")
			exit(1)
		}

		notFound("app digest")
		exit(1)
	}

	pubKey, err := tk.LoadSigner(appBin.Bin)
	if err != nil {
		commFailed(err.Error())
		exit(1)
	}

	// Check device identity
	if err = tk.Challenge(pubKey); err != nil {
		verificationFailed("challenge/response failed")
		exit(1)
	}

	// Check we have the right firmware.
	expectedFW, err := firmwares.GetFirmware(tk.Udi)
	if err != nil {
		verificationFailed("unexpected firmware")
		exit(1)
	}

	fwHash, err := tk.GetFirmwareHash(expectedFW.Size)
	if err != nil {
		commFailed("couldn't get firmware digest from TKey")
		exit(1)
	}

	if !bytes.Equal(expectedFW.Hash[:], fwHash) {
		le.Printf("TKey does not have expected firmware hash %0x…, but instead %0x…", expectedFW.Hash[:16], fwHash[:16])
		verificationFailed("unexpected firmware")
		exit(1)
	}

	if verbose {
		le.Printf("TKey firmware was verified, size:%d hash:%0x…\n", expectedFW.Size, expectedFW.Hash[:16])
	}

	// Recreate message the vendor signed
	msg, err := util.BuildMessage(tk.Udi.Bytes, expectedFW.Hash[:], pubKey)
	if err != nil {
		parseFailure(err.Error())
		exit(1)
	}

	// Verify the vendor signature or Sigsum proof over the
	// recreated message.
	if verification.IsProof() {
		if useSigsum {
			submitKey, err := verification.VerifyProof(msg, log)
			if err != nil {
				verificationFailed(err.Error())
				exit(1)
			}

			le.Printf("Verified Sigsum proof. Submit key: %s\n", ssh.FormatPublicEd25519(submitKey.Key))
		} else {
			// Strange. Exit.
			verificationFailed("Expected vendor signature but got a Sigsum proof")
			exit(1)
		}
	} else {
		if useSigsum {
			// Strange. Exit.
			verificationFailed("Sigsum proof required but not available")
			exit(1)
		}

		verifiedWith, err := verification.VerifySig(msg, vendorKeys)
		if err != nil {
			verificationFailed(err.Error())
			exit(1)
		}

		le.Printf("Verified with vendor key %x\n", verifiedWith.PubKey)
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
	fmt.Printf("It seems tkey-verify is not built correctly.\n")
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
