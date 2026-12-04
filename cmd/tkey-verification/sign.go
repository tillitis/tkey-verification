// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tillitis/tkey-verification/internal/appbins"
	"github.com/tillitis/tkey-verification/internal/firmware"
	"github.com/tillitis/tkey-verification/internal/sigsum"
	"github.com/tillitis/tkey-verification/internal/ssh"
	"github.com/tillitis/tkey-verification/internal/submission"
	"github.com/tillitis/tkey-verification/internal/tkey"
	"github.com/tillitis/tkey-verification/internal/util"
	"github.com/tillitis/tkeyclient"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/requests"
	"sigsum.org/sigsum-go/pkg/types"
)

type Message struct {
	udi    tkey.UDI
	pubKey []byte
	fw     firmware.Firmware
}

// sign is the main function of the "sign" command.
//
// sign loads the submission app into the submission device, then
// loads the authentication app into the device to authenticate and
// requests its public key. It challenges the latter to make it prove
// that it has the corresponding private key, then builds a message to
// sign with the submission device.
//
// It then writes a file for later submission in the Sigsum
// transparency log with the tkey-sigsum-submit command.
//
// sign automatically detects the devices used: One submission device,
// one device to authenticate.
//
// The USB serial of the submission device needs to be in the
// configuration conf.ActiveSerial. The resulting public key of
// loading the device app conf.AuthAppBin needs to match
// the public key in conf.SubmitKey.
func sign(conf Conf, verbose bool) error {
	// Find the TKey serial ports to use, the submission port and the authenticate port.
	subPort, authPort, err := getTKeys(conf.ActiveSerial, conf.IgnoreSerials)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	submitDev, err := newSubmitDevice(subPort.DevPath, conf.SubmitKey)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	defer submitDev.tk.Close()

	// Authenticate the new device by loading a signer app,
	// getting its public key, and challenging it, thus proving
	// that it contains the corresponding private key.
	fmt.Printf("Authenticating %v on %v\n", authPort.SerialNumber, authPort.DevPath)
	message, err := authDevice(Device{authPort.DevPath, tkeyclient.SerialSpeed}, conf.AuthAppBin, conf.Firmwares, verbose)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	// Create a Sigsum submission file by signing the message with
	// the submit device.
	h := conf.AuthAppBin.Hash()
	le.Printf("Going to sign for TKey with UDI:%s(BE) apptag:%s apphash:%0x…\n", hex.EncodeToString(message.udi.Bytes), conf.AuthAppBin.Tag, h[:16])

	leafReq, err := submitDev.Sign(message)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	if err := writeSubmissionFile(signaturesDir, conf.AuthAppBin, message, leafReq); err != nil {
		return fmt.Errorf("writing submission file: %w", err)
	}

	return nil
}

func authDevice(dev Device, appBin appbins.AppBin, firmwares firmware.Firmwares, verbose bool) (Message, error) {
	var message Message

	// Load the app
	tk, err := tkey.NewTKey(dev.Path, dev.Speed, verbose)
	if err != nil {
		return message, fmt.Errorf("%w", err)
	}

	defer tk.Close()

	pubKey, err := tk.LoadSigner(appBin.Bin)
	if err != nil {
		return message, fmt.Errorf("%w", err)
	}
	le.Printf("TKey UDI: %s\n", tk.Udi.String())

	// Authenticate against pubkey
	err = tk.Challenge(pubKey)
	if err != nil {
		return message, fmt.Errorf("challenge/response failed: %w", err)
	}

	// Verify the firmware
	fw, err := verifyFirmwareHash(*tk, firmwares)
	if err != nil {
		return message, fmt.Errorf("%w", err)
	}
	le.Printf("TKey firmware with size:%d and verified hash:%0x…\n", fw.Size, fw.Hash[:16])

	message.udi = tk.Udi
	message.pubKey = pubKey
	message.fw = fw

	return message, nil
}

type submitDevice struct {
	tk        *tkey.TKey
	submitKey *sigsum.PubKey
}

func newSubmitDevice(path string, submitKey *sigsum.PubKey) (*submitDevice, error) {
	var sDevice submitDevice

	// Load the vendor signing app, if necessary.
	le.Printf("Loading device app built from %s ...\n", submitKey.AppBin.String())
	tk, err := tkey.NewTKey(path, tkeyclient.SerialSpeed, false)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	foundPubKey, err := tk.MaybeLoadSigner(submitKey.AppBin.Bin)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	// Check that the derived public key is indeed our configured
	// submit key.
	if !bytes.Equal(submitKey.Key[:], foundPubKey) {
		le.Printf("TKey pubkey does not match active embedded pubkey\nExpected: %v\nReceived: %v\n",
			ssh.FormatPublicEd25519(submitKey.Key),
			ssh.FormatPublicEd25519(ssh.PublicKey(foundPubKey)))
		return nil, errors.New("configured key does not match embedded key")
	}

	sDevice.tk = tk
	sDevice.submitKey = submitKey

	return &sDevice, nil
}

func (s *submitDevice) Sign(message Message) (requests.Leaf, error) {
	le.Printf("Sigsum signing: %s\n", s.submitKey.String())

	byteMessage, err := util.BuildMessage(message.udi.Bytes, message.fw.Hash[:], message.pubKey)
	if err != nil {
		return requests.Leaf{}, fmt.Errorf("%w", err)
	}

	signer := TkeySigsumSigner{*s.tk}
	sigsumMsg := sigsumcrypto.HashBytes(byteMessage)
	signature, err := types.SignLeafMessage(signer, sigsumMsg[:])
	if err != nil {
		return requests.Leaf{}, ErrSignFailed
	}

	leafReq := requests.Leaf{Message: sigsumMsg, Signature: signature, PublicKey: signer.Public()}
	_, err = leafReq.Verify()
	if err != nil {
		return leafReq, ErrVerificationFailed
	}

	return leafReq, nil
}

// writeSubmissionFile writes a submission file inside signaturesDir
// with a file containing information about what app was used when
// authenticating the new device and the signed message to be included
// in Sigsum in the form of a leaf request.
func writeSubmissionFile(signaturesDir string, appBin appbins.AppBin, message Message, leafReq requests.Leaf) error {
	if err := os.MkdirAll(signaturesDir, 0o755); err != nil {
		return fmt.Errorf("%w", err)
	}

	// File named after the UDIBE in hex
	fn := fmt.Sprintf("%s/%s", signaturesDir, hex.EncodeToString(message.udi.Bytes))
	if _, err := os.Stat(fn); err == nil || !errors.Is(err, os.ErrNotExist) {
		le.Printf("Signature file %s already exists\n", fn)

		return ErrSigExist
	}

	subm := submission.Submission{
		Timestamp: time.Now().UTC(),
		AppTag:    appBin.Tag,
		AppHash:   appBin.Hash(),
		Request:   leafReq,
	}

	if err := subm.ToFile(fn); err != nil {
		le.Printf("WriteFile %s failed: %v", fn, err)

		return ErrInternal
	}

	le.Printf("Wrote %s\n", fn)

	return nil
}

// Find the submission TKey and the TKey to authenticate
func getTKeys(activeSerial string, ignoreSerials []string) (*tkeyclient.SerialPort, *tkeyclient.SerialPort, error) {
	devices, err := tkeyclient.GetSerialPorts()
	if err != nil {
		return nil, nil, fmt.Errorf("getting devices: %w", err)
	}

	return selectTKeys(devices, activeSerial, ignoreSerials)
}

// selectTKeys picks the submission TKey, with USB serial number
// activeSerial, and the TKey to authenticate, which must be the only
// other TKey whose serial number isn't in ignoreSerials.
func selectTKeys(devices []tkeyclient.SerialPort, activeSerial string, ignoreSerials []string) (*tkeyclient.SerialPort, *tkeyclient.SerialPort, error) {
	var vendorDevs, verDevs []tkeyclient.SerialPort

	for _, d := range devices {
		switch {
		case d.SerialNumber == activeSerial:
			vendorDevs = append(vendorDevs, d)
		case slices.Contains(ignoreSerials, d.SerialNumber):
		default:
			verDevs = append(verDevs, d)
		}
	}

	switch {
	case len(vendorDevs) == 0:
		return nil, nil, fmt.Errorf("no vendor device %v", activeSerial)
	case len(vendorDevs) > 1:
		return nil, nil, fmt.Errorf("more than one vendor device %v", activeSerial)
	case len(verDevs) == 0:
		return nil, nil, errors.New("no device under verification")
	case len(verDevs) > 1:
		var serials []string
		for _, d := range verDevs {
			serials = append(serials, d.SerialNumber)
		}
		return nil, nil, fmt.Errorf("too many devices: more than one device under verification (%s); list TKeys to leave alone in ignoreserials",
			strings.Join(serials, ", "))
	}

	return &vendorDevs[0], &verDevs[0], nil
}
