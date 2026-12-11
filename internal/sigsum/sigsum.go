// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package sigsum

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tillitis/tkey-verification/internal/appbins"
	"github.com/tillitis/tkey-verification/internal/data"
	"github.com/tillitis/tkey-verification/internal/ssh"
	"github.com/tillitis/tkey-verification/internal/util"
	sumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/key"
	"sigsum.org/sigsum-go/pkg/policy"
)

type PubKey struct {
	Name    string
	Key     [ed25519.PublicKeySize]byte // Vendor public key
	Tag     string                      // Name and tag of the device app
	AppHash [sha512.Size]byte           // Hash of app binary used for signing with this key
	AppBin  appbins.AppBin              // The actual device app binary
	Start   time.Time
	End     time.Time
}

func (p PubKey) String() string {
	return fmt.Sprintf("%v using app %v: %x\n  Valid: %v - %v\n", p.Name, p.Tag, p.Key, p.Start.Format(time.RFC3339), p.End.Format(time.RFC3339))
}

type Log struct {
	Keys       map[[ed25519.PublicKeySize]byte]PubKey // key -> PubKey
	SubmitKeys map[sumcrypto.Hash]sumcrypto.PublicKey
	Policy     *policy.Policy
	PolicyName string
}

func (l *Log) String() string {
	var output strings.Builder

	if l.PolicyName != "" {
		fmt.Fprintf(&output, "Policy: %s\n", l.PolicyName)
	}

	output.WriteString("Logs:\n")
	for _, log := range l.Policy.GetLogsWithUrl() {
		fmt.Fprintf(&output, "  - Key: %x\n", log.PublicKey)
		fmt.Fprintf(&output, "    URL: %v\n\n", log.URL)
	}

	output.WriteString("Submit keys:\n")
	for _, key := range l.Keys {
		fmt.Fprintf(&output, "  - %s", key)
	}

	return output.String()
}

// FindSSHKey looks for a public key in SSH format and returns a sigsum.PubKey
func (l *Log) FindSSHKey(sshKey string) (*PubKey, error) {
	keyIndex, err := ssh.ParsePublicEd25519(sshKey)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	submitKey, ok := l.Keys[keyIndex]
	if !ok {
		return nil, fmt.Errorf("submit key indexed by %x not found", sshKey)
	}

	return &submitKey, nil
}

type State int

const (
	sName = iota
	sKey
	sTag
	sAppHash
	sStart
	sEnd
)

func ParseKeys(r io.Reader, appBins appbins.AppBins) (map[[ed25519.PublicKeySize]byte]PubKey, error) {
	var pubkey PubKey
	var state State

	pubKeys := map[[ed25519.PublicKeySize]byte]PubKey{}

	state = sName
	scanner := bufio.NewScanner(r)

	for scanner.Scan() {
		line := scanner.Text()

		// Skip comments or empty lines
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		switch state {
		case sName:
			pubkey.Name = line
			state = sKey

		case sKey:
			pkey, err := key.ParsePublicKey(line)
			if err != nil {
				return nil, fmt.Errorf("%w", err)
			}

			pubkey.Key = pkey
			state = sTag

		case sTag:
			pubkey.Tag = line
			state = sAppHash

		case sAppHash:
			if err := util.DecodeHex(pubkey.AppHash[:], line); err != nil {
				return nil, fmt.Errorf("couldn't decode pubkey app hash: %w", err)
			}

			// Do we have the app?
			app, ok := appBins.Bins[pubkey.AppHash]
			if !ok {
				// App not found.
				return nil, errors.New("app used for key not found")
			}

			pubkey.AppBin = app

			state = sStart

		case sStart:
			startTime, err := time.Parse(time.RFC3339, line)
			if err != nil {
				return nil, fmt.Errorf("couldn't parse key start time: %w", err)
			}

			pubkey.Start = startTime
			state = sEnd

		case sEnd:
			endTime, err := time.Parse(time.RFC3339, line)
			if err != nil {
				return nil, fmt.Errorf("couldn't parse key end time: %w", err)
			}

			pubkey.End = endTime

			// This is the last, store away and reset state to begin again
			pubKeys[pubkey.Key] = pubkey

			state = sName
		default:
			return nil, errors.New("unknown state when parsing keys")
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to parse sigsum keys: %w", err)
	}

	return pubKeys, nil
}

func (l *Log) MustDecodeEmbedded() {
	if err := l.FromNamed(data.SigsumConf, data.PolicyName); err != nil {
		panic(err)
	}
}

func (l *Log) FromNamed(sigsumConf string, policyName string) error {
	if err := l.parseKeys(sigsumConf); err != nil {
		return err
	}

	p, err := policy.BuiltinByName(policyName)
	if err != nil {
		return fmt.Errorf("builtin Sigsum policy %q: %w", policyName, err)
	}

	l.Policy = p
	l.PolicyName = policyName

	return nil
}

func (l *Log) FromString(sigsumConf string, policyStr string) error {
	if err := l.parseKeys(sigsumConf); err != nil {
		return err
	}

	p, err := policy.ParseConfig(bytes.NewBufferString(policyStr))
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	l.Policy = p
	l.PolicyName = ""

	return nil
}

func (l *Log) parseKeys(sigsumConf string) error {
	// Get all our embedded device apps used for vendor signing
	appBins, err := appbins.NewAppBins()
	if err != nil {
		return fmt.Errorf("failed to init embedded device apps: %w", err)
	}

	keys, err := ParseKeys(bytes.NewBufferString(sigsumConf), appBins)
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	l.Keys = keys

	// Transform to Sigsum submitkeys
	l.SubmitKeys = make(map[sumcrypto.Hash]sumcrypto.PublicKey)
	for _, key := range keys {
		l.SubmitKeys[sumcrypto.HashBytes(key.Key[:])] = key.Key
	}

	return nil
}
