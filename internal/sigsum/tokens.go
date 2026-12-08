// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package sigsum

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	sumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/policy"
	token "sigsum.org/sigsum-go/pkg/submit-token"
)

type Tokens struct {
	Domain string
	Key    sumcrypto.PublicKey
	Tokens map[sumcrypto.Hash]sumcrypto.Signature
}

func MakeTokens(signer sumcrypto.Signer, domain string, p *policy.Policy) (Tokens, error) {
	if err := CheckDomain(domain); err != nil {
		return Tokens{}, err
	}

	t := Tokens{
		Domain: domain,
		Key:    signer.Public(),
		Tokens: map[sumcrypto.Hash]sumcrypto.Signature{},
	}

	for _, log := range p.GetLogsWithUrl() {
		sig, err := token.MakeToken(signer, &log.PublicKey)
		if err != nil {
			return Tokens{}, fmt.Errorf("signing the token for %s: %w", log.URL, err)
		}
		t.Tokens[sumcrypto.HashBytes(log.PublicKey[:])] = sig
	}

	if err := t.Check(p); err != nil {
		return Tokens{}, err
	}

	return t, nil
}

func (t Tokens) Check(p *policy.Policy) error {
	var errs []error

	logs := p.GetLogsWithUrl()
	if len(logs) == 0 {
		return errors.New("the Sigsum policy has no logs")
	}

	for _, log := range logs {
		sig, ok := t.Tokens[sumcrypto.HashBytes(log.PublicKey[:])]
		if !ok {
			errs = append(errs, fmt.Errorf("no submit token for the log %s", log.URL))
			continue
		}
		if err := token.VerifyToken(&t.Key, &log.PublicKey, &sig); err != nil {
			errs = append(errs, fmt.Errorf("the submit token for the log %s: %w", log.URL, err))
		}
	}

	return errors.Join(errs...)
}

func (t Tokens) DNSRecord() string {
	return fmt.Sprintf("%s.%s. IN TXT \"%x\"", token.Label, t.Domain, t.Key[:])
}

func (t Tokens) Signer() sumcrypto.Signer {
	return tokenSigner{t}
}

type tokenSigner struct {
	t Tokens
}

func (s tokenSigner) Public() sumcrypto.PublicKey {
	return s.t.Key
}

func (s tokenSigner) Sign(msg []byte) (sumcrypto.Signature, error) {
	for _, sig := range s.t.Tokens {
		if sumcrypto.Verify(&s.t.Key, msg, &sig) {
			return sig, nil
		}
	}

	return sumcrypto.Signature{}, errors.New("no submit token for this log")
}

func (t Tokens) WriteTo(w io.Writer) (int64, error) {
	var b strings.Builder

	fmt.Fprintf(&b, "# Sigsum submit tokens, see the DNS TXT record at\n")
	fmt.Fprintf(&b, "# %s.%s\n", token.Label, t.Domain)
	fmt.Fprintf(&b, "domain %s\n", t.Domain)
	fmt.Fprintf(&b, "key %x\n", t.Key[:])

	hashes := make([]sumcrypto.Hash, 0, len(t.Tokens))
	for h := range t.Tokens {
		hashes = append(hashes, h)
	}
	sort.Slice(hashes, func(i, j int) bool {
		return string(hashes[i][:]) < string(hashes[j][:])
	})
	for _, h := range hashes {
		sig := t.Tokens[h]
		fmt.Fprintf(&b, "token %x %x\n", h[:], sig[:])
	}

	n, err := io.WriteString(w, b.String())
	if err != nil {
		return int64(n), fmt.Errorf("%w", err)
	}

	return int64(n), nil
}

func ParseTokens(r io.Reader) (Tokens, error) {
	t := Tokens{Tokens: map[sumcrypto.Hash]sumcrypto.Signature{}}
	var haveKey bool

	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Fields(line)
		bad := fmt.Errorf("line %d: expected \"domain DOMAIN\", \"key HEX\" or \"token LOG-KEY-HASH TOKEN\"", lineNo)

		switch {
		case fields[0] == "domain" && len(fields) == 2:
			if t.Domain != "" {
				return Tokens{}, fmt.Errorf("line %d: a second domain", lineNo)
			}
			if err := CheckDomain(fields[1]); err != nil {
				return Tokens{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			t.Domain = fields[1]

		case fields[0] == "key" && len(fields) == 2:
			if haveKey {
				return Tokens{}, fmt.Errorf("line %d: a second key", lineNo)
			}
			key, err := sumcrypto.PublicKeyFromHex(fields[1])
			if err != nil {
				return Tokens{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			t.Key = key
			haveKey = true

		case fields[0] == "token" && len(fields) == 3:
			h, err := sumcrypto.HashFromHex(fields[1])
			if err != nil {
				return Tokens{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			sig, err := sumcrypto.SignatureFromHex(fields[2])
			if err != nil {
				return Tokens{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if _, ok := t.Tokens[h]; ok {
				return Tokens{}, fmt.Errorf("line %d: a second token for log %x", lineNo, h[:])
			}
			t.Tokens[h] = sig

		default:
			return Tokens{}, bad
		}
	}
	if err := scanner.Err(); err != nil {
		return Tokens{}, fmt.Errorf("%w", err)
	}

	if t.Domain == "" {
		return Tokens{}, errors.New("no domain")
	}
	if !haveKey {
		return Tokens{}, errors.New("no key")
	}

	return t, nil
}

func CheckDomain(domain string) error {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || !strings.Contains(domain, ".") {
		return fmt.Errorf("%q isn't a domain name", domain)
	}

	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%q isn't a domain name", domain)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("%q isn't a lower-case domain name", domain)
			}
		}
	}

	return nil
}
