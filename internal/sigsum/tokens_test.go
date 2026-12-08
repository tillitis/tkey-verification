// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package sigsum

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tillitis/tkey-verification/internal/data"
	sumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/policy"
	token "sigsum.org/sigsum-go/pkg/submit-token"
)

func embeddedPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.BuiltinByName(data.PolicyName)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokens(t *testing.T) {
	p := embeddedPolicy(t)
	pub, signer, err := sumcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	tokens, err := MakeTokens(signer, "sigsum.tillitis.se", p)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens.Tokens) != len(p.GetLogsWithUrl()) {
		t.Errorf("%d tokens for %d logs", len(tokens.Tokens), len(p.GetLogsWithUrl()))
	}

	var buf bytes.Buffer
	if _, err := tokens.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTokens(&buf)
	if err != nil {
		t.Fatalf("%v\n%s", err, buf.String())
	}
	if err := parsed.Check(p); err != nil {
		t.Fatal(err)
	}
	if parsed.Domain != "sigsum.tillitis.se" || parsed.Key != pub {
		t.Errorf("parsed %q %x", parsed.Domain, parsed.Key)
	}

	s := parsed.Signer()
	if s.Public() != pub {
		t.Error("wrong public key")
	}
	for _, log := range p.GetLogsWithUrl() {
		got, err := token.MakeToken(s, &log.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := token.MakeToken(signer, &log.PublicKey)
		if got != want {
			t.Errorf("%s: wrong token", log.URL)
		}
	}
	other, _, _ := sumcrypto.NewKeyPair()
	if _, err := token.MakeToken(s, &other); err == nil {
		t.Error("signed a token for an unknown log")
	}

	if want := `_sigsum_v1.sigsum.tillitis.se. IN TXT "`; !strings.HasPrefix(tokens.DNSRecord(), want) {
		t.Errorf("DNS record %q", tokens.DNSRecord())
	}
}

func TestTokensCheck(t *testing.T) {
	p := embeddedPolicy(t)
	_, signer, _ := sumcrypto.NewKeyPair()
	tokens, err := MakeTokens(signer, "sigsum.tillitis.se", p)
	if err != nil {
		t.Fatal(err)
	}
	first := sumcrypto.HashBytes(p.GetLogsWithUrl()[0].PublicKey[:])

	copyTokens := func() Tokens {
		c := tokens
		c.Tokens = map[sumcrypto.Hash]sumcrypto.Signature{}
		for h, s := range tokens.Tokens {
			c.Tokens[h] = s
		}
		return c
	}

	missing := copyTokens()
	delete(missing.Tokens, first)
	if err := missing.Check(p); err == nil {
		t.Error("missing token accepted")
	}

	tampered := copyTokens()
	sig := tampered.Tokens[first]
	sig[0] ^= 1
	tampered.Tokens[first] = sig
	if err := tampered.Check(p); err == nil {
		t.Error("tampered token accepted")
	}

	wrongKey := copyTokens()
	wrongKey.Key, _, _ = sumcrypto.NewKeyPair()
	if err := wrongKey.Check(p); err == nil {
		t.Error("token with the wrong key accepted")
	}

	extra := copyTokens()
	extra.Tokens[sumcrypto.HashBytes([]byte("an old log"))] = sumcrypto.Signature{}
	if err := extra.Check(p); err != nil {
		t.Errorf("token for a log not in the policy: %v", err)
	}
}

func TestParseTokensErrors(t *testing.T) {
	key := strings.Repeat("ab", 32)
	tok := "token " + strings.Repeat("cd", 32) + " " + strings.Repeat("ef", 64)

	for name, in := range map[string]string{
		"no domain":       "key " + key + "\n" + tok,
		"no key":          "domain sigsum.tillitis.se\n" + tok,
		"two domains":     "domain a.se\ndomain b.se\nkey " + key,
		"two keys":        "domain a.se\nkey " + key + "\nkey " + key,
		"two tokens":      "domain a.se\nkey " + key + "\n" + tok + "\n" + tok,
		"bad key":         "domain a.se\nkey abcd",
		"unknown line":    "domain a.se\nkey " + key + "\nfoo bar",
		"space in domain": "domain a.se b\nkey " + key,
		"upper case":      "domain Sigsum.Tillitis.se\nkey " + key,
		"not a domain":    "domain localhost\nkey " + key,
	} {
		if _, err := ParseTokens(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := ParseTokens(strings.NewReader("# comment\n\ndomain a.se\nkey " + key + "\n" + tok + "\n")); err != nil {
		t.Errorf("valid: %v", err)
	}
}

func TestMakeTokensBadDomain(t *testing.T) {
	_, signer, _ := sumcrypto.NewKeyPair()
	if _, err := MakeTokens(signer, "sigsum.tillitis.se x", embeddedPolicy(t)); err == nil {
		t.Error("bad domain accepted")
	}
}
