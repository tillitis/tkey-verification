// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/tillitis/tkey-verification/internal/sigsum"
	sumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	token "sigsum.org/sigsum-go/pkg/submit-token"
)

type headerTransport struct {
	next    http.RoundTripper
	lock    sync.Mutex
	headers []string
}

func (h *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/add-leaf") {
		h.lock.Lock()
		h.headers = append(h.headers, req.Header.Get(token.HeaderName))
		h.lock.Unlock()
	}

	resp, err := h.next.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return resp, nil
}

func testLog(t *testing.T) sigsum.Log {
	t.Helper()

	policyStr, err := os.ReadFile("testdata/policy")
	if err != nil {
		t.Fatal(err)
	}

	var log sigsum.Log
	if err := log.FromString(TestSigsumConf, string(policyStr)); err != nil {
		t.Fatal(err)
	}

	return log
}

func TestSubmitSendsTokens(t *testing.T) {
	log := testLog(t)

	pub, signer, err := sumcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := sigsum.MakeTokens(signer, "sigsum.tillitis.se", log.Policy)
	if err != nil {
		t.Fatal(err)
	}

	transport := &headerTransport{next: ts.NewFakeTransport()}
	submit := SigsumSubmit{
		submDir:     t.TempDir(),
		doneSubmDir: t.TempDir(),
		verDir:      t.TempDir(),
		log:         log,
		tokens:      &tokens,
		HTTPClient:  &http.Client{Transport: transport},
	}

	fn := "0001020304050607"
	copyFile(path.Join(submit.submDir, fn), "testdata/0001020304050607-subm-valid")

	if err := submit.processSubmissionFile(fn); err != nil {
		t.Fatal(err)
	}

	if len(transport.headers) == 0 {
		t.Fatal("no add-leaf request")
	}

	logKey := log.Policy.GetLogsWithUrl()[0].PublicKey
	for _, h := range transport.headers {
		var header token.SubmitHeader
		if err := header.FromHeader(h); err != nil {
			t.Fatalf("header %q: %v", h, err)
		}
		if header.Domain != "sigsum.tillitis.se" {
			t.Errorf("domain %q", header.Domain)
		}
		if err := token.VerifyToken(&pub, &logKey, &header.Token); err != nil {
			t.Errorf("token: %v", err)
		}
	}
}

func TestReadTokens(t *testing.T) {
	log := testLog(t)
	dir := t.TempDir()

	_, signer, _ := sumcrypto.NewKeyPair()
	tokens, err := sigsum.MakeTokens(signer, "sigsum.tillitis.se", log.Policy)
	if err != nil {
		t.Fatal(err)
	}

	good := path.Join(dir, "good")
	f, err := os.Create(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	f.Close()

	if _, err := readTokens(good, log); err != nil {
		t.Errorf("good tokens: %v", err)
	}

	other, _, _ := sumcrypto.NewKeyPair()
	wrongLog := path.Join(dir, "wrong-log")
	content := fmt.Sprintf("domain sigsum.tillitis.se\nkey %x\ntoken %x %x\n",
		tokens.Key[:], sumcrypto.HashBytes(other[:]), make([]byte, 64))
	if err := os.WriteFile(wrongLog, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokens(wrongLog, log); err == nil {
		t.Error("tokens without one for the policy's log accepted")
	}

	if _, err := readTokens(path.Join(dir, "missing"), log); err == nil {
		t.Error("missing file accepted")
	}
}
