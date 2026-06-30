// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/go-piv/piv-go/piv"
)

// pinPolicyWrap mimics how piv-go's pinPolicy() reports a failed slot
// attestation lookup: it wraps the underlying card error with %v (which
// flattens the typed error), and yubikey-agent then re-wraps that with %w.
func pinPolicyWrap(err error) error {
	return fmt.Errorf("failed to prepare private key: %w",
		fmt.Errorf("get attestation cert: %v", err))
}

func TestIsMissingAttestationError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{
			// The exact failure for an imported/non-attestable slot 9a key.
			"imported key, flattened ErrNotFound",
			pinPolicyWrap(piv.ErrNotFound),
			true,
		},
		{
			// Same condition surfaced as the raw card status string.
			"object not found by status word",
			pinPolicyWrap(errors.New("smart card error 6a80: function not supported")),
			true,
		},
		{
			// ErrNotFound preserved in the chain (errors.Is path).
			"wrapped ErrNotFound preserved",
			fmt.Errorf("get attestation cert: %w", piv.ErrNotFound),
			true,
		},
		{
			// A missing certificate (wrong/empty slot) must NOT be swallowed:
			// it has no "get attestation cert" wrapper.
			"missing certificate, no attestation wrapper",
			fmt.Errorf("could not get public key: %w", piv.ErrNotFound),
			false,
		},
		{
			// PIN failures must propagate.
			"pin failure",
			pinPolicyWrap(errors.New("verification failed")),
			false,
		},
		{
			// PC/SC / card connection failures must propagate.
			"card connection failure",
			fmt.Errorf("failed to prepare private key: %w",
				errors.New("connecting to smart card: the smart card cannot be accessed")),
			false,
		},
		{
			// A genuine attestation transport/parse failure (not "object not
			// found") must propagate so it isn't silently ignored.
			"attestation parse failure",
			pinPolicyWrap(errors.New("parsing certificate: x509: malformed certificate")),
			false,
		},
		{
			// Actual signing errors must propagate.
			"signing failure",
			errors.New("signing failed: smart card error 6982: security status not satisfied"),
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isMissingAttestationError(tt.err); got != tt.want {
				t.Errorf("isMissingAttestationError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestAllowMissingAttestationEnv(t *testing.T) {
	const key = "YUBIKEY_AGENT_ALLOW_MISSING_ATTESTATION"
	tests := []struct {
		val  string
		set  bool
		want bool
	}{
		{set: false, want: false},
		{val: "", set: true, want: false},
		{val: "0", set: true, want: false},
		{val: "no", set: true, want: false},
		{val: "1", set: true, want: true},
		{val: "true", set: true, want: true},
		{val: "TRUE", set: true, want: true},
		{val: "yes", set: true, want: true},
		{val: "on", set: true, want: true},
	}
	for _, tt := range tests {
		name := tt.val
		if !tt.set {
			name = "unset"
		}
		t.Run(name, func(t *testing.T) {
			os.Unsetenv(key)
			if tt.set {
				os.Setenv(key, tt.val)
				defer os.Unsetenv(key)
			}
			if got := allowMissingAttestationEnv(); got != tt.want {
				t.Errorf("allowMissingAttestationEnv() with %q = %v, want %v", tt.val, got, tt.want)
			}
		})
	}
}
