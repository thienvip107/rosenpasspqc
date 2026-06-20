// SPDX-FileCopyrightText: 2026 A05 Team
// SPDX-License-Identifier: Apache-2.0

package rosenpass

import (
	"os"
	"os/exec"
	"sync"
	"testing"
)

func TestFailSecureEmptyPepper(t *testing.T) {
	if os.Getenv("BE_FAIL_SECURE_TEST_EMPTY") == "1" {
		os.Setenv("A05_TEST_MODE", "false") // Disable test fallback
		os.Setenv("A05_SECRET_PEPPER", "")
		getA05Pepper()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestFailSecureEmptyPepper")
	cmd.Env = append(os.Environ(), "BE_FAIL_SECURE_TEST_EMPTY=1")
	err := cmd.Run()
	if e, ok := err.(*exec.ExitError); ok && !e.Success() {
		// Expect exit code -1 (which shows up as non-success)
		return
	}
	t.Fatalf("process ran with empty pepper and did not exit with failure: %v", err)
}

func TestFailSecureShortPepper(t *testing.T) {
	if os.Getenv("BE_FAIL_SECURE_TEST_SHORT") == "1" {
		os.Setenv("A05_TEST_MODE", "false") // Disable test fallback
		os.Setenv("A05_SECRET_PEPPER", "too-short-pepper-12345")
		getA05Pepper()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestFailSecureShortPepper")
	cmd.Env = append(os.Environ(), "BE_FAIL_SECURE_TEST_SHORT=1")
	err := cmd.Run()
	if e, ok := err.(*exec.ExitError); ok && !e.Success() {
		return
	}
	t.Fatalf("process ran with short pepper and did not exit with failure: %v", err)
}

func TestApplyA05SovereignShield(t *testing.T) {
	// Set test mode env vars
	os.Setenv("A05_TEST_MODE", "true")
	os.Setenv("A05_SECRET_PEPPER", "A05-Sovereign-Secret-Pepper-2026-SuperSecure")
	defer os.Unsetenv("A05_TEST_MODE")
	defer os.Unsetenv("A05_SECRET_PEPPER")

	// Force once block reset for testing
	a05PepperOnce = sync.Once{}
	a05Pepper = nil

	sharedSecret := []byte("Standard-Kyber-MLKEM-Negotiated-Shared-Secret-32Bytes!")
	
	// Apply shield
	derivedKey := ApplyA05SovereignShield(sharedSecret)

	// Verify key constraints
	if len(derivedKey) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(derivedKey))
	}

	// Verify output is not equal to raw input
	if string(derivedKey[:]) == string(sharedSecret) {
		t.Error("ApplyA05SovereignShield returned raw unmodified sharedSecret (KDF mix failed)")
	}
}

func TestSovereignOutputIndependence(t *testing.T) {
	sharedSecret := []byte("Common-Kyber-MLKEM-Negotiated-Shared-Secret-32Bytes!")

	// 1. Compute with Pepper A
	os.Setenv("A05_TEST_MODE", "true")
	os.Setenv("A05_SECRET_PEPPER", "A05-Sovereign-Secret-Pepper-AAAAA-2026-SuperSecure")
	a05PepperOnce = sync.Once{}
	a05Pepper = nil
	keyA := ApplyA05SovereignShield(sharedSecret)

	// 2. Compute with Pepper B
	os.Setenv("A05_TEST_MODE", "true")
	os.Setenv("A05_SECRET_PEPPER", "A05-Sovereign-Secret-Pepper-BBBBB-2026-SuperSecure")
	a05PepperOnce = sync.Once{}
	a05Pepper = nil
	keyB := ApplyA05SovereignShield(sharedSecret)

	// Clean up
	os.Unsetenv("A05_TEST_MODE")
	os.Unsetenv("A05_SECRET_PEPPER")

	// Verify different peppers produce different keys
	if keyA == keyB {
		t.Error("Sovereign shield output independence check failed: same output generated for different secret peppers")
	}
}
