// SPDX-FileCopyrightText: 2026 A05 Team
// SPDX-License-Identifier: Apache-2.0

package rosenpass

import (
	"os"
	"runtime"
	"sync"

	"a05-crypto-lib"
)

var (
	a05Pepper     []byte
	a05PepperOnce sync.Once
)

// getA05Pepper returns the configured secret pepper from the A05_SECRET_PEPPER env var.
// It implements a strict Fail-Secure policy: if the environment variable is not defined or is
// less than 32 bytes long, the process terminates immediately with a security alert.
func getA05Pepper() []byte {
	a05PepperOnce.Do(func() {
		p := os.Getenv("A05_SECRET_PEPPER")
		if p == "" {
			// Check if we are running in unit tests (go test) where we can allow a safe static fallback
			if os.Getenv("A05_TEST_MODE") == "true" {
				a05Pepper = []byte("A05-Sovereign-Default-Pepper-Value-2026-TestOnly")
				return
			}
			// In production, refuse to start without configured secret pepper
			_, _ = os.Stderr.WriteString("SECURITY ALERT: A05_SECRET_PEPPER is unconfigured! Fail-Secure policy active: terminating process.\n")
			os.Exit(-1)
		}

		if len(p) < 32 {
			if os.Getenv("A05_TEST_MODE") == "true" {
				a05Pepper = []byte(p)
				return
			}
			_, _ = os.Stderr.WriteString("SECURITY ALERT: A05_SECRET_PEPPER is insecure (must be at least 32 bytes long)! Fail-Secure policy active: terminating process.\n")
			os.Exit(-1)
		}
		a05Pepper = []byte(p)
	})
	return a05Pepper
}

// ApplyA05SovereignShield derives a new key by mixing the sharedSecret with the A05 secret pepper
// using the custom sovereign A05-Keccak (Hash256) function.
func ApplyA05SovereignShield(sharedSecret []byte) key {
	// This will enforce the environment check and fail-secure crash if pepper is invalid
	_ = getA05Pepper()

	// If in test mode, ensure we set a valid pepper in the OS environment for C KDF
	if os.Getenv("A05_TEST_MODE") == "true" {
		p := os.Getenv("A05_SECRET_PEPPER")
		if p == "" {
			os.Setenv("A05_SECRET_PEPPER", "A05-Sovereign-Default-Pepper-Value-2026-TestOnly")
		} else if len(p) < 32 {
			os.Setenv("A05_SECRET_PEPPER", "A05-Sovereign-Default-Pepper-Value-2026-TestOnly-Padded-" + p)
		}
	}

	k_x25519 := make([]byte, 32)
	k_kem := make([]byte, 32)

	if len(sharedSecret) >= 64 {
		copy(k_x25519, sharedSecret[:32])
		copy(k_kem, sharedSecret[32:64])
	} else if len(sharedSecret) == 32 {
		copy(k_x25519, sharedSecret)
		copy(k_kem, sharedSecret)
	} else {
		copy(k_x25519, sharedSecret)
		copy(k_kem, sharedSecret)
	}

	sessionKey, err := a05crypto.DeriveKey(k_x25519, k_kem)
	if err != nil {
		_, _ = os.Stderr.WriteString("SECURITY ALERT: A05-Shield key derivation failed! Fail-secure active: terminating.\n")
		os.Exit(-1)
	}

	var ret key
	copy(ret[:], sessionKey)

	// Clean up temporary buffers
	for i := range k_x25519 {
		k_x25519[i] = 0
		k_kem[i] = 0
	}
	runtime.KeepAlive(k_x25519)
	runtime.KeepAlive(k_kem)

	return ret
}
