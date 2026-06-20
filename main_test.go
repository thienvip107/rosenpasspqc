// SPDX-FileCopyrightText: 2023-2025 Steffen Vogel <post@steffenvogel.de>
// SPDX-License-Identifier: Apache-2.0

package rosenpass_test

import (
	"log/slog"
	"os"
	"testing"
	"time"

	rp "github.com/a05/a05-rosenpass"
)

func TestMain(m *testing.M) {
	opts := &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, opts)))

	// Enable test mode for Fail-Secure pepper checks in tests
	os.Setenv("A05_TEST_MODE", "true")

	// Adjust protocol parameters for tests
	rp.RekeyAfterTimeResponder = 1 * time.Second
	rp.RekeyAfterTimeInitiator = rp.RekeyAfterTimeResponder + time.Second
	rp.RejectAfterTime = 2 * time.Second
	rp.BiscuitEpoch = 3 * time.Second

	m.Run()
}
