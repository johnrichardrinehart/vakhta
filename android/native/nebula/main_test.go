package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func mintTestHostCertPEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTbs := &cert.TBSCertificate{
		Version:   cert.Version1,
		Name:      "test-ca",
		IsCA:      true,
		NotBefore: notBefore.Add(-1 * time.Hour),
		NotAfter:  notAfter.Add(1 * time.Hour),
		PublicKey: caPub,
		Curve:     cert.Curve_CURVE25519,
	}
	caCert, err := caTbs.Sign(nil, cert.Curve_CURVE25519, caPriv)
	if err != nil {
		t.Fatalf("sign CA cert: %v", err)
	}

	hostPub := make([]byte, 32)
	if _, err := rand.Read(hostPub); err != nil {
		t.Fatalf("generate host pubkey: %v", err)
	}
	hostTbs := &cert.TBSCertificate{
		Version:   cert.Version1,
		Name:      "test-host",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.78.128.1/16")},
		IsCA:      false,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		PublicKey: hostPub,
		Curve:     cert.Curve_CURVE25519,
	}
	hostCert, err := hostTbs.Sign(caCert, cert.Curve_CURVE25519, caPriv)
	if err != nil {
		t.Fatalf("sign host cert: %v", err)
	}
	pemBytes, err := hostCert.MarshalPEM()
	if err != nil {
		t.Fatalf("marshal host cert PEM: %v", err)
	}
	return string(pemBytes)
}

func configWithCert(t *testing.T, certValue string) *config.C {
	t.Helper()
	c := config.NewC(testLogger())
	yaml := "pki:\n  cert: |\n"
	for _, line := range strings.Split(certValue, "\n") {
		yaml += "    " + line + "\n"
	}
	if !strings.Contains(certValue, "\n") {
		yaml = "pki:\n  cert: " + certValue + "\n"
	}
	if err := c.LoadString(yaml); err != nil {
		t.Fatalf("load config: %v", err)
	}
	return c
}

func TestWaitForCertificateStart_PastNotBeforeReturnsImmediately(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	pem := mintTestHostCertPEM(t, now.Add(-30*time.Second), now.Add(time.Hour))
	c := configWithCert(t, pem)

	var sleeps []time.Duration
	err := waitForCertificateStartWithClock(
		c,
		testLogger(),
		func() time.Time { return now },
		func(d time.Duration) {
			sleeps = append(sleeps, d)
			now = now.Add(d)
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sleeps) != 0 {
		t.Fatalf("expected 0 sleeps, got %d (%v)", len(sleeps), sleeps)
	}
}

func TestWaitForCertificateStart_FutureWithinLimitSleepsAndSucceeds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	pem := mintTestHostCertPEM(t, now.Add(2*time.Second), now.Add(time.Hour))
	c := configWithCert(t, pem)

	var sleeps []time.Duration
	err := waitForCertificateStartWithClock(
		c,
		testLogger(),
		func() time.Time { return now },
		func(d time.Duration) {
			sleeps = append(sleeps, d)
			now = now.Add(d)
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sleeps) != 1 || sleeps[0] != 2*time.Second {
		t.Fatalf("expected single 2s sleep, got %v", sleeps)
	}
}

func TestWaitForCertificateStart_LagExceedsMaxClockLagReturnsErrorWithoutSleeping(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	pem := mintTestHostCertPEM(t, now.Add(6*time.Minute), now.Add(time.Hour))
	c := configWithCert(t, pem)

	var sleeps []time.Duration
	err := waitForCertificateStartWithClock(
		c,
		testLogger(),
		func() time.Time { return now },
		func(d time.Duration) {
			sleeps = append(sleeps, d)
			now = now.Add(d)
		},
	)
	if err == nil {
		t.Fatal("expected error for lag exceeding maxClockLag, got nil")
	}
	if len(sleeps) != 0 {
		t.Fatalf("expected 0 sleeps when lag exceeds limit, got %v", sleeps)
	}
}

func TestWaitForCertificateStart_MultiCertBundlePicksLatestNotBefore(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	older := mintTestHostCertPEM(t, now.Add(-10*time.Second), now.Add(time.Hour))
	newer := mintTestHostCertPEM(t, now.Add(3*time.Second), now.Add(time.Hour))
	bundle := older + newer + "\n"

	certPath := filepath.Join(t.TempDir(), "bundle.crt")
	if err := os.WriteFile(certPath, []byte(bundle), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	c := configWithCert(t, certPath)

	var sleeps []time.Duration
	err := waitForCertificateStartWithClock(
		c,
		testLogger(),
		func() time.Time { return now },
		func(d time.Duration) {
			sleeps = append(sleeps, d)
			now = now.Add(d)
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sleeps) != 1 || sleeps[0] != 3*time.Second {
		t.Fatalf("expected single 3s sleep for latest NotBefore, got %v", sleeps)
	}
}

func TestWaitForCertificateStart_UnreadableOrCorruptDelegatesToNebula(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	cases := []struct {
		name string
		val  string
	}{
		{
			name: "missing file path",
			val:  filepath.Join(t.TempDir(), "does-not-exist.crt"),
		},
		{
			name: "corrupt PEM",
			val:  "-----BEGIN NEBULA CERTIFICATE-----\nnot-valid-base64!!!\n-----END NEBULA CERTIFICATE-----\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := configWithCert(t, tc.val)
			var sleeps []time.Duration
			err := waitForCertificateStartWithClock(
				c,
				testLogger(),
				func() time.Time { return now },
				func(d time.Duration) { sleeps = append(sleeps, d) },
			)
			if err != nil {
				t.Fatalf("expected nil (delegate error to nebula.Main), got %v", err)
			}
			if len(sleeps) != 0 {
				t.Fatalf("expected 0 sleeps, got %v", sleeps)
			}
		})
	}
}
