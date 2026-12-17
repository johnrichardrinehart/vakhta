// Static Nebula runner for Android VpnService inherited TUN fds.
// Compiled inside slackhq/nebula's Go module with CGO_ENABLED=0 GOOS=linux GOARCH=arm64
// so it uses Android's pre-configured VpnService TUN fd without netlink or CAP_NET_ADMIN.
package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
)

type androidFdTun struct {
	io.ReadWriteCloser
	vpnNetworks []netip.Prefix
}

func (t *androidFdTun) Activate() error { return nil }
func (t *androidFdTun) Networks() []netip.Prefix { return t.vpnNetworks }
func (t *androidFdTun) Name() string { return "nebula.vakhta" }
func (t *androidFdTun) RoutesFor(netip.Addr) routing.Gateways { return nil }
func (t *androidFdTun) Queues(int) ([]tio.Queue, error) {
	return []tio.Queue{tio.NewSingleQueue(t, 65535)}, nil
}

// maxClockLag bounds the wait for a host certificate that starts after the device clock.
// nebula-cert makes a certificate valid from the second it signs it, and Android corrects its
// clock only after the clock drifts by 2 s. A fresh certificate can thus be "expired" on the
// device for a short time, and nebula refuses to start with it.
const maxClockLag = 5 * time.Minute

// waitForCertificateStart blocks until the device clock reaches the latest NotBefore time across
// all host certificates in pki.cert. It returns an error when the device clock is behind by more
// than maxClockLag.
func waitForCertificateStart(c *config.C, logger *slog.Logger) error {
	return waitForCertificateStartWithClock(c, logger, time.Now, time.Sleep)
}

func waitForCertificateStartWithClock(
	c *config.C,
	logger *slog.Logger,
	nowFn func() time.Time,
	sleepFn func(time.Duration),
) error {
	raw := c.GetString("pki.cert", "")
	if !strings.Contains(raw, "-----BEGIN") {
		b, err := os.ReadFile(raw)
		if err != nil {
			// nebula.Main reports a missing or unreadable certificate.
			return nil
		}
		raw = string(b)
	}
	var latestStart time.Time
	scanner := cert.NewPEMScanner(strings.NewReader(raw))
	for scanner.Scan() {
		crt, _, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if err != nil {
			// nebula.Main reports an invalid certificate.
			return nil
		}
		if crt.NotBefore().After(latestStart) {
			latestStart = crt.NotBefore()
		}
	}
	if scanner.Err() != nil || latestStart.IsZero() {
		return nil
	}
	warned := false
	for {
		lag := latestStart.Sub(nowFn())
		if lag <= 0 {
			return nil
		}
		if lag > maxClockLag {
			return fmt.Errorf(
				"device clock is %s behind the host certificate start time; turn on automatic date and time",
				lag.Round(time.Second),
			)
		}
		if !warned {
			logger.Warn("Device clock is behind the host certificate start time; waiting", "lag", lag.Round(time.Millisecond))
			warned = true
		}
		sleepFn(lag)
	}
}

func main() {
	cfgPath := flag.String("config", "", "Path to Nebula YAML config")
	tunFd := flag.Int("tun-fd", -1, "Inherited Android VpnService TUN file descriptor")
	flag.Parse()

	if *cfgPath == "" || *tunFd < 0 {
		fmt.Fprintf(os.Stderr, "usage: vakhta-nebula-android -config <path> -tun-fd <fd>\n")
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	c := config.NewC(logger)
	if err := c.Load(*cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "failed to load nebula config: %v\n", err)
		os.Exit(1)
	}

	if err := waitForCertificateStart(c, logger); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start nebula: %v\n", err)
		os.Exit(1)
	}

	fd := *tunFd
	factory := func(_ *config.C, _ *slog.Logger, vpnNetworks []netip.Prefix, _ int) (overlay.Device, error) {
		f := os.NewFile(uintptr(fd), "/dev/net/tun")
		if f == nil {
			return nil, fmt.Errorf("invalid tun fd %d", fd)
		}
		return &androidFdTun{
			ReadWriteCloser: f,
			vpnNetworks:     vpnNetworks,
		}, nil
	}

	ctrl, err := nebula.Main(c, false, "vakhta-android", logger, factory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start nebula: %v\n", err)
		os.Exit(1)
	}

	ctrl.Start()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	ctrl.Stop()
}
