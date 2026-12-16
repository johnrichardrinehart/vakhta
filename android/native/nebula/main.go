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
	"syscall"

	"github.com/slackhq/nebula"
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
