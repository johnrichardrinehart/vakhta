package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrNotFound is returned when vakhtad responds with HTTP 404.
var ErrNotFound = errors.New("vakhta resource not found")

// Config configures the vakhtad HTTP/mTLS API client.
type Config struct {
	Endpoint       string
	CACertFile     string
	CACertPEM      string
	ClientCertFile string
	ClientCertPEM  string
	ClientKeyFile  string
	ClientKeyPEM   string
	SpiffeID       string
	Timeout        time.Duration
}

// Client talks to vakhtad's `/v1/compute/*` control-plane endpoints over HTTPS/mTLS.
type Client struct {
	baseURL  string
	spiffeID string
	http     *http.Client
}

// ComputeProviderConfig is the non-secret OpenBao KV binding persisted in vakhtad.
type ComputeProviderConfig struct {
	Provider       string            `json:"provider"`
	Enabled        bool              `json:"enabled"`
	OpenBaoKVMount string            `json:"openbao_kv_mount"`
	OpenBaoKVPath  string            `json:"openbao_kv_path"`
	Settings       map[string]string `json:"settings"`
}

// ComputeProviderStatus is returned by `/v1/compute/providers/{provider}`.
type ComputeProviderStatus struct {
	Provider            string            `json:"provider"`
	Enabled             bool              `json:"enabled"`
	ConfiguredInOpenBao bool              `json:"configured_in_openbao"`
	DriverActive        bool              `json:"driver_active"`
	OpenBaoKVMount      string            `json:"openbao_kv_mount"`
	OpenBaoKVPath       string            `json:"openbao_kv_path"`
	Settings            map[string]string `json:"settings"`
	LastError           *string           `json:"last_error,omitempty"`
}

// ProviderQuotaConfig controls administrator-enforced limits for one compute provider.
type ProviderQuotaConfig struct {
	Provider              string   `json:"provider"`
	Enabled               bool     `json:"enabled"`
	MaxConcurrentLeases   uint32   `json:"max_concurrent_leases"`
	MaxDailyProvisions    uint32   `json:"max_daily_provisions"`
	MaxTTLSecs            uint64   `json:"max_ttl_secs"`
	DailyBudgetUSDCents   uint64   `json:"daily_budget_usd_cents"`
	MonthlyBudgetUSDCents uint64   `json:"monthly_budget_usd_cents"`
	MaxVCPUsPerInstance   *uint32  `json:"max_vcpus_per_instance,omitempty"`
	AllowedRegions        []string `json:"allowed_regions"`
	AllowedInstanceTypes  []string `json:"allowed_instance_types"`
}

// ProviderQuotaUsage reports rolling utilization and remaining headroom.
type ProviderQuotaUsage struct {
	ActiveLeases                     uint32   `json:"active_leases"`
	ProvisionsLast24h                uint32   `json:"provisions_last_24h"`
	SpendLast24hUSDCents             uint64   `json:"spend_last_24h_usd_cents"`
	SpendLast30dUSDCents             uint64   `json:"spend_last_30d_usd_cents"`
	RemainingConcurrentSlots         uint32   `json:"remaining_concurrent_slots"`
	RemainingDailyProvisions         uint32   `json:"remaining_daily_provisions"`
	RemainingDailyBudgetUSDCents     *uint64  `json:"remaining_daily_budget_usd_cents,omitempty"`
	RemainingMonthlyBudgetUSDCents   *uint64  `json:"remaining_monthly_budget_usd_cents,omitempty"`
	Exhausted                        bool     `json:"exhausted"`
	ExhaustedReasons                 []string `json:"exhausted_reasons"`
}

// ProviderQuotaReport combines config, live usage, and override status.
type ProviderQuotaReport struct {
	Config   ProviderQuotaConfig `json:"config"`
	Usage    ProviderQuotaUsage  `json:"usage"`
	IsCustom bool                `json:"is_custom"`
}

// ComputeTarget represents a preexisting Tier 0, Tier 1, Tier 2, or prod_audit target.
type ComputeTarget struct {
	TargetID          string   `json:"target_id"`
	Tier              string   `json:"tier"`
	Endpoint          string   `json:"endpoint"`
	Port              uint16   `json:"port"`
	DefaultPrincipal  string   `json:"default_principal"`
	AllowedPrincipals []string `json:"allowed_principals"`
	Arch              string   `json:"arch"`
	RAMMiB            uint32   `json:"ram_mib"`
	Enabled           bool     `json:"enabled"`
	Description       string   `json:"description"`
}

// ImageProvenance records reproducible Nix build provenance for golden cloud images.
type ImageProvenance struct {
	ImageID        *string `json:"image_id,omitempty"`
	FlakeRef       string  `json:"flake_ref"`
	DrvPath        string  `json:"drv_path"`
	ToplevelPath   *string `json:"toplevel_path,omitempty"`
	ImageDigest    *string `json:"image_digest,omitempty"`
	CVMMeasurement *string `json:"cvm_measurement,omitempty"`
	BuiltOnTier    *string `json:"built_on_tier,omitempty"`
}

// GoldenImage represents a registered Tier 3 golden cloud image in vakhtad.
type GoldenImage struct {
	ImageID          string          `json:"image_id"`
	Provider         string          `json:"provider"`
	Arch             string          `json:"arch"`
	Description      string          `json:"description"`
	ProviderImageURI string          `json:"provider_image_uri"`
	Provenance       ImageProvenance `json:"provenance"`
}

// ComputeCatalog mirrors `GET /v1/compute/catalog`.
type ComputeCatalog struct {
	Targets                   []ComputeTarget         `json:"targets"`
	GoldenImages              []GoldenImage           `json:"golden_images"`
	ConfiguredCloudDrivers    []string                `json:"configured_cloud_drivers"`
	TailscaleBrokerConfigured bool                    `json:"tailscale_broker_configured"`
	OpenBaoSSHCAConfigured    bool                    `json:"openbao_ssh_ca_configured"`
	NixbuildConfigured        bool                    `json:"nixbuild_configured"`
	ProviderQuotas            []ProviderQuotaReport   `json:"provider_quotas"`
	ConfiguredProviders       []ComputeProviderStatus `json:"configured_providers"`
}

func readPEM(pemStr, filePath string) ([]byte, error) {
	if strings.TrimSpace(pemStr) != "" {
		return []byte(pemStr), nil
	}
	if strings.TrimSpace(filePath) != "" {
		return os.ReadFile(strings.TrimSpace(filePath))
	}
	return nil, nil
}

// New constructs a new vakhtad API client with optional mTLS credentials.
func New(cfg Config) (*Client, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, fmt.Errorf("vakhta endpoint is required")
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		return nil, fmt.Errorf("vakhta endpoint must start with http:// or https://: %q", endpoint)
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}

	caBytes, err := readPEM(cfg.CACertPEM, cfg.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	if len(caBytes) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("parse CA certificate PEM: no valid certificates found")
		}
		tlsConfig.RootCAs = pool
	}

	certBytes, err := readPEM(cfg.ClientCertPEM, cfg.ClientCertFile)
	if err != nil {
		return nil, fmt.Errorf("read client certificate: %w", err)
	}
	keyBytes, err := readPEM(cfg.ClientKeyPEM, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read client key: %w", err)
	}
	if len(certBytes) > 0 || len(keyBytes) > 0 {
		if len(certBytes) == 0 || len(keyBytes) == 0 {
			return nil, fmt.Errorf("both client certificate and client key must be provided for mTLS")
		}
		pair, err := tls.X509KeyPair(certBytes, keyBytes)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return &Client{
		baseURL:  endpoint,
		spiffeID: strings.TrimSpace(cfg.SpiffeID),
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.spiffeID != "" {
		req.Header.Set("X-SPIFFE-ID", c.spiffeID)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", ErrNotFound, strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("vakhtad %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}

func (c *Client) GetCatalog(ctx context.Context) (*ComputeCatalog, error) {
	var out ComputeCatalog
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/catalog", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListQuotas(ctx context.Context) ([]ProviderQuotaReport, error) {
	var out []ProviderQuotaReport
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/quotas", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) GetQuota(ctx context.Context, provider string) (*ProviderQuotaReport, error) {
	var out ProviderQuotaReport
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/quotas/"+url.PathEscape(provider), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutQuota(ctx context.Context, cfg ProviderQuotaConfig) (*ProviderQuotaReport, error) {
	if cfg.AllowedRegions == nil {
		cfg.AllowedRegions = []string{}
	}
	if cfg.AllowedInstanceTypes == nil {
		cfg.AllowedInstanceTypes = []string{}
	}
	var out ProviderQuotaReport
	if err := c.doJSON(ctx, http.MethodPut, "/v1/compute/quotas/"+url.PathEscape(cfg.Provider), cfg, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteQuota(ctx context.Context, provider string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/compute/quotas/"+url.PathEscape(provider), nil, nil)
}

func (c *Client) GetProvider(ctx context.Context, provider string) (*ComputeProviderStatus, error) {
	var out ComputeProviderStatus
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/providers/"+url.PathEscape(provider), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutProvider(ctx context.Context, cfg ComputeProviderConfig) (*ComputeProviderStatus, error) {
	if cfg.Settings == nil {
		cfg.Settings = map[string]string{}
	}
	var out ComputeProviderStatus
	if err := c.doJSON(ctx, http.MethodPut, "/v1/compute/providers/"+url.PathEscape(cfg.Provider), cfg, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteProvider(ctx context.Context, provider string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/compute/providers/"+url.PathEscape(provider), nil, nil)
}

func (c *Client) GetTarget(ctx context.Context, targetID string) (*ComputeTarget, error) {
	var out ComputeTarget
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/targets/"+url.PathEscape(targetID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutTarget(ctx context.Context, target ComputeTarget) (*ComputeTarget, error) {
	if target.AllowedPrincipals == nil {
		target.AllowedPrincipals = []string{}
	}
	var out ComputeTarget
	if err := c.doJSON(ctx, http.MethodPut, "/v1/compute/targets/"+url.PathEscape(target.TargetID), target, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteTarget(ctx context.Context, targetID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/compute/targets/"+url.PathEscape(targetID), nil, nil)
}

func (c *Client) GetGoldenImage(ctx context.Context, imageID string) (*GoldenImage, error) {
	var out GoldenImage
	if err := c.doJSON(ctx, http.MethodGet, "/v1/compute/images/"+url.PathEscape(imageID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutGoldenImage(ctx context.Context, img GoldenImage) (*GoldenImage, error) {
	var out GoldenImage
	if err := c.doJSON(ctx, http.MethodPut, "/v1/compute/images/"+url.PathEscape(img.ImageID), img, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteGoldenImage(ctx context.Context, imageID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/compute/images/"+url.PathEscape(imageID), nil, nil)
}
