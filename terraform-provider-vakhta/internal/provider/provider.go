package provider

import (
	"context"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var _ provider.Provider = &VakhtaProvider{}

// VakhtaProvider implements the Terraform provider for vakhtad control planes.
type VakhtaProvider struct {
	version string
}

type VakhtaProviderModel struct {
	Endpoint       types.String `tfsdk:"endpoint"`
	CACertFile     types.String `tfsdk:"ca_cert_file"`
	CACertPEM      types.String `tfsdk:"ca_cert_pem"`
	ClientCertFile types.String `tfsdk:"client_cert_file"`
	ClientCertPEM  types.String `tfsdk:"client_cert_pem"`
	ClientKeyFile  types.String `tfsdk:"client_key_file"`
	ClientKeyPEM   types.String `tfsdk:"client_key_pem"`
	SpiffeID       types.String `tfsdk:"spiffe_id"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &VakhtaProvider{version: version}
	}
}

func (p *VakhtaProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "vakhta"
	resp.Version = p.version
}

func (p *VakhtaProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Declaratively manage vakhtad compute providers, per-provider quotas, preexisting builder/audit targets, and Tier 3 golden images.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "vakhtad control-plane base URL (env: VAKHTA_SERVER_URL, e.g. https://10.77.0.1:8443).",
			},
			"ca_cert_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to the vakhta root CA PEM bundle (env: VAKHTA_TLS_CA).",
			},
			"ca_cert_pem": schema.StringAttribute{
				Optional:    true,
				Description: "Inline PEM-encoded vakhta root CA bundle.",
			},
			"client_cert_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to the administrator mTLS client certificate PEM (env: VAKHTA_TLS_CERT).",
			},
			"client_cert_pem": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Inline PEM-encoded administrator mTLS client certificate.",
			},
			"client_key_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to the administrator mTLS client private key PEM (env: VAKHTA_TLS_KEY).",
			},
			"client_key_pem": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Inline PEM-encoded administrator mTLS client private key.",
			},
			"spiffe_id": schema.StringAttribute{
				Optional:    true,
				Description: "Optional X-SPIFFE-ID header for non-mTLS local testing (env: VAKHTA_SPIFFE_ID).",
			},
		},
	}
}

func firstNonEmpty(tfVal types.String, envKey string) string {
	if !tfVal.IsNull() && !tfVal.IsUnknown() {
		if s := strings.TrimSpace(tfVal.ValueString()); s != "" {
			return s
		}
	}
	return strings.TrimSpace(os.Getenv(envKey))
}

func (p *VakhtaProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data VakhtaProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	endpoint := firstNonEmpty(data.Endpoint, "VAKHTA_SERVER_URL")
	if endpoint == "" {
		resp.Diagnostics.AddError(
			"Missing vakhta endpoint",
			"Set provider attribute `endpoint` or environment variable `VAKHTA_SERVER_URL`.",
		)
		return
	}

	cli, err := client.New(client.Config{
		Endpoint:       endpoint,
		CACertFile:     firstNonEmpty(data.CACertFile, "VAKHTA_TLS_CA"),
		CACertPEM:      strings.TrimSpace(data.CACertPEM.ValueString()),
		ClientCertFile: firstNonEmpty(data.ClientCertFile, "VAKHTA_TLS_CERT"),
		ClientCertPEM:  strings.TrimSpace(data.ClientCertPEM.ValueString()),
		ClientKeyFile:  firstNonEmpty(data.ClientKeyFile, "VAKHTA_TLS_KEY"),
		ClientKeyPEM:   strings.TrimSpace(data.ClientKeyPEM.ValueString()),
		SpiffeID:       firstNonEmpty(data.SpiffeID, "VAKHTA_SPIFFE_ID"),
	})
	if err != nil {
		resp.Diagnostics.AddError("Unable to create vakhta API client", err.Error())
		return
	}

	resp.DataSourceData = cli
	resp.ResourceData = cli
}

func (p *VakhtaProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewComputeProviderResource,
		NewProviderQuotaResource,
		NewComputeTargetResource,
		NewGoldenImageResource,
	}
}

func (p *VakhtaProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewComputeCatalogDataSource,
		NewProviderQuotaReportDataSource,
	}
}
