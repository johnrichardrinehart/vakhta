package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var _ datasource.DataSource = &ComputeCatalogDataSource{}

type ComputeCatalogDataSource struct {
	client *client.Client
}

type ComputeCatalogDataSourceModel struct {
	TargetIDs                 types.List `tfsdk:"target_ids"`
	GoldenImageIDs            types.List `tfsdk:"golden_image_ids"`
	ConfiguredCloudDrivers    types.List `tfsdk:"configured_cloud_drivers"`
	TailscaleBrokerConfigured types.Bool `tfsdk:"tailscale_broker_configured"`
	OpenBaoSSHCAConfigured    types.Bool `tfsdk:"openbao_ssh_ca_configured"`
	NixbuildConfigured        types.Bool `tfsdk:"nixbuild_configured"`
}

func NewComputeCatalogDataSource() datasource.DataSource {
	return &ComputeCatalogDataSource{}
}

func (d *ComputeCatalogDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_compute_catalog"
}

func (d *ComputeCatalogDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads the live compute catalog summary from vakhtad (/v1/compute/catalog).",
		Attributes: map[string]schema.Attribute{
			"target_ids": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
			},
			"golden_image_ids": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
			},
			"configured_cloud_drivers": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
			},
			"tailscale_broker_configured": schema.BoolAttribute{Computed: true},
			"openbao_ssh_ca_configured":   schema.BoolAttribute{Computed: true},
			"nixbuild_configured":         schema.BoolAttribute{Computed: true},
		},
	}
}

func (d *ComputeCatalogDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cli, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type", fmt.Sprintf("Expected *client.Client, got %T", req.ProviderData))
		return
	}
	d.client = cli
}

func (d *ComputeCatalogDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	cat, err := d.client.GetCatalog(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read vakhta compute catalog", err.Error())
		return
	}

	targetIDs := make([]string, 0, len(cat.Targets))
	for _, t := range cat.Targets {
		targetIDs = append(targetIDs, t.TargetID)
	}
	imageIDs := make([]string, 0, len(cat.GoldenImages))
	for _, img := range cat.GoldenImages {
		imageIDs = append(imageIDs, img.ImageID)
	}

	tList, diags := types.ListValueFrom(ctx, types.StringType, targetIDs)
	resp.Diagnostics.Append(diags...)
	iList, diags := types.ListValueFrom(ctx, types.StringType, imageIDs)
	resp.Diagnostics.Append(diags...)
	dList, diags := types.ListValueFrom(ctx, types.StringType, cat.ConfiguredCloudDrivers)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	state := ComputeCatalogDataSourceModel{
		TargetIDs:                 tList,
		GoldenImageIDs:            iList,
		ConfiguredCloudDrivers:    dList,
		TailscaleBrokerConfigured: types.BoolValue(cat.TailscaleBrokerConfigured),
		OpenBaoSSHCAConfigured:    types.BoolValue(cat.OpenBaoSSHCAConfigured),
		NixbuildConfigured:        types.BoolValue(cat.NixbuildConfigured),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
