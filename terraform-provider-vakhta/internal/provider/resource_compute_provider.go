package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var (
	_ resource.Resource                = &ComputeProviderResource{}
	_ resource.ResourceWithImportState = &ComputeProviderResource{}
)

type ComputeProviderResource struct {
	client *client.Client
}

type ComputeProviderModel struct {
	ProviderName        types.String `tfsdk:"provider_name"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	OpenBaoKVMount      types.String `tfsdk:"openbao_kv_mount"`
	OpenBaoKVPath       types.String `tfsdk:"openbao_kv_path"`
	Settings            types.Map    `tfsdk:"settings"`
	ConfiguredInOpenBao types.Bool   `tfsdk:"configured_in_openbao"`
	DriverActive        types.Bool   `tfsdk:"driver_active"`
	LastError           types.String `tfsdk:"last_error"`
}

func NewComputeProviderResource() resource.Resource {
	return &ComputeProviderResource{}
}

func (r *ComputeProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_compute_provider"
}

func (r *ComputeProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Binds a vakhtad compute provider (tailscale, gce, exe_dev, nixbuild) to its OpenBao KV v2 secret path and non-secret driver settings.",
		Attributes: map[string]schema.Attribute{
			"provider_name": schema.StringAttribute{
				Required:    true,
				Description: "Provider identifier (tailscale, gce, exe_dev, nixbuild).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Whether vakhtad loads and activates this provider driver.",
			},
			"openbao_kv_mount": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("secret"),
				Description: "OpenBao KV v2 mount name (default: secret).",
			},
			"openbao_kv_path": schema.StringAttribute{
				Required:    true,
				Description: "OpenBao KV v2 secret path within openbao_kv_mount (for example vakhta/gcp).",
			},
			"settings": schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Non-secret driver settings (project_id, default_zone_suffix, use_spot_vm, api_base, default_image_uri, tailnet).",
			},
			"configured_in_openbao": schema.BoolAttribute{
				Computed:    true,
				Description: "True when vakhtad successfully read credentials from OpenBao.",
			},
			"driver_active": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the live provider driver is initialized in vakhtad.",
			},
			"last_error": schema.StringAttribute{
				Computed:    true,
				Description: "Last OpenBao hydration or driver initialization error, if any.",
			},
		},
	}
}

func (r *ComputeProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cli, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type", fmt.Sprintf("Expected *client.Client, got %T", req.ProviderData))
		return
	}
	r.client = cli
}

func computeProviderFromStatus(ctx context.Context, prev ComputeProviderModel, status *client.ComputeProviderStatus) ComputeProviderModel {
	out := prev
	out.ProviderName = types.StringValue(status.Provider)
	out.Enabled = types.BoolValue(status.Enabled)
	out.OpenBaoKVMount = types.StringValue(status.OpenBaoKVMount)
	out.OpenBaoKVPath = types.StringValue(status.OpenBaoKVPath)
	out.ConfiguredInOpenBao = types.BoolValue(status.ConfiguredInOpenBao)
	out.DriverActive = types.BoolValue(status.DriverActive)
	if status.LastError != nil && *status.LastError != "" {
		out.LastError = types.StringValue(*status.LastError)
	} else {
		out.LastError = types.StringNull()
	}
	if !prev.Settings.IsNull() || len(status.Settings) > 0 {
		m, _ := types.MapValueFrom(ctx, types.StringType, status.Settings)
		out.Settings = m
	}
	return out
}

func (r *ComputeProviderResource) upsert(ctx context.Context, plan ComputeProviderModel) (ComputeProviderModel, error) {
	settings := map[string]string{}
	if !plan.Settings.IsNull() && !plan.Settings.IsUnknown() {
		if diags := plan.Settings.ElementsAs(ctx, &settings, false); diags.HasError() {
			return plan, fmt.Errorf("invalid settings map")
		}
	}
	status, err := r.client.PutProvider(ctx, client.ComputeProviderConfig{
		Provider:       plan.ProviderName.ValueString(),
		Enabled:        plan.Enabled.ValueBool(),
		OpenBaoKVMount: plan.OpenBaoKVMount.ValueString(),
		OpenBaoKVPath:  plan.OpenBaoKVPath.ValueString(),
		Settings:       settings,
	})
	if err != nil {
		return plan, err
	}
	return computeProviderFromStatus(ctx, plan, status), nil
}

func (r *ComputeProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ComputeProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to configure vakhta compute provider", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ComputeProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ComputeProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	status, err := r.client.GetProvider(ctx, state.ProviderName.ValueString())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read vakhta compute provider", err.Error())
		return
	}
	next := computeProviderFromStatus(ctx, state, status)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *ComputeProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ComputeProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to update vakhta compute provider", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ComputeProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ComputeProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteProvider(ctx, state.ProviderName.ValueString()); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Failed to delete vakhta compute provider", err.Error())
	}
}

func (r *ComputeProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("provider_name"), req, resp)
}
