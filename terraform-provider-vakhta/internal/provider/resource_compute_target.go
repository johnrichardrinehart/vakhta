package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var (
	_ resource.Resource                = &ComputeTargetResource{}
	_ resource.ResourceWithImportState = &ComputeTargetResource{}
)

type ComputeTargetResource struct {
	client *client.Client
}

type ComputeTargetModel struct {
	TargetID          types.String `tfsdk:"target_id"`
	Tier              types.String `tfsdk:"tier"`
	Endpoint          types.String `tfsdk:"endpoint"`
	Port              types.Int64  `tfsdk:"port"`
	DefaultPrincipal  types.String `tfsdk:"default_principal"`
	AllowedPrincipals types.List   `tfsdk:"allowed_principals"`
	Arch              types.String `tfsdk:"arch"`
	RAMMiB            types.Int64  `tfsdk:"ram_mib"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	Description       types.String `tfsdk:"description"`
}

func NewComputeTargetResource() resource.Resource {
	return &ComputeTargetResource{}
}

func (r *ComputeTargetResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_compute_target"
}

func (r *ComputeTargetResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Registers a preexisting Tier 0 (mycelium), Tier 1 (tailscale), Tier 2 (nixbuild), or prod_audit target in vakhtad.",
		Attributes: map[string]schema.Attribute{
			"target_id": schema.StringAttribute{
				Required:    true,
				Description: "Unique target identifier (e.g. framie, neocache-k3s, ts-builder-1).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"tier": schema.StringAttribute{
				Required:    true,
				Description: "Target tier (mycelium, tailscale, nixbuild, cloud, prod_audit).",
			},
			"endpoint": schema.StringAttribute{
				Required:    true,
				Description: "SSH IP address or hostname reachable from spawning hosts.",
			},
			"port": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(22),
				Description: "SSH port (default: 22).",
			},
			"default_principal": schema.StringAttribute{
				Required:    true,
				Description: "Default OpenBao SSH CA principal (e.g. vakhta-builder, neocache-audit).",
			},
			"allowed_principals": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Permitted SSH principals for this target.",
			},
			"arch": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("x86_64-linux"),
				Description: "Nix system architecture (default: x86_64-linux).",
			},
			"ram_mib": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(0),
				Description: "Available memory in MiB.",
			},
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Whether agents can lease this target.",
			},
			"description": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Human-readable target description shown in the compute catalog.",
			},
		},
	}
}

func (r *ComputeTargetResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func targetModelFromAPI(ctx context.Context, prev ComputeTargetModel, t *client.ComputeTarget) ComputeTargetModel {
	out := prev
	out.TargetID = types.StringValue(t.TargetID)
	out.Tier = types.StringValue(t.Tier)
	out.Endpoint = types.StringValue(t.Endpoint)
	out.Port = types.Int64Value(int64(t.Port))
	out.DefaultPrincipal = types.StringValue(t.DefaultPrincipal)
	out.Arch = types.StringValue(t.Arch)
	out.RAMMiB = types.Int64Value(int64(t.RAMMiB))
	out.Enabled = types.BoolValue(t.Enabled)
	out.Description = types.StringValue(t.Description)
	if !prev.AllowedPrincipals.IsNull() || len(t.AllowedPrincipals) > 0 {
		l, _ := types.ListValueFrom(ctx, types.StringType, t.AllowedPrincipals)
		out.AllowedPrincipals = l
	}
	return out
}

func (r *ComputeTargetResource) upsert(ctx context.Context, plan ComputeTargetModel) (ComputeTargetModel, error) {
	var principals []string
	if !plan.AllowedPrincipals.IsNull() && !plan.AllowedPrincipals.IsUnknown() {
		if diags := plan.AllowedPrincipals.ElementsAs(ctx, &principals, false); diags.HasError() {
			return plan, fmt.Errorf("invalid allowed_principals")
		}
	}
	saved, err := r.client.PutTarget(ctx, client.ComputeTarget{
		TargetID:          plan.TargetID.ValueString(),
		Tier:              plan.Tier.ValueString(),
		Endpoint:          plan.Endpoint.ValueString(),
		Port:              uint16(plan.Port.ValueInt64()),
		DefaultPrincipal:  plan.DefaultPrincipal.ValueString(),
		AllowedPrincipals: principals,
		Arch:              plan.Arch.ValueString(),
		RAMMiB:            uint32(plan.RAMMiB.ValueInt64()),
		Enabled:           plan.Enabled.ValueBool(),
		Description:       plan.Description.ValueString(),
	})
	if err != nil {
		return plan, err
	}
	return targetModelFromAPI(ctx, plan, saved), nil
}

func (r *ComputeTargetResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ComputeTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to create vakhta compute target", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ComputeTargetResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ComputeTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.GetTarget(ctx, state.TargetID.ValueString())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read vakhta compute target", err.Error())
		return
	}
	next := targetModelFromAPI(ctx, state, t)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *ComputeTargetResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ComputeTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to update vakhta compute target", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ComputeTargetResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ComputeTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteTarget(ctx, state.TargetID.ValueString()); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Failed to delete vakhta compute target", err.Error())
	}
}

func (r *ComputeTargetResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("target_id"), req, resp)
}
