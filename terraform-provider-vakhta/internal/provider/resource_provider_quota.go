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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var (
	_ resource.Resource                = &ProviderQuotaResource{}
	_ resource.ResourceWithImportState = &ProviderQuotaResource{}
)

type ProviderQuotaResource struct {
	client *client.Client
}

type ProviderQuotaModel struct {
	ProviderName          types.String `tfsdk:"provider_name"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	MaxConcurrentLeases   types.Int64  `tfsdk:"max_concurrent_leases"`
	MaxDailyProvisions    types.Int64  `tfsdk:"max_daily_provisions"`
	MaxTTLSecs            types.Int64  `tfsdk:"max_ttl_secs"`
	DailyBudgetUSDCents   types.Int64  `tfsdk:"daily_budget_usd_cents"`
	MonthlyBudgetUSDCents types.Int64  `tfsdk:"monthly_budget_usd_cents"`
	MaxVCPUsPerInstance   types.Int64  `tfsdk:"max_vcpus_per_instance"`
	AllowedRegions        types.List   `tfsdk:"allowed_regions"`
	AllowedInstanceTypes  types.List   `tfsdk:"allowed_instance_types"`
	ActiveLeases          types.Int64  `tfsdk:"active_leases"`
	ProvisionsLast24h     types.Int64  `tfsdk:"provisions_last_24h"`
	SpendLast24hUSDCents  types.Int64  `tfsdk:"spend_last_24h_usd_cents"`
	SpendLast30dUSDCents  types.Int64  `tfsdk:"spend_last_30d_usd_cents"`
	Exhausted             types.Bool   `tfsdk:"exhausted"`
}

func NewProviderQuotaResource() resource.Resource {
	return &ProviderQuotaResource{}
}

func (r *ProviderQuotaResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_provider_quota"
}

func (r *ProviderQuotaResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Configures administrator-enforced concurrency, TTL, daily provision, region/instance allowlist, and USD spend caps for a compute provider inside vakhtad.",
		Attributes: map[string]schema.Attribute{
			"provider_name": schema.StringAttribute{
				Required:    true,
				Description: "Provider key (mycelium, tailscale, nixbuild, gce, exe_dev, prod_audit).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Allow new leases or cloud provisions on this provider.",
			},
			"max_concurrent_leases": schema.Int64Attribute{
				Required:    true,
				Description: "Maximum simultaneous active leases or cloud instances.",
			},
			"max_daily_provisions": schema.Int64Attribute{
				Required:    true,
				Description: "Maximum leases or cloud provisions within any rolling 24-hour window.",
			},
			"max_ttl_secs": schema.Int64Attribute{
				Required:    true,
				Description: "Hard upper bound on lease or VM lifetime in seconds.",
			},
			"daily_budget_usd_cents": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(0),
				Description: "Maximum rolling 24-hour estimated spend in USD cents (0 = uncapped).",
			},
			"monthly_budget_usd_cents": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(0),
				Description: "Maximum rolling 30-day estimated spend in USD cents (0 = uncapped).",
			},
			"max_vcpus_per_instance": schema.Int64Attribute{
				Optional:    true,
				Description: "Optional maximum vCPUs permitted on a single cloud VM.",
			},
			"allowed_regions": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Optional region allowlist enforced for cloud provisions.",
			},
			"allowed_instance_types": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Optional instance type allowlist enforced for cloud provisions.",
			},
			"active_leases": schema.Int64Attribute{
				Computed:    true,
				Description: "Current active leases or instances on this provider.",
			},
			"provisions_last_24h": schema.Int64Attribute{
				Computed:    true,
				Description: "Provisions recorded in the last 24 hours.",
			},
			"spend_last_24h_usd_cents": schema.Int64Attribute{
				Computed:    true,
				Description: "Estimated spend recorded in the last 24 hours (USD cents).",
			},
			"spend_last_30d_usd_cents": schema.Int64Attribute{
				Computed:    true,
				Description: "Estimated spend recorded in the last 30 days (USD cents).",
			},
			"exhausted": schema.BoolAttribute{
				Computed:    true,
				Description: "True when any quota limit is currently exhausted or the provider is disabled.",
			},
		},
	}
}

func (r *ProviderQuotaResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func quotaModelFromReport(ctx context.Context, prev ProviderQuotaModel, rep *client.ProviderQuotaReport) ProviderQuotaModel {
	out := prev
	out.ProviderName = types.StringValue(rep.Config.Provider)
	out.Enabled = types.BoolValue(rep.Config.Enabled)
	out.MaxConcurrentLeases = types.Int64Value(int64(rep.Config.MaxConcurrentLeases))
	out.MaxDailyProvisions = types.Int64Value(int64(rep.Config.MaxDailyProvisions))
	out.MaxTTLSecs = types.Int64Value(int64(rep.Config.MaxTTLSecs))
	out.DailyBudgetUSDCents = types.Int64Value(int64(rep.Config.DailyBudgetUSDCents))
	out.MonthlyBudgetUSDCents = types.Int64Value(int64(rep.Config.MonthlyBudgetUSDCents))
	if rep.Config.MaxVCPUsPerInstance != nil {
		out.MaxVCPUsPerInstance = types.Int64Value(int64(*rep.Config.MaxVCPUsPerInstance))
	} else {
		out.MaxVCPUsPerInstance = types.Int64Null()
	}
	if !prev.AllowedRegions.IsNull() || len(rep.Config.AllowedRegions) > 0 {
		l, _ := types.ListValueFrom(ctx, types.StringType, rep.Config.AllowedRegions)
		out.AllowedRegions = l
	}
	if !prev.AllowedInstanceTypes.IsNull() || len(rep.Config.AllowedInstanceTypes) > 0 {
		l, _ := types.ListValueFrom(ctx, types.StringType, rep.Config.AllowedInstanceTypes)
		out.AllowedInstanceTypes = l
	}
	out.ActiveLeases = types.Int64Value(int64(rep.Usage.ActiveLeases))
	out.ProvisionsLast24h = types.Int64Value(int64(rep.Usage.ProvisionsLast24h))
	out.SpendLast24hUSDCents = types.Int64Value(int64(rep.Usage.SpendLast24hUSDCents))
	out.SpendLast30dUSDCents = types.Int64Value(int64(rep.Usage.SpendLast30dUSDCents))
	out.Exhausted = types.BoolValue(rep.Usage.Exhausted)
	return out
}

func (r *ProviderQuotaResource) upsert(ctx context.Context, plan ProviderQuotaModel) (ProviderQuotaModel, error) {
	var regions []string
	if !plan.AllowedRegions.IsNull() && !plan.AllowedRegions.IsUnknown() {
		if diags := plan.AllowedRegions.ElementsAs(ctx, &regions, false); diags.HasError() {
			return plan, fmt.Errorf("invalid allowed_regions")
		}
	}
	var instanceTypes []string
	if !plan.AllowedInstanceTypes.IsNull() && !plan.AllowedInstanceTypes.IsUnknown() {
		if diags := plan.AllowedInstanceTypes.ElementsAs(ctx, &instanceTypes, false); diags.HasError() {
			return plan, fmt.Errorf("invalid allowed_instance_types")
		}
	}
	var maxVCPUs *uint32
	if !plan.MaxVCPUsPerInstance.IsNull() && !plan.MaxVCPUsPerInstance.IsUnknown() {
		v := uint32(plan.MaxVCPUsPerInstance.ValueInt64())
		maxVCPUs = &v
	}

	rep, err := r.client.PutQuota(ctx, client.ProviderQuotaConfig{
		Provider:              plan.ProviderName.ValueString(),
		Enabled:               plan.Enabled.ValueBool(),
		MaxConcurrentLeases:   uint32(plan.MaxConcurrentLeases.ValueInt64()),
		MaxDailyProvisions:    uint32(plan.MaxDailyProvisions.ValueInt64()),
		MaxTTLSecs:            uint64(plan.MaxTTLSecs.ValueInt64()),
		DailyBudgetUSDCents:   uint64(plan.DailyBudgetUSDCents.ValueInt64()),
		MonthlyBudgetUSDCents: uint64(plan.MonthlyBudgetUSDCents.ValueInt64()),
		MaxVCPUsPerInstance:   maxVCPUs,
		AllowedRegions:        regions,
		AllowedInstanceTypes:  instanceTypes,
	})
	if err != nil {
		return plan, err
	}
	return quotaModelFromReport(ctx, plan, rep), nil
}

func (r *ProviderQuotaResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ProviderQuotaModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to create vakhta provider quota", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ProviderQuotaResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ProviderQuotaModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rep, err := r.client.GetQuota(ctx, state.ProviderName.ValueString())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read vakhta provider quota", err.Error())
		return
	}
	next := quotaModelFromReport(ctx, state, rep)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *ProviderQuotaResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ProviderQuotaModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to update vakhta provider quota", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ProviderQuotaResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ProviderQuotaModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteQuota(ctx, state.ProviderName.ValueString()); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Failed to reset vakhta provider quota", err.Error())
	}
}

func (r *ProviderQuotaResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("provider_name"), req, resp)
}
