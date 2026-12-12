package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var _ datasource.DataSource = &ProviderQuotaReportDataSource{}

type ProviderQuotaReportDataSource struct {
	client *client.Client
}

type ProviderQuotaEntryModel struct {
	ProviderName             types.String `tfsdk:"provider_name"`
	Enabled                  types.Bool   `tfsdk:"enabled"`
	IsCustom                 types.Bool   `tfsdk:"is_custom"`
	MaxConcurrentLeases      types.Int64  `tfsdk:"max_concurrent_leases"`
	MaxDailyProvisions       types.Int64  `tfsdk:"max_daily_provisions"`
	MaxTTLSecs               types.Int64  `tfsdk:"max_ttl_secs"`
	DailyBudgetUSDCents      types.Int64  `tfsdk:"daily_budget_usd_cents"`
	MonthlyBudgetUSDCents    types.Int64  `tfsdk:"monthly_budget_usd_cents"`
	ActiveLeases             types.Int64  `tfsdk:"active_leases"`
	ProvisionsLast24h        types.Int64  `tfsdk:"provisions_last_24h"`
	SpendLast24hUSDCents     types.Int64  `tfsdk:"spend_last_24h_usd_cents"`
	SpendLast30dUSDCents     types.Int64  `tfsdk:"spend_last_30d_usd_cents"`
	RemainingConcurrentSlots types.Int64  `tfsdk:"remaining_concurrent_slots"`
	RemainingDailyProvisions types.Int64  `tfsdk:"remaining_daily_provisions"`
	Exhausted                types.Bool   `tfsdk:"exhausted"`
}

type ProviderQuotaReportDataSourceModel struct {
	ProviderName types.String              `tfsdk:"provider_name"`
	Quotas       []ProviderQuotaEntryModel `tfsdk:"quotas"`
}

func NewProviderQuotaReportDataSource() datasource.DataSource {
	return &ProviderQuotaReportDataSource{}
}

func (d *ProviderQuotaReportDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_provider_quota_report"
}

func (d *ProviderQuotaReportDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads live per-provider compute quota policies and rolling usage from vakhtad.",
		Attributes: map[string]schema.Attribute{
			"provider_name": schema.StringAttribute{
				Optional:    true,
				Description: "Optional provider key filter; omits to return all providers.",
			},
			"quotas": schema.ListNestedAttribute{
				Computed:    true,
				Description: "Per-provider quota policy and usage entries.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"provider_name":              schema.StringAttribute{Computed: true},
						"enabled":                    schema.BoolAttribute{Computed: true},
						"is_custom":                  schema.BoolAttribute{Computed: true},
						"max_concurrent_leases":      schema.Int64Attribute{Computed: true},
						"max_daily_provisions":       schema.Int64Attribute{Computed: true},
						"max_ttl_secs":               schema.Int64Attribute{Computed: true},
						"daily_budget_usd_cents":     schema.Int64Attribute{Computed: true},
						"monthly_budget_usd_cents":   schema.Int64Attribute{Computed: true},
						"active_leases":              schema.Int64Attribute{Computed: true},
						"provisions_last_24h":        schema.Int64Attribute{Computed: true},
						"spend_last_24h_usd_cents":   schema.Int64Attribute{Computed: true},
						"spend_last_30d_usd_cents":   schema.Int64Attribute{Computed: true},
						"remaining_concurrent_slots": schema.Int64Attribute{Computed: true},
						"remaining_daily_provisions": schema.Int64Attribute{Computed: true},
						"exhausted":                  schema.BoolAttribute{Computed: true},
					},
				},
			},
		},
	}
}

func (d *ProviderQuotaReportDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *ProviderQuotaReportDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data ProviderQuotaReportDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var reports []client.ProviderQuotaReport
	if !data.ProviderName.IsNull() && !data.ProviderName.IsUnknown() && data.ProviderName.ValueString() != "" {
		single, err := d.client.GetQuota(ctx, data.ProviderName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Failed to read provider quota report", err.Error())
			return
		}
		reports = []client.ProviderQuotaReport{*single}
	} else {
		all, err := d.client.ListQuotas(ctx)
		if err != nil {
			resp.Diagnostics.AddError("Failed to list provider quota reports", err.Error())
			return
		}
		reports = all
	}

	entries := make([]ProviderQuotaEntryModel, 0, len(reports))
	for _, r := range reports {
		entries = append(entries, ProviderQuotaEntryModel{
			ProviderName:             types.StringValue(r.Config.Provider),
			Enabled:                  types.BoolValue(r.Config.Enabled),
			IsCustom:                 types.BoolValue(r.IsCustom),
			MaxConcurrentLeases:      types.Int64Value(int64(r.Config.MaxConcurrentLeases)),
			MaxDailyProvisions:       types.Int64Value(int64(r.Config.MaxDailyProvisions)),
			MaxTTLSecs:               types.Int64Value(int64(r.Config.MaxTTLSecs)),
			DailyBudgetUSDCents:      types.Int64Value(int64(r.Config.DailyBudgetUSDCents)),
			MonthlyBudgetUSDCents:    types.Int64Value(int64(r.Config.MonthlyBudgetUSDCents)),
			ActiveLeases:             types.Int64Value(int64(r.Usage.ActiveLeases)),
			ProvisionsLast24h:        types.Int64Value(int64(r.Usage.ProvisionsLast24h)),
			SpendLast24hUSDCents:     types.Int64Value(int64(r.Usage.SpendLast24hUSDCents)),
			SpendLast30dUSDCents:     types.Int64Value(int64(r.Usage.SpendLast30dUSDCents)),
			RemainingConcurrentSlots: types.Int64Value(int64(r.Usage.RemainingConcurrentSlots)),
			RemainingDailyProvisions: types.Int64Value(int64(r.Usage.RemainingDailyProvisions)),
			Exhausted:                types.BoolValue(r.Usage.Exhausted),
		})
	}
	data.Quotas = entries
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
