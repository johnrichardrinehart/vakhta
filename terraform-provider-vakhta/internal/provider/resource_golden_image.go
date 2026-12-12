package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/johnrichardrinehart/terraform-provider-vakhta/internal/client"
)

var (
	_ resource.Resource                = &GoldenImageResource{}
	_ resource.ResourceWithImportState = &GoldenImageResource{}
)

type GoldenImageResource struct {
	client *client.Client
}

type GoldenImageModel struct {
	ImageID          types.String `tfsdk:"image_id"`
	ProviderName     types.String `tfsdk:"provider_name"`
	ProviderImageURI types.String `tfsdk:"provider_image_uri"`
	Arch             types.String `tfsdk:"arch"`
	Description      types.String `tfsdk:"description"`
	FlakeRef         types.String `tfsdk:"flake_ref"`
	DrvPath          types.String `tfsdk:"drv_path"`
	ToplevelPath     types.String `tfsdk:"toplevel_path"`
	ImageDigest      types.String `tfsdk:"image_digest"`
	CVMMeasurement   types.String `tfsdk:"cvm_measurement"`
	BuiltOnTier      types.String `tfsdk:"built_on_tier"`
}

func NewGoldenImageResource() resource.Resource {
	return &GoldenImageResource{}
}

func (r *GoldenImageResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_golden_image"
}

func (r *GoldenImageResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Registers a reproducible Nix golden image with provenance for Tier 3 cloud compute (GCE Confidential VM or exe.dev).",
		Attributes: map[string]schema.Attribute{
			"image_id": schema.StringAttribute{
				Required:    true,
				Description: "Unique golden image identifier.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"provider_name": schema.StringAttribute{
				Required:    true,
				Description: "Cloud provider (gce, exe_dev, hetzner, fly_sprites, modal).",
			},
			"provider_image_uri": schema.StringAttribute{
				Required:    true,
				Description: "Provider-specific image URI (GCE image self-link or OCI digest URI).",
			},
			"arch": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("x86_64-linux"),
				Description: "Nix system architecture (default: x86_64-linux).",
			},
			"description": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Human-readable description of this golden image.",
			},
			"flake_ref": schema.StringAttribute{
				Required:    true,
				Description: "Pinned Nix flake reference that produced this image.",
			},
			"drv_path": schema.StringAttribute{
				Required:    true,
				Description: "Nix derivation path (/nix/store/...drv) that built this image.",
			},
			"toplevel_path": schema.StringAttribute{
				Optional:    true,
				Description: "NixOS system toplevel store path.",
			},
			"image_digest": schema.StringAttribute{
				Optional:    true,
				Description: "Content digest of the exported image (sha256:...).",
			},
			"cvm_measurement": schema.StringAttribute{
				Optional:    true,
				Description: "Expected SEV-SNP or TDX launch measurement digest.",
			},
			"built_on_tier": schema.StringAttribute{
				Optional:    true,
				Description: "Tier where the image was built (e.g. mycelium, nixbuild).",
			},
		},
	}
}

func (r *GoldenImageResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func optStringPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

func optStringVal(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

func goldenImageModelFromAPI(img *client.GoldenImage) GoldenImageModel {
	return GoldenImageModel{
		ImageID:          types.StringValue(img.ImageID),
		ProviderName:     types.StringValue(img.Provider),
		ProviderImageURI: types.StringValue(img.ProviderImageURI),
		Arch:             types.StringValue(img.Arch),
		Description:      types.StringValue(img.Description),
		FlakeRef:         types.StringValue(img.Provenance.FlakeRef),
		DrvPath:          types.StringValue(img.Provenance.DrvPath),
		ToplevelPath:     optStringVal(img.Provenance.ToplevelPath),
		ImageDigest:      optStringVal(img.Provenance.ImageDigest),
		CVMMeasurement:   optStringVal(img.Provenance.CVMMeasurement),
		BuiltOnTier:      optStringVal(img.Provenance.BuiltOnTier),
	}
}

func (r *GoldenImageResource) upsert(ctx context.Context, plan GoldenImageModel) (GoldenImageModel, error) {
	id := plan.ImageID.ValueString()
	saved, err := r.client.PutGoldenImage(ctx, client.GoldenImage{
		ImageID:          id,
		Provider:         plan.ProviderName.ValueString(),
		Arch:             plan.Arch.ValueString(),
		Description:      plan.Description.ValueString(),
		ProviderImageURI: plan.ProviderImageURI.ValueString(),
		Provenance: client.ImageProvenance{
			ImageID:        &id,
			FlakeRef:       plan.FlakeRef.ValueString(),
			DrvPath:        plan.DrvPath.ValueString(),
			ToplevelPath:   optStringPtr(plan.ToplevelPath),
			ImageDigest:    optStringPtr(plan.ImageDigest),
			CVMMeasurement: optStringPtr(plan.CVMMeasurement),
			BuiltOnTier:    optStringPtr(plan.BuiltOnTier),
		},
	})
	if err != nil {
		return plan, err
	}
	return goldenImageModelFromAPI(saved), nil
}

func (r *GoldenImageResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan GoldenImageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to register vakhta golden image", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *GoldenImageResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state GoldenImageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	img, err := r.client.GetGoldenImage(ctx, state.ImageID.ValueString())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read vakhta golden image", err.Error())
		return
	}
	next := goldenImageModelFromAPI(img)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *GoldenImageResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan GoldenImageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, err := r.upsert(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Failed to update vakhta golden image", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *GoldenImageResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state GoldenImageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteGoldenImage(ctx, state.ImageID.ValueString()); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Failed to delete vakhta golden image", err.Error())
	}
}

func (r *GoldenImageResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("image_id"), req, resp)
}
