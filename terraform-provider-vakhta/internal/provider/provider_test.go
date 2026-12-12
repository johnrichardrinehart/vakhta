package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

func TestProviderSchemasHaveNoReservedMetaArgs(t *testing.T) {
	ctx := context.Background()
	p := New("test")().(*VakhtaProvider)

	var pResp provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &pResp)
	if pResp.Diagnostics.HasError() {
		t.Fatalf("provider schema diagnostics: %v", pResp.Diagnostics)
	}

	reserved := map[string]bool{
		"provider": true, "count": true, "for_each": true, "depends_on": true, "lifecycle": true,
	}

	for _, ctor := range p.Resources(ctx) {
		r := ctor()
		var mResp resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "vakhta"}, &mResp)

		var sResp resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sResp)
		if sResp.Diagnostics.HasError() {
			t.Fatalf("resource %s schema diagnostics: %v", mResp.TypeName, sResp.Diagnostics)
		}
		for attr := range sResp.Schema.Attributes {
			if reserved[attr] {
				t.Fatalf("resource %s defines reserved Terraform meta-argument attribute %q", mResp.TypeName, attr)
			}
		}
	}

	for _, ctor := range p.DataSources(ctx) {
		d := ctor()
		var mResp datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "vakhta"}, &mResp)

		var sResp datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sResp)
		if sResp.Diagnostics.HasError() {
			t.Fatalf("data source %s schema diagnostics: %v", mResp.TypeName, sResp.Diagnostics)
		}
		for attr := range sResp.Schema.Attributes {
			if reserved[attr] {
				t.Fatalf("data source %s defines reserved Terraform meta-argument attribute %q", mResp.TypeName, attr)
			}
		}
	}
}
