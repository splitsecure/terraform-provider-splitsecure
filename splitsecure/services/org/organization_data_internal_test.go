package org

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	orgsvcv1 "github.com/splitsecure/apis/gen/go/proto/splitsecure/orgsvc/v1"
	"github.com/splitsecure/apis/gen/go/proto/splitsecure/orgsvc/v1/orgsvcv1connect"
	"github.com/splitsecure/terraform-provider-splitsecure/splitsecure/client"
)

type fakeOrgGetter struct {
	orgsvcv1connect.OrgServiceClient

	org *orgsvcv1.Organization
}

func (f *fakeOrgGetter) GetOrganization(
	_ context.Context, _ *connect.Request[orgsvcv1.GetOrganizationRequest],
) (*connect.Response[orgsvcv1.GetOrganizationResponse], error) {
	return connect.NewResponse(&orgsvcv1.GetOrganizationResponse{Organization: f.org}), nil
}

func organizationSchema(t *testing.T) dschema.Schema {
	t.Helper()

	resp := &datasource.SchemaResponse{}
	NewOrganizationDataSource().Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema: %v", resp.Diagnostics)
	}

	return resp.Schema
}

func readOrganization(t *testing.T, configuredOrg string, org *orgsvcv1.Organization) organizationDataSourceModel {
	t.Helper()

	s := organizationSchema(t)
	d := &organizationDataSource{client: &client.Client{OrgS2R: configuredOrg, OrgService: &fakeOrgGetter{org: org}}}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)}}

	d.Read(context.Background(), datasource.ReadRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("read: %v", resp.Diagnostics)
	}

	var got organizationDataSourceModel
	if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
		t.Fatalf("state: %v", diags)
	}

	return got
}

func TestOrganizationRead_EveryoneGranteeIsTheOrg(t *testing.T) {
	t.Parallel()

	// The deprecated proto field is left empty: the provider must not need it.
	got := readOrganization(t, "s2r:test:org:typed", &orgsvcv1.Organization{Id: "s2r:test:org:acme", Name: "Acme"})

	for name, v := range map[string]string{
		"id":                   got.ID.ValueString(),
		"everyone_grantee_s2r": got.EveryoneGranteeS2R.ValueString(),
		"everyone_group_s2r":   got.EveryoneGroupS2R.ValueString(),
	} {
		if v != "s2r:test:org:acme" {
			t.Errorf("%s = %q, want the server's org s2r", name, v)
		}
	}
	if got.Name.ValueString() != "Acme" {
		t.Errorf("name = %q", got.Name.ValueString())
	}
}

func TestOrganizationRead_FallsBackToConfiguredOrg(t *testing.T) {
	t.Parallel()

	got := readOrganization(t, "s2r:test:org:acme", &orgsvcv1.Organization{Name: "Acme"})
	if got.EveryoneGranteeS2R.ValueString() != "s2r:test:org:acme" || got.EveryoneGroupS2R.ValueString() != "s2r:test:org:acme" {
		t.Errorf("grantee = %q, group = %q, want the configured org s2r", got.EveryoneGranteeS2R.ValueString(), got.EveryoneGroupS2R.ValueString())
	}
}

func TestOrganizationSchema_EveryoneGroupIsDeprecated(t *testing.T) {
	t.Parallel()

	attrs := organizationSchema(t).Attributes
	if msg := attrs["everyone_group_s2r"].GetDeprecationMessage(); msg == "" {
		t.Error("everyone_group_s2r must carry a deprecation message")
	}
	if msg := attrs["everyone_grantee_s2r"].GetDeprecationMessage(); msg != "" {
		t.Errorf("everyone_grantee_s2r must not be deprecated, got %q", msg)
	}
}
