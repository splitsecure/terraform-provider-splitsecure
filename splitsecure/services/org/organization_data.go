package org

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	orgsvcv1 "github.com/splitsecure/apis/gen/go/proto/splitsecure/orgsvc/v1"
	"github.com/splitsecure/terraform-provider-splitsecure/splitsecure/client"
)

var _ datasource.DataSource = (*organizationDataSource)(nil)

var errEmptyOrganization = errors.New("GetOrganization returned an empty organization")

type organizationDataSource struct {
	client *client.Client
}

type organizationDataSourceModel struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	EveryoneGranteeS2R types.String `tfsdk:"everyone_grantee_s2r"`
	EveryoneGroupS2R   types.String `tfsdk:"everyone_group_s2r"`
}

// NewOrganizationDataSource returns a factory for the
// splitsecure_organization data source.
func NewOrganizationDataSource() datasource.DataSource {
	return &organizationDataSource{}
}

func (d *organizationDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_organization"
}

func (d *organizationDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFromProviderData(req.ProviderData, &resp.Diagnostics)
}

func (d *organizationDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The organization the provider is configured against. Takes no arguments; the org comes from the provider's org_s2r.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Org s2r URI.",
			},
			"name": schema.StringAttribute{
				Computed:    true,
				Description: "Human-readable organization name.",
			},
			"everyone_grantee_s2r": schema.StringAttribute{
				Computed: true,
				Description: "Grantee s2r for an org-wide (Everyone) grant. It is the org's own s2r, the same value as id. " +
					"A grant to it reaches every active member of the org.",
			},
			"everyone_group_s2r": schema.StringAttribute{
				Computed: true,
				Description: "Use everyone_grantee_s2r instead. The org no longer has an Everyone group, so this holds the org's own s2r, " +
					"the same value as everyone_grantee_s2r.",
				DeprecationMessage: "The org no longer has an Everyone group. An org-wide grant names the org itself: use everyone_grantee_s2r, which holds the same value.",
			},
		},
	}
}

func (d *organizationDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	getResp, err := d.client.OrgService.GetOrganization(ctx, connect.NewRequest(&orgsvcv1.GetOrganizationRequest{
		Base: &orgsvcv1.GetOrganizationRequest_Base{OrganizationId: d.client.OrgS2R},
	}))
	if err != nil {
		resp.Diagnostics.AddError("GetOrganization", err.Error())

		return
	}

	o := getResp.Msg.GetOrganization()
	if o == nil {
		resp.Diagnostics.AddError("Reading organization", fmt.Errorf("%w for %s", errEmptyOrganization, d.client.OrgS2R).Error())

		return
	}

	// The server returns the canonical org s2r as id, and grantee checks accept only that spelling, so prefer it to the configured org_s2r.
	orgS2R := o.GetId()
	if orgS2R == "" {
		orgS2R = d.client.OrgS2R
	}

	state := organizationDataSourceModel{
		ID:                 types.StringValue(orgS2R),
		Name:               types.StringValue(o.GetName()),
		EveryoneGranteeS2R: types.StringValue(orgS2R),
		EveryoneGroupS2R:   types.StringValue(orgS2R),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
