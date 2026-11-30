package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ datasource.DataSourceWithConfigure        = (*domainDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*domainDataSource)(nil)
)

func newDomainDataSource() datasource.DataSource {
	return &domainDataSource{}
}

type domainDataSource struct {
	client *heist.ClientWithResponses
}

type domainDataModel struct {
	ID          types.String `tfsdk:"id"`
	Domain      types.String `tfsdk:"domain"`
	Verified    types.Bool   `tfsdk:"verified"`
	AutoInclude types.Bool   `tfsdk:"auto_include"`
	InScope     types.Bool   `tfsdk:"in_scope"`
	CreatedAt   types.String `tfsdk:"created_at"`
	UpdatedAt   types.String `tfsdk:"updated_at"`
}

func (d *domainDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain"
}

func (d *domainDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Looks up one workspace domain by ID or name. Heist adds a domain to the workspace when it " +
			"first sees an application on it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Domain ID to look up. Exactly one of `id` and `domain` is required.",
				Optional:    true,
				Computed:    true,
			},
			"domain": schema.StringAttribute{
				Description: "Domain name to look up, for example `example.com`. Exactly one of `id` and `domain` " +
					"is required. Matching ignores case.",
				Optional: true,
				Computed: true,
			},
			"verified":     schema.BoolAttribute{Description: "Whether the workspace has proved it owns the domain.", Computed: true},
			"auto_include": schema.BoolAttribute{Description: "Whether applications Heist discovers on the domain enter scope without review.", Computed: true},
			"in_scope":     schema.BoolAttribute{Description: "Whether an in-scope application is on the domain.", Computed: true},
			"created_at":   schema.StringAttribute{Description: "When the domain was added.", Computed: true},
			"updated_at":   schema.StringAttribute{Description: "When the domain was last updated.", Computed: true},
		},
	}
}

func (d *domainDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("domain")),
	}
}

func (d *domainDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *domainDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config domainDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var domain heist.Domain
	if !config.ID.IsNull() {
		id, ok := parseID(config.ID.ValueString(), &resp.Diagnostics)
		if !ok {
			return
		}
		res, err := d.client.GetDomainWithResponse(ctx, id)
		if heist.IsNotFound(err) {
			resp.Diagnostics.AddError("Domain not found", fmt.Sprintf("No domain has ID %s.", id))
			return
		}
		if err == nil && res.JSON200 == nil {
			err = errMissingBody
		}
		if err != nil {
			resp.Diagnostics.AddError("Unable to read domain", err.Error())
			return
		}
		domain = *res.JSON200
	} else {
		res, err := d.client.ListDomainsWithResponse(ctx)
		if err == nil && res.JSON200 == nil {
			err = errMissingBody
		}
		if err != nil {
			resp.Diagnostics.AddError("Unable to list domains", err.Error())
			return
		}
		name := config.Domain.ValueString()
		found := false
		for _, dom := range *res.JSON200 {
			if strings.EqualFold(dom.Domain, name) {
				domain, found = dom, true
				break
			}
		}
		if !found {
			resp.Diagnostics.AddError("Domain not found", fmt.Sprintf("No workspace domain is named %q.", name))
			return
		}
	}

	state := domainDataModel{
		ID:          types.StringValue(domain.Id),
		Domain:      types.StringValue(domain.Domain),
		Verified:    types.BoolValue(domain.Verified),
		AutoInclude: types.BoolValue(domain.AutoInclude),
		InScope:     types.BoolValue(domain.InScope),
		CreatedAt:   types.StringValue(domain.CreatedAt),
		UpdatedAt:   types.StringValue(domain.UpdatedAt),
	}
	if !config.Domain.IsNull() {
		// Keep the configured name, which may differ in case.
		state.Domain = config.Domain
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}
