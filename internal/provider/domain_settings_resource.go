package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ resource.ResourceWithConfigure   = (*domainSettingsResource)(nil)
	_ resource.ResourceWithImportState = (*domainSettingsResource)(nil)
)

func newDomainSettingsResource() resource.Resource {
	return &domainSettingsResource{}
}

type domainSettingsResource struct {
	client *heist.ClientWithResponses
}

type domainSettingsModel struct {
	DomainID    types.String `tfsdk:"domain_id"`
	AutoInclude types.Bool   `tfsdk:"auto_include"`
}

func (r *domainSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain_settings"
}

func (r *domainSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Settings of an existing workspace domain. Destroying this resource sets `auto_include` to " +
			"false, whatever its value before Terraform managed it, so applications Heist discovers on the domain " +
			"later need review.",
		Attributes: map[string]schema.Attribute{
			"domain_id": schema.StringAttribute{
				Description:   "ID of an existing workspace domain. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"auto_include": schema.BoolAttribute{
				Description: "Whether applications Heist discovers on the domain later enter scope without review. " +
					"Changing it keeps the scope of existing applications.",
				Required: true,
			},
		},
	}
}

func (r *domainSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *domainSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan domainSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.setAutoInclude(ctx, plan, &resp.Diagnostics) {
		resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	}
}

// Update sets auto_include, the only attribute updated in place.
func (r *domainSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan domainSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.setAutoInclude(ctx, plan, &resp.Diagnostics) {
		resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	}
}

// setAutoInclude sends the planned auto_include. It only writes the setting
// and starts no Heist workflow.
func (r *domainSettingsResource) setAutoInclude(ctx context.Context, plan domainSettingsModel, diags *diag.Diagnostics) bool {
	id, ok := parseID(plan.DomainID.ValueString(), diags)
	if !ok {
		return false
	}
	_, err := r.client.UpdateDomainAutoIncludeWithResponse(ctx, id, heist.UpdateDomainAutoIncludeJSONRequestBody{
		AutoInclude: plan.AutoInclude.ValueBool(),
	})
	if err != nil {
		diags.AddError("Unable to update domain auto-include", err.Error())
		return false
	}
	return true
}

func (r *domainSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state domainSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, ok := parseID(state.DomainID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	res, err := r.client.GetDomainWithResponse(ctx, id)
	if heist.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read domain", err.Error())
		return
	}
	state.AutoInclude = types.BoolValue(res.JSON200.AutoInclude)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Delete turns auto_include off, so later discoveries need review.
func (r *domainSettingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state domainSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, ok := parseID(state.DomainID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	_, err := r.client.UpdateDomainAutoIncludeWithResponse(ctx, id, heist.UpdateDomainAutoIncludeJSONRequestBody{AutoInclude: false})
	if err != nil && !heist.IsNotFound(err) {
		resp.Diagnostics.AddError("Unable to turn off domain auto-include", err.Error())
	}
}

func (r *domainSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("domain_id"), req, resp)
}
