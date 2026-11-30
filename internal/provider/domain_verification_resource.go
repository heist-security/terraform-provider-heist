package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ resource.ResourceWithConfigure   = (*domainVerificationResource)(nil)
	_ resource.ResourceWithImportState = (*domainVerificationResource)(nil)
)

func newDomainVerificationResource() resource.Resource {
	return &domainVerificationResource{}
}

type domainVerificationResource struct {
	client *heist.ClientWithResponses
}

type domainVerificationModel struct {
	DomainID    types.String `tfsdk:"domain_id"`
	Domain      types.String `tfsdk:"domain"`
	RecordName  types.String `tfsdk:"record_name"`
	RecordType  types.String `tfsdk:"record_type"`
	RecordValue types.String `tfsdk:"record_value"`
	Verified    types.Bool   `tfsdk:"verified"`
}

func (r *domainVerificationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain_verification"
}

func (r *domainVerificationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The DNS TXT challenge that proves the workspace owns a domain. Creating this resource asks " +
			"Heist for the domain's challenge; Heist keeps one stable challenge per domain, so recreating the resource " +
			"returns the same record. Publish the record with your DNS provider, then run the verification check in " +
			"Heist. Terraform doesn't run the check. Destroying the resource only removes it from Terraform state.",
		Attributes: map[string]schema.Attribute{
			"domain_id": schema.StringAttribute{
				Description:   "ID of an existing workspace domain. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"domain":       schema.StringAttribute{Description: "Domain name, for example `example.com`.", Computed: true},
			"record_name":  schema.StringAttribute{Description: "Fully qualified name of the TXT record to publish, without a trailing dot.", Computed: true},
			"record_type":  schema.StringAttribute{Description: "DNS record type to publish. Always `TXT`.", Computed: true},
			"record_value": schema.StringAttribute{Description: "Value of the TXT record to publish.", Computed: true},
			"verified": schema.BoolAttribute{
				Description: "Whether Heist has verified the domain. Refreshed on each plan; it changes only when the " +
					"verification check runs in Heist.",
				Computed: true,
			},
		},
	}
}

func (r *domainVerificationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *domainVerificationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan domainVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, ok := parseID(plan.DomainID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	res, err := r.client.RequestDomainVerificationWithResponse(ctx, id)
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to request domain verification challenge", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, domainVerificationState(plan.DomainID, *res.JSON200))...)
}

// Read uses the read-only challenge endpoint, so refreshing never issues a
// challenge.
func (r *domainVerificationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state domainVerificationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, ok := parseID(state.DomainID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	res, err := r.client.GetDomainVerificationChallengeWithResponse(ctx, id)
	if heist.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read domain verification challenge", err.Error())
		return
	}
	// The API returns null when no challenge has been issued, which the SDK
	// decodes as an empty challenge. Plan creating it again.
	if res.JSON200.RecordValue == "" {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, domainVerificationState(state.DomainID, *res.JSON200))...)
}

// Update is never called: the only configurable attribute requires replacement.
func (r *domainVerificationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Domain verification cannot be updated", "This is a provider bug: changing domain_id should replace the resource.")
}

// Delete only removes the resource from state. The API can't withdraw a
// challenge, and Heist keeps it stable.
func (r *domainVerificationResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *domainVerificationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("domain_id"), req, resp)
}

func domainVerificationState(domainID types.String, c heist.DomainVerificationChallenge) domainVerificationModel {
	return domainVerificationModel{
		DomainID:    domainID,
		Domain:      types.StringValue(c.Domain),
		RecordName:  types.StringValue(c.RecordName),
		RecordType:  types.StringValue(string(c.RecordType)),
		RecordValue: types.StringValue(c.RecordValue),
		Verified:    types.BoolValue(c.Verified),
	}
}
