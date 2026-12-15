package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ resource.ResourceWithConfigure      = (*applicationGitRepositoryResource)(nil)
	_ resource.ResourceWithImportState    = (*applicationGitRepositoryResource)(nil)
	_ resource.ResourceWithValidateConfig = (*applicationGitRepositoryResource)(nil)
)

func newApplicationGitRepositoryResource() resource.Resource {
	return &applicationGitRepositoryResource{}
}

type applicationGitRepositoryResource struct {
	client *heist.ClientWithResponses
}

type applicationGitRepositoryModel struct {
	ApplicationID types.String `tfsdk:"application_id"`
	GitProvider   types.String `tfsdk:"git_provider"`
	Owner         types.String `tfsdk:"owner"`
	Project       types.String `tfsdk:"project"`
	Name          types.String `tfsdk:"name"`
	DefaultBranch types.String `tfsdk:"default_branch"`
	SubPath       types.String `tfsdk:"sub_path"`
}

func (r *applicationGitRepositoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application_git_repository"
}

func (r *applicationGitRepositoryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	nonEmpty := []validator.String{stringvalidator.LengthAtLeast(1)}
	resp.Schema = schema.Schema{
		Description: "The git repository linked to an application, which tells Heist which code belongs to it. An " +
			"application has one linked repository, so changing the repository, `default_branch` or `sub_path` " +
			"updates the link in place. The repository must be visible through a connected git provider. Linking " +
			"enrolls it in code review and switches the workspace to whitebox testing unless it runs combined " +
			"testing. Destroying this resource or switching to another repository unlinks the previous repository " +
			"but leaves it enrolled in code review; manage enrollment with `heist_code_review_repository`.",
		Attributes: map[string]schema.Attribute{
			"application_id": schema.StringAttribute{
				Description:   "Application ID. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"git_provider": schema.StringAttribute{
				Description: "Git provider hosting the repository: `github`, `github_enterprise`, `bitbucket` or `azure_devops`.",
				Required:    true,
				Validators: []validator.String{stringvalidator.OneOf(
					string(heist.AttachApplicationGitRepositoryJSONBodyProviderGithub),
					string(heist.AttachApplicationGitRepositoryJSONBodyProviderGithubEnterprise),
					string(heist.AttachApplicationGitRepositoryJSONBodyProviderBitbucket),
					string(heist.AttachApplicationGitRepositoryJSONBodyProviderAzureDevops),
				)},
			},
			"owner": schema.StringAttribute{
				Description: "Repository owner, such as the organization or workspace, cased as the git provider lists it.",
				Required:    true,
				Validators:  nonEmpty,
			},
			"project": schema.StringAttribute{
				Description: "Azure DevOps project containing the repository. Required for `azure_devops` and not allowed for other " +
					"providers. Cased as the git provider lists it.",
				Optional:   true,
				Validators: nonEmpty,
			},
			"name": schema.StringAttribute{
				Description: "Repository name, cased as the git provider lists it.",
				Required:    true,
				Validators:  nonEmpty,
			},
			"default_branch": schema.StringAttribute{
				Description: "Branch Heist analyzes. Heist keeps one branch per repository in the workspace, shared by " +
					"code review and every application linked to the repository, so applications that set different " +
					"branches for the same repository overwrite each other. When unset, Heist uses the repository's " +
					"default branch when the link moves to another repository, and otherwise keeps the current " +
					"branch. Removing a configured branch keeps it.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{sameRepositoryBranch{}},
				Validators:    nonEmpty,
			},
			"sub_path": schema.StringAttribute{
				Description: "Folder of a monorepo that holds the application's code. Unset for the whole repository.",
				Optional:    true,
				Validators:  nonEmpty,
			},
		},
	}
}

func (r *applicationGitRepositoryResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig checks project before linking enrolls the repository in
// code review.
func (r *applicationGitRepositoryResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateRepositoryProject(ctx, req.Config, &resp.Diagnostics)
}

// validateRepositoryProject requires project for Azure DevOps repositories
// and rejects it for other git providers.
func validateRepositoryProject(ctx context.Context, config tfsdk.Config, diags *diag.Diagnostics) {
	var provider, project types.String
	diags.Append(config.GetAttribute(ctx, path.Root("git_provider"), &provider)...)
	diags.Append(config.GetAttribute(ctx, path.Root("project"), &project)...)
	if diags.HasError() || provider.IsUnknown() || provider.IsNull() || project.IsUnknown() {
		return
	}
	azure := provider.ValueString() == string(heist.AttachApplicationGitRepositoryJSONBodyProviderAzureDevops)
	switch {
	case azure && project.IsNull():
		diags.AddAttributeError(path.Root("project"), "Missing project",
			"An azure_devops repository needs its project.")
	case !azure && !project.IsNull():
		diags.AddAttributeError(path.Root("project"), "Unexpected project",
			fmt.Sprintf("Only azure_devops repositories have a project; remove it for %s.", provider.ValueString()))
	}
}

func (r *applicationGitRepositoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan applicationGitRepositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.attach(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *applicationGitRepositoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan applicationGitRepositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.attach(ctx, plan, &resp.State, &resp.Diagnostics)
}

// attach links the planned repository, replacing any existing link, and
// saves the link the API returns. Attaching enrolls the repository in code
// review, so only Create and Update call it.
func (r *applicationGitRepositoryResource) attach(ctx context.Context, plan applicationGitRepositoryModel, state *tfsdk.State, diags *diag.Diagnostics) {
	appID, ok := parseID(plan.ApplicationID.ValueString(), diags)
	if !ok {
		return
	}
	res, err := r.client.AttachApplicationGitRepositoryWithResponse(ctx, appID, heist.AttachApplicationGitRepositoryJSONRequestBody{
		Provider: heist.AttachApplicationGitRepositoryJSONBodyProvider(plan.GitProvider.ValueString()),
		Owner:    plan.Owner.ValueString(),
		Project:  plan.Project.ValueStringPointer(),
		Name:     plan.Name.ValueString(),
		// An unknown branch is left for the API to default.
		DefaultBranch: knownPointer(plan.DefaultBranch),
		SubPath:       plan.SubPath.ValueStringPointer(),
	})
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		diags.AddError("Unable to link git repository", err.Error())
		return
	}
	if !linkedRepository(&plan, *res.JSON200) {
		diags.AddError("Git repository not linked", "Heist returned the application without a linked repository.")
		return
	}
	diags.Append(state.Set(ctx, plan)...)
}

func (r *applicationGitRepositoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state applicationGitRepositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	appID, ok := parseID(state.ApplicationID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	res, err := r.client.GetApplicationWithResponse(ctx, appID)
	if heist.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read application", err.Error())
		return
	}
	if !linkedRepository(&state, *res.JSON200) {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// linkedRepository sets m to the application's linked repository and
// reports whether it has one.
func linkedRepository(m *applicationGitRepositoryModel, app heist.ApplicationDetail) bool {
	repo := app.GitRepository
	if repo == nil {
		return false
	}
	m.GitProvider = types.StringValue(string(repo.Provider))
	m.Owner = types.StringValue(repo.Owner)
	m.Project = types.StringPointerValue(repo.Project)
	m.Name = types.StringValue(repo.Name)
	m.DefaultBranch = types.StringValue(repo.DefaultBranch)
	m.SubPath = types.StringPointerValue(app.GitSubPath)
	return true
}

// sameRepositoryBranch plans an unset default_branch as its current value
// while the link stays on the same repository. Moving to another repository
// leaves it unknown, since Heist then uses that repository's default branch.
type sameRepositoryBranch struct{}

func (sameRepositoryBranch) Description(context.Context) string {
	return "Keeps the current branch unless the repository changes."
}

func (m sameRepositoryBranch) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (sameRepositoryBranch) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || !req.PlanValue.IsUnknown() || req.StateValue.IsNull() {
		return
	}
	var plan, state applicationGitRepositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, v := range [][2]types.String{
		{plan.GitProvider, state.GitProvider},
		{plan.Owner, state.Owner},
		{plan.Project, state.Project},
		{plan.Name, state.Name},
	} {
		if !v[0].Equal(v[1]) {
			return
		}
	}
	resp.PlanValue = req.StateValue
}

// knownPointer returns nil for a null or unknown value.
func knownPointer(v types.String) *string {
	if v.IsUnknown() {
		return nil
	}
	return v.ValueStringPointer()
}

// Delete unlinks the repository, which stays enrolled in code review.
func (r *applicationGitRepositoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state applicationGitRepositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	appID, ok := parseID(state.ApplicationID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	_, err := r.client.DetachApplicationGitRepositoryWithResponse(ctx, appID)
	if err != nil && !heist.IsNotFound(err) {
		resp.Diagnostics.AddError("Unable to unlink git repository", err.Error())
	}
}

func (r *applicationGitRepositoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("application_id"), req, resp)
}
