package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ resource.ResourceWithConfigure      = (*codeReviewRepositoryResource)(nil)
	_ resource.ResourceWithImportState    = (*codeReviewRepositoryResource)(nil)
	_ resource.ResourceWithValidateConfig = (*codeReviewRepositoryResource)(nil)
)

func newCodeReviewRepositoryResource() resource.Resource {
	return &codeReviewRepositoryResource{}
}

type codeReviewRepositoryResource struct {
	client *heist.ClientWithResponses
}

type codeReviewRepositoryModel struct {
	ID              types.String `tfsdk:"id"`
	GitProvider     types.String `tfsdk:"git_provider"`
	Owner           types.String `tfsdk:"owner"`
	Project         types.String `tfsdk:"project"`
	Name            types.String `tfsdk:"name"`
	DefaultBranch   types.String `tfsdk:"default_branch"`
	IncludePatterns []string     `tfsdk:"review_include_patterns"`
	ExcludePatterns []string     `tfsdk:"review_exclude_patterns"`
}

// The API removes a leading ./ and drops blank and duplicate patterns, so
// the schema rejects them rather than planning values that drift. The other
// rules are the API's limits, checked before Create enrolls the repository.
const (
	maxReviewPatterns      = 50
	maxReviewPatternLength = 200
)

func (r *codeReviewRepositoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_code_review_repository"
}

func (r *codeReviewRepositoryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	nonEmpty := []validator.String{stringvalidator.LengthAtLeast(1)}
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	patterns := func(description string) schema.ListAttribute {
		return schema.ListAttribute{
			Description: description + " Globs are relative to the repository root, without a leading `/`, `./` or " +
				"`..` segment. Each list holds at most 50 unique patterns of at most 200 characters. Defaults to empty.",
			ElementType: types.StringType,
			Optional:    true,
			Computed:    true,
			Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			Validators: []validator.List{
				listvalidator.SizeAtMost(maxReviewPatterns),
				listvalidator.UniqueValues(),
				listvalidator.ValueStringsAre(reviewPatternValidator{}),
			},
		}
	}
	resp.Schema = schema.Schema{
		Description: "A repository enrolled in code review, and the files its reviews cover. The repository must be " +
			"visible through a connected git provider. Changing the repository replaces the resource; " +
			"`default_branch` and the review patterns update in place. Creating this resource adopts an existing " +
			"enrollment, such as one made by linking the repository with `heist_application_git_repository`. " +
			"Destroying it removes the repository from code review and unlinks every application linked to it, " +
			"so a `heist_application_git_repository` for the same repository links and enrolls it again on its " +
			"next apply.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Code review repository ID.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"git_provider": schema.StringAttribute{
				Description:   "Git provider hosting the repository: `github`, `github_enterprise`, `bitbucket` or `azure_devops`.",
				Required:      true,
				PlanModifiers: replace,
				Validators: []validator.String{stringvalidator.OneOf(
					string(heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProviderGithub),
					string(heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProviderGithubEnterprise),
					string(heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProviderBitbucket),
					string(heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProviderAzureDevops),
				)},
			},
			"owner": schema.StringAttribute{
				Description:   "Repository owner, such as the organization or workspace, cased as the git provider lists it.",
				Required:      true,
				PlanModifiers: replace,
				Validators:    nonEmpty,
			},
			"project": schema.StringAttribute{
				Description: "Azure DevOps project containing the repository. Required for `azure_devops` and not allowed for other " +
					"providers. Cased as the git provider lists it.",
				Optional:      true,
				PlanModifiers: replace,
				Validators:    nonEmpty,
			},
			"name": schema.StringAttribute{
				Description:   "Repository name, cased as the git provider lists it.",
				Required:      true,
				PlanModifiers: replace,
				Validators:    nonEmpty,
			},
			"default_branch": schema.StringAttribute{
				Description: "Branch Heist reviews. Heist keeps one branch per repository in the workspace, shared with " +
					"every application linked to the repository, so setting a different `default_branch` on a " +
					"`heist_application_git_repository` for the same repository overwrites this one. A link without " +
					"`default_branch` resets it to the repository's default branch when the link is created or moves " +
					"to this repository, so set the same branch on both resources or only on the link. When unset, " +
					"creating this resource keeps the branch of an existing enrollment, or else uses the " +
					"repository's default branch. Removing a configured branch keeps it.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    nonEmpty,
			},
			"review_include_patterns": patterns("When non-empty, reviews only cover files matching one of these globs, such as `*.ts`."),
			"review_exclude_patterns": patterns("Globs of files that reviews skip. A pattern without a slash matches at any " +
				"depth (`*.test.ts`); a folder pattern covers its files (`src/legacy/`)."),
		},
	}
}

// reviewPatternValidator rejects patterns the API would rewrite or refuse.
type reviewPatternValidator struct{}

func (reviewPatternValidator) Description(context.Context) string {
	return "pattern must be non-blank, at most 200 characters, and must not start with / or ./ or contain a .. segment"
}

func (v reviewPatternValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (reviewPatternValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	pattern := req.ConfigValue.ValueString()
	var problem string
	switch {
	case strings.TrimSpace(pattern) == "":
		problem = "is blank"
	case len(pattern) > maxReviewPatternLength:
		problem = fmt.Sprintf("is longer than %d characters", maxReviewPatternLength)
	case strings.HasPrefix(pattern, "./"):
		problem = "starts with ./; remove it"
	case strings.HasPrefix(pattern, "/"):
		problem = "starts with /; patterns are relative to the repository root"
	case slices.Contains(strings.Split(pattern, "/"), ".."):
		problem = "contains a .. segment"
	default:
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid review pattern", fmt.Sprintf("Pattern %q %s.", pattern, problem))
}

func (r *codeReviewRepositoryResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig checks project before Create enrolls the repository.
func (r *codeReviewRepositoryResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateRepositoryProject(ctx, req.Config, &resp.Diagnostics)
}

// Create enrolls the repository, or adopts an existing enrollment, then sets
// its review scope if it differs from the plan. If setting the scope fails,
// no state is saved: the next apply adopts the enrollment and retries.
func (r *codeReviewRepositoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan codeReviewRepositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.DefaultBranch.IsUnknown() {
		// Adding without a branch resets an existing enrollment's branch,
		// so keep it when adopting one.
		repos, ok := r.list(ctx, &resp.Diagnostics)
		if !ok {
			return
		}
		i := slices.IndexFunc(repos, func(repo heist.CodeReviewRepository) bool {
			return string(repo.Provider) == plan.GitProvider.ValueString() && repo.Owner == plan.Owner.ValueString() &&
				types.StringPointerValue(repo.Project).Equal(plan.Project) && repo.Name == plan.Name.ValueString()
		})
		if i >= 0 {
			plan.DefaultBranch = types.StringValue(repos[i].DefaultBranch)
		}
	}
	repo, ok := r.add(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	if !sameScope(plan, repo) {
		if repo, ok = r.setScope(ctx, repo.Id, plan, &resp.Diagnostics); !ok {
			return
		}
	}
	setCodeReviewRepository(&plan, repo)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *codeReviewRepositoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state codeReviewRepositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	repos, ok := r.list(ctx, &resp.Diagnostics)
	if !ok {
		return
	}
	i := slices.IndexFunc(repos, func(repo heist.CodeReviewRepository) bool { return repo.Id == state.ID.ValueString() })
	if i < 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	setCodeReviewRepository(&state, repos[i])
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update changes the branch and review scope that differ from state, saving
// each change as it succeeds.
func (r *codeReviewRepositoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state codeReviewRepositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	defer func() { resp.Diagnostics.Append(resp.State.Set(ctx, state)...) }()
	if !plan.DefaultBranch.IsUnknown() && !plan.DefaultBranch.Equal(state.DefaultBranch) {
		// Adding an enrolled repository updates its branch.
		repo, ok := r.add(ctx, plan, &resp.Diagnostics)
		if !ok {
			return
		}
		setCodeReviewRepository(&state, repo)
	}
	if !slices.Equal(plan.IncludePatterns, state.IncludePatterns) || !slices.Equal(plan.ExcludePatterns, state.ExcludePatterns) {
		repo, ok := r.setScope(ctx, state.ID.ValueString(), plan, &resp.Diagnostics)
		if !ok {
			return
		}
		setCodeReviewRepository(&state, repo)
	}
}

func (r *codeReviewRepositoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state codeReviewRepositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, ok := parseID(state.ID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	_, err := r.client.RemoveCodeReviewRepositoryWithResponse(ctx, id)
	if err != nil && !heist.IsNotFound(err) {
		resp.Diagnostics.AddError("Unable to remove code review repository", err.Error())
	}
}

func (r *codeReviewRepositoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// list returns the repositories enrolled in code review.
func (r *codeReviewRepositoryResource) list(ctx context.Context, diags *diag.Diagnostics) ([]heist.CodeReviewRepository, bool) {
	res, err := r.client.ListCodeReviewRepositoriesWithResponse(ctx, &heist.ListCodeReviewRepositoriesParams{})
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		diags.AddError("Unable to list code review repositories", err.Error())
		return nil, false
	}
	return *res.JSON200, true
}

// add enrolls the planned repository, updating the branch of an existing
// enrollment, and returns it.
func (r *codeReviewRepositoryResource) add(ctx context.Context, plan codeReviewRepositoryModel, diags *diag.Diagnostics) (heist.CodeReviewRepository, bool) {
	var body heist.AddCodeReviewRepositoriesJSONRequestBody
	body.Repositories = append(body.Repositories, struct {
		DefaultBranch *string                                                     `json:"defaultBranch,omitempty"`
		Name          string                                                      `json:"name"`
		Owner         string                                                      `json:"owner"`
		Project       *string                                                     `json:"project,omitempty"`
		Provider      heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProvider `json:"provider"`
	}{
		// An unknown branch is left for the API to default.
		DefaultBranch: knownPointer(plan.DefaultBranch),
		Name:          plan.Name.ValueString(),
		Owner:         plan.Owner.ValueString(),
		Project:       plan.Project.ValueStringPointer(),
		Provider:      heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProvider(plan.GitProvider.ValueString()),
	})
	res, err := r.client.AddCodeReviewRepositoriesWithResponse(ctx, body)
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		diags.AddError("Unable to enroll repository in code review", err.Error())
		return heist.CodeReviewRepository{}, false
	}
	if n := len(*res.JSON200); n != 1 {
		diags.AddError("Unexpected code review response", fmt.Sprintf("Heist returned %d repositories for one enrolled repository.", n))
		return heist.CodeReviewRepository{}, false
	}
	return (*res.JSON200)[0], true
}

// setScope replaces the repository's review patterns with the planned ones.
func (r *codeReviewRepositoryResource) setScope(ctx context.Context, id string, plan codeReviewRepositoryModel, diags *diag.Diagnostics) (heist.CodeReviewRepository, bool) {
	repoID, ok := parseID(id, diags)
	if !ok {
		return heist.CodeReviewRepository{}, false
	}
	res, err := r.client.UpdateCodeReviewRepositoryScopeWithResponse(ctx, repoID, heist.UpdateCodeReviewRepositoryScopeJSONRequestBody{
		Include: plan.IncludePatterns,
		Exclude: plan.ExcludePatterns,
	})
	if err == nil && res.JSON200 == nil {
		err = errMissingBody
	}
	if err != nil {
		diags.AddError("Unable to set code review scope", err.Error())
		return heist.CodeReviewRepository{}, false
	}
	return *res.JSON200, true
}

func sameScope(m codeReviewRepositoryModel, repo heist.CodeReviewRepository) bool {
	return slices.Equal(m.IncludePatterns, repo.ReviewScope.Include) && slices.Equal(m.ExcludePatterns, repo.ReviewScope.Exclude)
}

func setCodeReviewRepository(m *codeReviewRepositoryModel, repo heist.CodeReviewRepository) {
	m.ID = types.StringValue(repo.Id)
	m.GitProvider = types.StringValue(string(repo.Provider))
	m.Owner = types.StringValue(repo.Owner)
	m.Project = types.StringPointerValue(repo.Project)
	m.Name = types.StringValue(repo.Name)
	m.DefaultBranch = types.StringValue(repo.DefaultBranch)
	// A nil slice would save null; the attributes default to empty lists.
	m.IncludePatterns = append([]string{}, repo.ReviewScope.Include...)
	m.ExcludePatterns = append([]string{}, repo.ReviewScope.Exclude...)
}
