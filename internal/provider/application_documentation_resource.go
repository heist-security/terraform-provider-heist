package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var (
	_ resource.ResourceWithConfigure        = (*applicationDocumentationResource)(nil)
	_ resource.ResourceWithImportState      = (*applicationDocumentationResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*applicationDocumentationResource)(nil)
	_ resource.ResourceWithConfigValidators = (*applicationDocumentationResource)(nil)
)

func newApplicationDocumentationResource() resource.Resource {
	return &applicationDocumentationResource{}
}

type applicationDocumentationResource struct {
	client *heist.ClientWithResponses
}

type applicationDocumentationModel struct {
	ID                types.String `tfsdk:"id"`
	ApplicationID     types.String `tfsdk:"application_id"`
	URL               types.String `tfsdk:"url"`
	File              types.String `tfsdk:"file"`
	FileSHA256        types.String `tfsdk:"file_sha256"`
	Context           types.String `tfsdk:"context"`
	DocumentationType types.String `tfsdk:"documentation_type"`
	Status            types.String `tfsdk:"status"`
	ErrorMessage      types.String `tfsdk:"error_message"`
	CreatedAt         types.String `tfsdk:"created_at"`
}

func (r *applicationDocumentationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application_documentation"
}

func (r *applicationDocumentationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keepState := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "API documentation Heist uses to test an application, from a URL or an uploaded JSON or YAML " +
			"file. Heist processes it asynchronously after creation; `status` and `error_message` show the result " +
			"when Terraform refreshes. Terraform doesn't retry failed processing. Documentation can't be edited, so " +
			"changing the URL, the file's content or the context replaces it. Heist only accepts documentation for an " +
			"application with credentials, directly or through a parent, so create the application's credentials " +
			"first. Destroying the resource deletes the documentation; routes Heist already discovered from it are kept.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Documentation ID.",
				Computed:      true,
				PlanModifiers: keepState,
			},
			"application_id": schema.StringAttribute{
				Description:   "ID of the application the documentation belongs to.",
				Required:      true,
				PlanModifiers: replace,
			},
			"url": schema.StringAttribute{
				Description:   "URL of the documentation. Exactly one of `url` and `file` is required.",
				Optional:      true,
				PlanModifiers: replace,
			},
			"file": schema.StringAttribute{
				Description: "Path to a local JSON or YAML documentation file to upload. Terraform hashes the file " +
					"when planning, so it must exist before `terraform plan`; a file created in the same apply, for " +
					"example by `local_file`, can't be used. Terraform replaces the documentation when the file's " +
					"content changes. Changing only the path " +
					"updates state without uploading again. Exactly one of `url` and `file` is required.",
				Optional:   true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"file_sha256": schema.StringAttribute{
				Description: "Hex-encoded SHA-256 of the uploaded file's content. Null for URL documentation and " +
					"after importing file documentation, until the next apply records the configured file.",
				Computed: true,
			},
			"context": schema.StringAttribute{
				Description:   "Notes that help Heist interpret the documentation, up to 1000 characters.",
				Optional:      true,
				PlanModifiers: replace,
				Validators:    []validator.String{stringvalidator.LengthAtMost(1000)},
			},
			"documentation_type": schema.StringAttribute{
				Description:   "`url` or `file`.",
				Computed:      true,
				PlanModifiers: keepState,
			},
			"status": schema.StringAttribute{
				Description:   "Processing status: `pending`, `processing`, `completed` or `failed`. Refreshed on each plan.",
				Computed:      true,
				PlanModifiers: keepState,
			},
			"error_message": schema.StringAttribute{
				Description:   "Why processing failed, when `status` is `failed`.",
				Computed:      true,
				PlanModifiers: keepState,
			},
			"created_at": schema.StringAttribute{
				Description:   "When the documentation was added.",
				Computed:      true,
				PlanModifiers: keepState,
			},
		},
	}
}

func (r *applicationDocumentationResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.ExactlyOneOf(path.MatchRoot("url"), path.MatchRoot("file")),
	}
}

func (r *applicationDocumentationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan hashes the configured file, so a content change plans a
// replacement. Documentation imported from Heist has no recorded hash; it
// adopts the configured file in place, since the API can't return the
// uploaded content to compare.
func (r *applicationDocumentationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan, state applicationDocumentationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	sum := types.StringNull()
	switch {
	case plan.File.IsUnknown():
		sum = types.StringUnknown()
	case !plan.File.IsNull():
		_, hash, err := readDocumentationFile(plan.File.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("file"), "Unable to read documentation file", err.Error())
			return
		}
		sum = types.StringValue(hash)
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("file_sha256"), sum)...)
	if req.State.Raw.IsNull() {
		return
	}
	adopting := state.FileSHA256.IsNull() && state.DocumentationType.ValueString() == string(heist.ApplicationDocumentationDocumentationTypeFile)
	if !adopting && !sum.Equal(state.FileSHA256) {
		resp.RequiresReplace.Append(path.Root("file_sha256"))
	}
}

func (r *applicationDocumentationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan applicationDocumentationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	appID, ok := parseID(plan.ApplicationID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	body := heist.AddApplicationDocumentationJSONRequestBody{Context: plan.Context.ValueStringPointer()}
	if plan.File.IsNull() {
		docType := heist.AddApplicationDocumentationJSONBodyDocumentationTypeUrl
		body.DocumentationType = &docType
		body.Url = plan.URL.ValueStringPointer()
	} else {
		name := plan.File.ValueString()
		content, hash, err := readDocumentationFile(name)
		if err == nil && hash != plan.FileSHA256.ValueString() {
			err = fmt.Errorf("%s changed after Terraform planned; plan again", name)
		}
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("file"), "Unable to read documentation file", err.Error())
			return
		}
		fileID, err := r.client.UploadApplicationDocumentation(ctx, filepath.Base(name), content)
		if err != nil {
			resp.Diagnostics.AddError("Unable to upload documentation file", err.Error())
			return
		}
		docType := heist.AddApplicationDocumentationJSONBodyDocumentationTypeFile
		body.DocumentationType = &docType
		body.FileId = &fileID
	}
	res, err := r.client.AddApplicationDocumentationWithResponse(ctx, appID, body)
	if err == nil && res.JSON201 == nil {
		err = errMissingBody
	}
	if err != nil {
		detail := err.Error()
		if heist.StatusCode(err) == http.StatusConflict {
			detail += "\n\nHeist needs credentials for the application, directly or through a parent, before it " +
				"accepts documentation. Create them first, for example with heist_application_credentials and depends_on."
		}
		resp.Diagnostics.AddError("Unable to add application documentation", detail)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, documentationState(plan, res.JSON201.Documentation))...)
}

// Read finds the documentation in its application, since the API has no
// endpoint for one documentation.
func (r *applicationDocumentationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state applicationDocumentationModel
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
		resp.Diagnostics.AddError("Unable to read application documentation", err.Error())
		return
	}
	for _, doc := range res.JSON200.Documentation {
		if doc.Id == state.ID.ValueString() {
			resp.Diagnostics.Append(resp.State.Set(ctx, documentationState(state, doc))...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

// Update only records a new path for unchanged file content, or the file an
// imported documentation was configured with. Every other change replaces
// the documentation.
func (r *applicationDocumentationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan applicationDocumentationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *applicationDocumentationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state applicationDocumentationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	appID, ok := parseID(state.ApplicationID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	docID, ok := parseID(state.ID.ValueString(), &resp.Diagnostics)
	if !ok {
		return
	}
	if _, err := r.client.DeleteApplicationDocumentationWithResponse(ctx, appID, docID); err != nil && !heist.IsNotFound(err) {
		resp.Diagnostics.AddError("Unable to delete application documentation", err.Error())
	}
}

// ImportState takes "<application_id>/<documentation_id>": documentation is
// only readable through its application.
func (r *applicationDocumentationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	appID, docID, ok := strings.Cut(req.ID, "/")
	if !ok || appID == "" || docID == "" {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("Expected <application_id>/<documentation_id>, got %q.", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("application_id"), appID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), docID)...)
}

// documentationState updates m from the API. Documentation is immutable, so
// the configured url and context are kept, except when importing, the only
// time documentation_type is null.
func documentationState(m applicationDocumentationModel, doc heist.ApplicationDocumentation) applicationDocumentationModel {
	if m.DocumentationType.IsNull() {
		if m.File.IsNull() {
			m.URL = types.StringPointerValue(doc.Url)
		}
		m.Context = types.StringPointerValue(doc.Context)
	}
	m.ID = types.StringValue(doc.Id)
	m.DocumentationType = types.StringValue(string(doc.DocumentationType))
	m.Status = types.StringValue(string(doc.Status))
	m.ErrorMessage = types.StringPointerValue(doc.ErrorMessage)
	m.CreatedAt = types.StringValue(doc.CreatedAt)
	return m
}

func readDocumentationFile(name string) (content []byte, sha256Hex string, err error) {
	content, err = os.ReadFile(name)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(content)
	return content, hex.EncodeToString(sum[:]), nil
}
