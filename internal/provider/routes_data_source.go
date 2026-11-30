package provider

import (
	"context"
	"iter"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/heist-security/heist-go/heist"
)

var _ datasource.DataSourceWithConfigure = (*routesDataSource)(nil)

func newRoutesDataSource() datasource.DataSource {
	return &routesDataSource{}
}

type routesDataSource struct {
	client *heist.ClientWithResponses
}

type routesDataModel struct {
	ApplicationID types.String     `tfsdk:"application_id"`
	RouteTypes    []string         `tfsdk:"route_types"`
	Severities    []string         `tfsdk:"severities"`
	InScope       types.Bool       `tfsdk:"in_scope"`
	Archived      types.Bool       `tfsdk:"archived"`
	Search        types.String     `tfsdk:"search"`
	Routes        []routeDataModel `tfsdk:"routes"`
}

type routeDataModel struct {
	ID                      types.String `tfsdk:"id"`
	URL                     types.String `tfsdk:"url"`
	RouteType               types.String `tfsdk:"route_type"`
	ApplicationID           types.String `tfsdk:"application_id"`
	HTTPMethods             []string     `tfsdk:"http_methods"`
	Tags                    []string     `tfsdk:"tags"`
	GraphQLOperationName    types.String `tfsdk:"graphql_operation_name"`
	GraphQLOperationType    types.String `tfsdk:"graphql_operation_type"`
	MCPToolName             types.String `tfsdk:"mcp_tool_name"`
	AccessLevel             types.String `tfsdk:"access_level"`
	Reachable               types.Bool   `tfsdk:"reachable"`
	Supported               types.Bool   `tfsdk:"supported"`
	FindingsCount           types.Int64  `tfsdk:"findings_count"`
	MaxFindingSeverity      types.String `tfsdk:"max_finding_severity"`
	MaxFindingSeverityCount types.Int64  `tfsdk:"max_finding_severity_count"`
	LastCheckedAt           types.String `tfsdk:"last_checked_at"`
	CreatedAt               types.String `tfsdk:"created_at"`
}

func (d *routesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_routes"
}

func (d *routesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	oneOf := func(values ...string) []validator.Set {
		return []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf(values...))}
	}
	computedString := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Description: description, Computed: true}
	}
	resp.Schema = schema.Schema{
		Description: "Lists the routes Heist has discovered in the workspace that match every filter set. " +
			"Results include finding aggregates and access checks, so they change as Heist tests the application.",
		Attributes: map[string]schema.Attribute{
			"application_id": schema.StringAttribute{
				Description: "Only routes of the application with this ID.",
				Optional:    true,
			},
			"route_types": schema.SetAttribute{
				Description: "Only routes of any of these types: `webpage`, `rest_endpoint`, `graphql_operation`, " +
					"`mcp_tool`, `trpc_procedure`, `supabase_endpoint`, `websocket_endpoint` or `framework_route`.",
				ElementType: types.StringType,
				Optional:    true,
				Validators: oneOf("webpage", "rest_endpoint", "graphql_operation", "mcp_tool",
					"trpc_procedure", "supabase_endpoint", "websocket_endpoint", "framework_route"),
			},
			"severities": schema.SetAttribute{
				Description: "Only routes with published findings of any of these severities: `INFORMATIONAL`, `LOW`, " +
					"`MEDIUM`, `HIGH` or `CRITICAL`. `NONE` matches routes without published findings.",
				ElementType: types.StringType,
				Optional:    true,
				Validators:  oneOf("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"),
			},
			"in_scope": schema.BoolAttribute{
				Description: "Only routes of applications that are (`true`) or are not (`false`) in testing scope.",
				Optional:    true,
			},
			"archived": schema.BoolAttribute{
				Description: "List archived routes instead of active ones when `true`.",
				Optional:    true,
			},
			"search": schema.StringAttribute{
				Description: "Only routes matching this text, as the Heist API's route search defines it.",
				Optional:    true,
			},
			"routes": schema.ListNestedAttribute{
				Description: "Matching routes, sorted by ID.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":             computedString("Route ID."),
					"url":            computedString("Route URL."),
					"route_type":     computedString("Route type, one of the values `route_types` accepts."),
					"application_id": computedString("ID of the application the route belongs to, or null when it has none."),
					"http_methods": schema.ListAttribute{
						Description: "HTTP methods Heist has seen for the route.",
						ElementType: types.StringType,
						Computed:    true,
					},
					"tags":                   schema.ListAttribute{Description: "Route tags.", ElementType: types.StringType, Computed: true},
					"graphql_operation_name": computedString("GraphQL operation name, or null for other route types."),
					"graphql_operation_type": computedString("GraphQL operation type, or null for other route types."),
					"mcp_tool_name":          computedString("MCP tool name, or null for other route types."),
					"access_level": computedString("`public` when an unauthenticated replay succeeded, `protected` when " +
						"checks ran but none succeeded unauthenticated, or `unknown` before any check."),
					"reachable":      schema.BoolAttribute{Description: "Whether scheduled route checks can select the route.", Computed: true},
					"supported":      schema.BoolAttribute{Description: "Whether Heist's full route check can test the route.", Computed: true},
					"findings_count": schema.Int64Attribute{Description: "Number of published findings on the route.", Computed: true},
					"max_finding_severity": computedString(
						"Highest severity of the route's published findings, or null when it has none."),
					"max_finding_severity_count": schema.Int64Attribute{
						Description: "Number of published findings with the highest severity.",
						Computed:    true,
					},
					"last_checked_at": computedString("When Heist last checked the route, or null before any check."),
					"created_at":      computedString("When Heist discovered the route."),
				}},
			},
		},
	}
}

func (d *routesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *routesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state routesDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	params := heist.ListRoutesParams{
		RouteTypes:     enumParams[heist.ListRoutesParamsRouteTypes](state.RouteTypes),
		SeverityFilter: enumParams[heist.ListRoutesParamsSeverityFilter](state.Severities),
		InScope:        boolParam[heist.ListRoutesParamsInScope](state.InScope),
		Archived:       boolParam[heist.ListRoutesParamsArchived](state.Archived),
		Search:         state.Search.ValueStringPointer(),
	}
	if !state.ApplicationID.IsNull() {
		id, ok := parseID(state.ApplicationID.ValueString(), &resp.Diagnostics)
		if !ok {
			return
		}
		params.ApplicationId = &id
	}

	state.Routes = []routeDataModel{}
	for route, err := range allRoutes(ctx, d.client, params) {
		if err != nil {
			resp.Diagnostics.AddError("Unable to list routes", err.Error())
			return
		}
		state.Routes = append(state.Routes, routeData(route))
	}
	// The contract defines no list order, so sort for a stable plan.
	slices.SortFunc(state.Routes, func(a, b routeDataModel) int {
		return strings.Compare(a.ID.ValueString(), b.ID.ValueString())
	})
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// allRoutes yields every route matching params once, in the largest pages
// the API returns. Like allApplications, it skips a route repeated when the
// list shifts while paging.
func allRoutes(ctx context.Context, client *heist.ClientWithResponses, params heist.ListRoutesParams) iter.Seq2[heist.Route, error] {
	size := 100
	params.Size = &size
	routes := heist.Paginate(ctx, func(ctx context.Context, page int) ([]heist.Route, int, error) {
		params.Page = &page
		res, err := client.ListRoutesWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, errMissingBody
		}
		return res.JSON200.Items, res.JSON200.Total, nil
	})
	return uniqueByID(routes, func(r heist.Route) string { return r.Id })
}

func routeData(r heist.Route) routeDataModel {
	m := routeDataModel{
		ID:                      types.StringValue(r.Id),
		URL:                     types.StringValue(r.Url),
		RouteType:               types.StringValue(string(r.RouteType)),
		ApplicationID:           types.StringNull(),
		HTTPMethods:             nonNil(r.HttpMethods),
		Tags:                    nonNil(r.Tags),
		GraphQLOperationName:    types.StringPointerValue(r.GraphqlOperationName),
		GraphQLOperationType:    types.StringPointerValue(r.GraphqlOperationType),
		MCPToolName:             types.StringPointerValue(r.McpToolName),
		AccessLevel:             types.StringValue(string(r.AccessLevel)),
		Reachable:               types.BoolValue(r.Reachable),
		Supported:               types.BoolValue(r.Supported),
		FindingsCount:           types.Int64Value(int64(r.FindingsCount)),
		MaxFindingSeverity:      types.StringPointerValue((*string)(r.MaxFindingSeverity)),
		MaxFindingSeverityCount: types.Int64Value(int64(r.MaxFindingSeverityCount)),
		LastCheckedAt:           types.StringPointerValue(r.LastCheckedAt),
		CreatedAt:               types.StringValue(r.CreatedAt),
	}
	if r.Application != nil {
		m.ApplicationID = types.StringValue(r.Application.Id)
	}
	return m
}

// enumParams converts optional set values to the API's repeated query
// parameter, or nil when none are set.
func enumParams[T ~string](values []string) *[]T {
	if len(values) == 0 {
		return nil
	}
	params := make([]T, len(values))
	for i, v := range values {
		params[i] = T(v)
	}
	return &params
}
