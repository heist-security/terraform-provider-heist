package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/heist-security/heist-go/heist"
)

func TestRoutesDataSource(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/", InScope: true, MainTarget: true})
	other := api.addApplication(heist.Application{Url: "https://other.example.com/"})
	// More routes than fit on one 100-item page.
	for i := range 105 {
		api.addRoute(app, heist.Route{Url: fmt.Sprintf("https://app.example.com/api/items/%03d", i), RouteType: "rest_endpoint"}, false)
	}
	high := heist.RouteMaxFindingSeverity("HIGH")
	critical := heist.RouteMaxFindingSeverity("CRITICAL")
	graphql := api.addRoute(app, heist.Route{
		Url:                     "https://app.example.com/graphql",
		RouteType:               "graphql_operation",
		HttpMethods:             []string{"POST"},
		Tags:                    []string{"auth"},
		GraphqlOperationName:    new("DeleteUser"),
		GraphqlOperationType:    new("mutation"),
		AccessLevel:             "public",
		Reachable:               true,
		Supported:               true,
		FindingsCount:           3,
		MaxFindingSeverity:      &high,
		MaxFindingSeverityCount: 2,
		LastCheckedAt:           new("2026-11-29T00:00:00Z"),
	}, false)
	tool := api.addRoute(other, heist.Route{
		Url:                "https://other.example.com/mcp",
		RouteType:          "mcp_tool",
		McpToolName:        new("run_query"),
		FindingsCount:      1,
		MaxFindingSeverity: &critical,
	}, false)
	page := api.addRoute(nil, heist.Route{Url: "https://cdn.example.com/", RouteType: "webpage"}, false)
	archived := api.addRoute(app, heist.Route{Url: "https://app.example.com/old", RouteType: "webpage"}, true)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{{
			Config: api.providerConfig() + fmt.Sprintf(`
data "heist_routes" "all" {}

data "heist_routes" "app" {
  application_id = %q
}

data "heist_routes" "types" {
  route_types = ["graphql_operation", "mcp_tool"]
}

data "heist_routes" "severe" {
  severities = ["HIGH", "CRITICAL"]
}

data "heist_routes" "no_findings" {
  severities = ["NONE"]
}

data "heist_routes" "out_of_scope" {
  in_scope = false
}

data "heist_routes" "archived" {
  archived = true
}

data "heist_routes" "search" {
  search = "GRAPHQL"
}

data "heist_routes" "unmatched" {
  route_types = ["webpage"]
  severities  = ["HIGH"]
}
`, app.Id),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.heist_routes.all", "routes.#", "108"),
				checkIDsSorted("data.heist_routes.all", "routes"),
				resource.TestCheckResourceAttr("data.heist_routes.app", "routes.#", "106"),
				resource.TestCheckResourceAttr("data.heist_routes.types", "routes.#", "2"),
				resource.TestCheckTypeSetElemNestedAttrs("data.heist_routes.types", "routes.*", map[string]string{"id": graphql.Id}),
				resource.TestCheckTypeSetElemNestedAttrs("data.heist_routes.types", "routes.*", map[string]string{
					"id":                     tool.Id,
					"application_id":         other.Id,
					"mcp_tool_name":          "run_query",
					"max_finding_severity":   "CRITICAL",
					"graphql_operation_name": "",
				}),
				resource.TestCheckResourceAttr("data.heist_routes.severe", "routes.#", "2"),
				resource.TestCheckResourceAttr("data.heist_routes.no_findings", "routes.#", "106"),
				resource.TestCheckResourceAttr("data.heist_routes.out_of_scope", "routes.#", "1"),
				resource.TestCheckResourceAttr("data.heist_routes.out_of_scope", "routes.0.id", tool.Id),
				resource.TestCheckResourceAttr("data.heist_routes.archived", "routes.#", "1"),
				resource.TestCheckResourceAttr("data.heist_routes.archived", "routes.0.id", archived.Id),
				resource.TestCheckResourceAttr("data.heist_routes.unmatched", "routes.#", "0"),

				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.#", "1"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.id", graphql.Id),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.url", graphql.Url),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.route_type", "graphql_operation"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.application_id", app.Id),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.http_methods.#", "1"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.http_methods.0", "POST"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.tags.0", "auth"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.graphql_operation_name", "DeleteUser"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.graphql_operation_type", "mutation"),
				resource.TestCheckNoResourceAttr("data.heist_routes.search", "routes.0.mcp_tool_name"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.access_level", "public"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.reachable", "true"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.supported", "true"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.findings_count", "3"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.max_finding_severity", "HIGH"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.max_finding_severity_count", "2"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.last_checked_at", "2026-11-29T00:00:00Z"),
				resource.TestCheckResourceAttr("data.heist_routes.search", "routes.0.created_at", graphql.CreatedAt),

				resource.TestCheckTypeSetElemNestedAttrs("data.heist_routes.all", "routes.*", map[string]string{
					"id":                   page.Id,
					"access_level":         "unknown",
					"http_methods.#":       "0",
					"tags.#":               "0",
					"findings_count":       "0",
					"max_finding_severity": "",
					"application_id":       "",
					"last_checked_at":      "",
				}),
				api.checkScopeCalls(0),
			),
		}},
	})
}

func TestRoutesDataSource_invalidFilters(t *testing.T) {
	api := newFakeAPI(t)
	config := func(args string) string {
		return api.providerConfig() + fmt.Sprintf("data \"heist_routes\" \"test\" {\n%s\n}\n", args)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config:      config(`route_types = ["page"]`),
				ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`),
			},
			{
				Config:      config(`severities = ["high"]`),
				ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`),
			},
			{
				Config:      config(`application_id = "not-a-uuid"`),
				ExpectError: regexp.MustCompile(`Invalid Heist ID`),
			},
		},
	})
}

// addRoute seeds a route of app, or of no application when app is nil,
// filling in the ID, creation time, access level and lists when they are
// unset.
func (f *fakeAPI) addRoute(app *heist.Application, route heist.Route, archived bool) *heist.Route {
	f.mu.Lock()
	defer f.mu.Unlock()
	if route.Id == "" {
		route.Id = uuid.NewString()
	}
	if route.CreatedAt == "" {
		route.CreatedAt = "2026-11-23T00:00:00Z"
	}
	if route.AccessLevel == "" {
		route.AccessLevel = "unknown"
	}
	route.HttpMethods = nonNil(route.HttpMethods)
	route.Tags = nonNil(route.Tags)
	if app != nil {
		route.Application = &struct {
			Id      string  `json:"id"`
			InScope bool    `json:"inScope"`
			Url     *string `json:"url"`
		}{Id: app.Id, InScope: app.InScope, Url: &app.Url}
	}
	f.routes[route.Id] = &fakeRoute{Route: route, archived: archived}
	return &route
}
