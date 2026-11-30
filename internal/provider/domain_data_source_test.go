package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func TestDomainDataSource(t *testing.T) {
	api := newFakeAPI(t)
	id := api.addDomain("example.com", true)
	api.addDomain("example.org", false)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: api.providerConfig() + fmt.Sprintf(`
data "heist_domain" "by_id" {
  id = %q
}

data "heist_domain" "by_name" {
  domain = "Example.com"
}
`, id),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.heist_domain.by_id", "domain", "example.com"),
					resource.TestCheckResourceAttr("data.heist_domain.by_id", "auto_include", "true"),
					resource.TestCheckResourceAttr("data.heist_domain.by_id", "verified", "false"),
					resource.TestCheckResourceAttrSet("data.heist_domain.by_id", "created_at"),
					resource.TestCheckResourceAttr("data.heist_domain.by_name", "id", id),
					resource.TestCheckResourceAttr("data.heist_domain.by_name", "domain", "Example.com"),
				),
			},
			{
				Config: api.providerConfig() + `
data "heist_domain" "missing" {
  domain = "example.net"
}
`,
				ExpectError: regexp.MustCompile(`No workspace domain is named "example.net"`),
			},
			{
				Config: api.providerConfig() + `
data "heist_domain" "missing" {
  id = "00000000-0000-4000-8000-000000000000"
}
`,
				ExpectError: regexp.MustCompile(`Domain not found`),
			},
		},
	})
}
