package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const domainSettingsName = "heist_domain_settings.test"

func TestDomainSettingsResource(t *testing.T) {
	api := newFakeAPI(t)
	id := api.addDomain("example.com", true)
	config := func(autoInclude bool) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_domain_settings" "test" {
  domain_id    = %q
  auto_include = %t
}
`, id, autoInclude)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: config(false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainSettingsName, "auto_include", "false"),
					api.checkAutoInclude(id, false, 1),
				),
			},
			{
				// A repeated apply makes no calls.
				Config: config(false),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: api.checkAutoInclude(id, false, 1),
			},
			{
				Config: config(true),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(domainSettingsName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainSettingsName, "auto_include", "true"),
					api.checkAutoInclude(id, true, 2),
				),
			},
			{
				// A change made outside Terraform shows up as drift.
				PreConfig: func() { api.setAutoInclude(id, false) },
				Config:    config(true),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(domainSettingsName, plancheck.ResourceActionUpdate),
					},
				},
				Check: api.checkAutoInclude(id, true, 3),
			},
			{
				ResourceName:                         domainSettingsName,
				ImportState:                          true,
				ImportStateVerify:                    true,
				ImportStateId:                        id,
				ImportStateVerifyIdentifierAttribute: "domain_id",
			},
		},
		// Destroy leaves the setting as it is.
		CheckDestroy: api.checkAutoInclude(id, true, 3),
	})
}

// checkAutoInclude checks the domain's setting and the number of updates.
func (f *fakeAPI) checkAutoInclude(id string, want bool, calls int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := f.domains[id].AutoInclude; got != want {
			return fmt.Errorf("auto_include is %t, want %t", got, want)
		}
		if f.autoIncludeCalls != calls {
			return fmt.Errorf("got %d auto-include updates, want %d", f.autoIncludeCalls, calls)
		}
		return nil
	}
}

func (f *fakeAPI) setAutoInclude(id string, autoInclude bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains[id].AutoInclude = autoInclude
}
