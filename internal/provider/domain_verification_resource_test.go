package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const domainVerificationName = "heist_domain_verification.test"

func TestDomainVerificationResource(t *testing.T) {
	api := newFakeAPI(t)
	first := api.addDomain("example.com", false)
	second := api.addDomain("example.org", false)
	config := func(domainID string) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_domain_verification" "test" {
  domain_id = %q
}
`, domainID)
	}
	var value string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: config(first),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainVerificationName, "domain", "example.com"),
					resource.TestCheckResourceAttr(domainVerificationName, "record_name", "_challenge.example.com"),
					resource.TestCheckResourceAttr(domainVerificationName, "record_type", "TXT"),
					resource.TestCheckResourceAttr(domainVerificationName, "verified", "false"),
					resource.TestCheckResourceAttrWith(domainVerificationName, "record_value", func(v string) error {
						value = v
						return nil
					}),
					api.checkChallengeRequests(1),
				),
			},
			{
				// Verification in Heist is refreshed without a plan or a new
				// challenge.
				PreConfig: func() { api.setDomainVerified(first) },
				Config:    config(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainVerificationName, "verified", "true"),
					resource.TestCheckResourceAttrPtr(domainVerificationName, "record_value", &value),
					api.checkChallengeRequests(1),
				),
			},
			{
				// Changing the domain replaces the resource.
				Config: config(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(domainVerificationName, plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainVerificationName, "domain", "example.org"),
					resource.TestCheckResourceAttr(domainVerificationName, "record_name", "_challenge.example.org"),
					api.checkChallengeRequests(2),
				),
			},
			{
				ResourceName:                         domainVerificationName,
				ImportState:                          true,
				ImportStateVerify:                    true,
				ImportStateId:                        second,
				ImportStateVerifyIdentifierAttribute: "domain_id",
			},
			{
				// A domain without a challenge plans creating one.
				PreConfig: func() { api.clearChallenge(second) },
				Config:    config(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(domainVerificationName, plancheck.ResourceActionCreate),
					},
				},
				Check: api.checkChallengeRequests(3),
			},
		},
		// Destroy keeps the challenge, which Heist can't withdraw.
		CheckDestroy: func(*terraform.State) error {
			api.mu.Lock()
			defer api.mu.Unlock()
			if api.domains[first].token == "" || api.domains[second].token == "" {
				return fmt.Errorf("destroy removed a challenge")
			}
			return nil
		},
	})
}

func (f *fakeAPI) checkChallengeRequests(want int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.challengeRequests != want {
			return fmt.Errorf("got %d challenge requests, want %d", f.challengeRequests, want)
		}
		return nil
	}
}

func (f *fakeAPI) setDomainVerified(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains[id].Verified = true
}

func (f *fakeAPI) clearChallenge(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains[id].token = ""
}
