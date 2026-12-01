package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/heist-security/heist-go/heist"
)

const gitRepositoryName = "heist_application_git_repository.test"

func TestApplicationGitRepositoryResource(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	api.repos = []fakeRepository{
		{provider: "github", owner: "Acme", name: "Web", defaultBranch: "main"},
		{provider: "github", owner: "Acme", name: "Platform", defaultBranch: "develop"},
	}
	// Owner and name use different casing from the API's on purpose.
	config := func(name, extra string) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_application_git_repository" "test" {
  application_id = %q
  git_provider   = "github"
  owner          = "acme"
  name           = %q
  %s
}
`, app.Id, name, extra)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				// The API's default branch fills in an unset default_branch.
				Config: config("web", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(gitRepositoryName, "owner", "acme"),
					resource.TestCheckResourceAttr(gitRepositoryName, "name", "web"),
					resource.TestCheckResourceAttr(gitRepositoryName, "default_branch", "main"),
					resource.TestCheckNoResourceAttr(gitRepositoryName, "project"),
					resource.TestCheckNoResourceAttr(gitRepositoryName, "sub_path"),
					api.checkGitRepository(app.Id, "Web", "main", "", 1, 0),
				),
			},
			{
				// Canonical casing and the stored branch converge without linking again.
				Config: config("web", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: api.checkGitRepository(app.Id, "Web", "main", "", 1, 0),
			},
			{
				// Another repository replaces the link in place and reads its default branch.
				Config: config("platform", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(gitRepositoryName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(gitRepositoryName, "name", "platform"),
					resource.TestCheckResourceAttr(gitRepositoryName, "default_branch", "develop"),
					api.checkGitRepository(app.Id, "Platform", "develop", "", 2, 0),
				),
			},
			{
				Config: config("platform", `sub_path = "services/api"
  default_branch = "release"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(gitRepositoryName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(gitRepositoryName, "sub_path", "services/api"),
					resource.TestCheckResourceAttr(gitRepositoryName, "default_branch", "release"),
					api.checkGitRepository(app.Id, "Platform", "release", "services/api", 3, 0),
				),
			},
			{
				// A link removed outside Terraform is made again.
				PreConfig: func() { api.unlinkGitRepository(app.Id) },
				Config: config("platform", `sub_path = "services/api"
  default_branch = "release"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(gitRepositoryName, plancheck.ResourceActionCreate),
					},
				},
				Check: api.checkGitRepository(app.Id, "Platform", "release", "services/api", 4, 0),
			},
			{
				ResourceName:                         gitRepositoryName,
				ImportState:                          true,
				ImportStateVerify:                    true,
				ImportStateId:                        app.Id,
				ImportStateVerifyIdentifierAttribute: "application_id",
				// Import reads the API's canonical casing.
				ImportStateVerifyIgnore: []string{"owner", "name"},
			},
		},
		// Destroy unlinks the repository.
		CheckDestroy: api.checkGitRepository(app.Id, "", "", "", 4, 1),
	})
}

// Project is only valid, and required, for Azure DevOps. Both mistakes are
// caught at plan time, before linking enrolls anything in code review.
func TestApplicationGitRepositoryResourceProject(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	config := func(provider, extra string) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_application_git_repository" "test" {
  application_id = %q
  git_provider   = %q
  owner          = "acme"
  name           = "web"
  %s
}
`, app.Id, provider, extra)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config:      config("bitbucket", `project = "core"`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Unexpected project`),
			},
			{
				Config:      config("azure_devops", ""),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Missing project`),
			},
		},
	})
}

// checkGitRepository checks the application's linked repository name,
// branch and sub-path, with name "" for no link, and the number of links
// and unlinks.
func (f *fakeAPI) checkGitRepository(appID, name, branch, subPath string, attaches, detaches int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		app := f.apps[appID]
		var gotName, gotBranch string
		if repo := app.GitRepository; repo != nil {
			gotName, gotBranch = repo.Name, repo.DefaultBranch
		}
		if gotName != name || gotBranch != branch || ptrValue(app.GitSubPath) != subPath {
			return fmt.Errorf("linked %q branch %q sub-path %q, want %q branch %q sub-path %q",
				gotName, gotBranch, ptrValue(app.GitSubPath), name, branch, subPath)
		}
		if f.gitAttachCalls != attaches || f.gitDetachCalls != detaches {
			return fmt.Errorf("got %d links and %d unlinks, want %d and %d", f.gitAttachCalls, f.gitDetachCalls, attaches, detaches)
		}
		return nil
	}
}

// unlinkGitRepository removes the link as a change outside Terraform.
func (f *fakeAPI) unlinkGitRepository(appID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setGitRepository(f.apps[appID], nil, nil)
}
