package provider

import (
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/heist-security/heist-go/heist"
)

const codeReviewRepositoryName = "heist_code_review_repository.test"

func codeReviewRepositoryConfig(api *fakeAPI, extra string) string {
	return api.providerConfig() + fmt.Sprintf(`
resource "heist_code_review_repository" "test" {
  git_provider = "github"
  owner        = "Acme"
  name         = "Web"
  %s
}
`, extra)
}

func TestCodeReviewRepositoryResource(t *testing.T) {
	api := newFakeAPI(t)
	api.repos = []fakeRepository{{provider: "github", owner: "Acme", name: "Web", defaultBranch: "main"}}
	scoped := `review_include_patterns = ["src/", "*.ts"]
  review_exclude_patterns = ["*.test.ts"]`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				// Create enrolls the repository and then sets its scope.
				Config: codeReviewRepositoryConfig(api, scoped),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(codeReviewRepositoryName, "id"),
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "default_branch", "main"),
					resource.TestCheckNoResourceAttr(codeReviewRepositoryName, "project"),
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "review_include_patterns.#", "2"),
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "review_include_patterns.1", "*.ts"),
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "review_exclude_patterns.0", "*.test.ts"),
					api.checkCodeReview("main", []string{"src/", "*.ts"}, []string{"*.test.ts"}, 1, 1, 0),
				),
			},
			{
				// Repeated applies converge without calls.
				Config: codeReviewRepositoryConfig(api, scoped),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: api.checkCodeReview("main", []string{"src/", "*.ts"}, []string{"*.test.ts"}, 1, 1, 0),
			},
			{
				// Editing the patterns updates them in place.
				Config: codeReviewRepositoryConfig(api, `review_exclude_patterns = ["vendor/"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(codeReviewRepositoryName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "review_include_patterns.#", "0"),
					api.checkCodeReview("main", []string{}, []string{"vendor/"}, 1, 2, 0),
				),
			},
			{
				// The branch updates in place without touching the scope.
				Config: codeReviewRepositoryConfig(api, `review_exclude_patterns = ["vendor/"]
  default_branch = "release"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(codeReviewRepositoryName, plancheck.ResourceActionUpdate),
					},
				},
				Check: api.checkCodeReview("release", []string{}, []string{"vendor/"}, 2, 2, 0),
			},
			{
				// Removing the branch keeps it.
				Config: codeReviewRepositoryConfig(api, `review_exclude_patterns = ["vendor/"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      codeReviewRepositoryName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
		// Destroy removes the enrollment.
		CheckDestroy: api.checkCodeReview("", nil, nil, 2, 2, 1),
	})
}

// Creating the resource adopts an enrollment made by linking the repository
// to an application, and destroying it unlinks the application.
func TestCodeReviewRepositoryResourceAdoptsLinkedRepository(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	api.repos = []fakeRepository{{provider: "github", owner: "Acme", name: "Web", defaultBranch: "main"}}
	link := fmt.Sprintf(`
resource "heist_application_git_repository" "test" {
  application_id = %q
  git_provider   = "github"
  owner          = "Acme"
  name           = "Web"
  default_branch = "release"
}
`, app.Id)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: api.providerConfig() + link,
				Check: func(*terraform.State) error {
					api.mu.Lock()
					defer api.mu.Unlock()
					// Give the enrollment a scope the configuration below clears.
					for _, repo := range api.reviewRepos {
						repo.ReviewScope.Exclude = []string{"old/"}
					}
					return nil
				},
			},
			{
				// Adopting without a branch sets the repository's default
				// branch, so the link plans to restore its own.
				Config:             codeReviewRepositoryConfig(api, "") + link,
				ExpectNonEmptyPlan: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(codeReviewRepositoryName, "default_branch", "main"),
					api.checkCodeReview("main", []string{}, []string{}, 1, 1, 0),
				),
			},
			{
				// Adopting with the link's branch converges.
				Config: codeReviewRepositoryConfig(api, `default_branch = "release"`) + link,
				Check:  api.checkCodeReview("release", []string{}, []string{}, 2, 1, 0),
			},
			{
				// Destroying the enrollment unlinks the application, so the
				// link plans to be made again.
				Config:             api.providerConfig() + link,
				ExpectNonEmptyPlan: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					api.checkCodeReview("", nil, nil, 2, 1, 1),
					api.checkGitRepository(app.Id, "", "", "", 2, 0),
				),
			},
		},
	})
}

// Patterns the API would normalize, and project for the wrong provider,
// fail at plan time.
func TestCodeReviewRepositoryResourceValidation(t *testing.T) {
	api := newFakeAPI(t)
	plan := func(extra, want string) resource.TestStep {
		return resource.TestStep{
			Config:      codeReviewRepositoryConfig(api, extra),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(want),
		}
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			plan(`review_include_patterns = ["./src"]`, `starts with \./`),
			plan(`review_exclude_patterns = [" "]`, `is blank`),
			plan(`review_exclude_patterns = ["a", "a"]`, `Duplicate List Value`),
			plan(`review_exclude_patterns = ["/abs"]`, `starts with /`),
			plan(`review_exclude_patterns = ["src/../x"]`, `\.\. segment`),
			plan(`project = "core"`, `Unexpected project`),
		},
	})
}

// checkCodeReview checks the single enrollment's branch and scope, with
// branch "" for none, and the number of enrollments, scope updates and
// removals.
func (f *fakeAPI) checkCodeReview(branch string, include, exclude []string, adds, scopes, removes int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.reviewAdds != adds || f.reviewScopeCalls != scopes || f.reviewRemoves != removes {
			return fmt.Errorf("got %d enrollments, %d scope updates and %d removals, want %d, %d and %d",
				f.reviewAdds, f.reviewScopeCalls, f.reviewRemoves, adds, scopes, removes)
		}
		if branch == "" {
			if len(f.reviewRepos) != 0 {
				return fmt.Errorf("got %d enrollments, want none", len(f.reviewRepos))
			}
			return nil
		}
		if len(f.reviewRepos) != 1 {
			return fmt.Errorf("got %d enrollments, want 1", len(f.reviewRepos))
		}
		for _, repo := range f.reviewRepos {
			if repo.DefaultBranch != branch || !slices.Equal(repo.ReviewScope.Include, include) ||
				!slices.Equal(repo.ReviewScope.Exclude, exclude) {
				return fmt.Errorf("got branch %q include %q exclude %q, want %q, %q and %q", repo.DefaultBranch,
					repo.ReviewScope.Include, repo.ReviewScope.Exclude, branch, include, exclude)
			}
		}
		return nil
	}
}
