package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/heist-security/heist-go/heist"
)

const documentationName = "heist_application_documentation.test"

func TestApplicationDocumentationResource_url(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	config := func(url string) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_application_documentation" "test" {
  application_id = %q
  url            = %q
  context        = "Staging API"
}
`, app.Id, url)
	}
	var firstID string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: config("https://app.example.com/openapi.json"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "documentation_type", "url"),
					resource.TestCheckResourceAttr(documentationName, "status", "pending"),
					resource.TestCheckResourceAttr(documentationName, "context", "Staging API"),
					resource.TestCheckNoResourceAttr(documentationName, "file_sha256"),
					resource.TestCheckNoResourceAttr(documentationName, "error_message"),
					resource.TestCheckResourceAttrSet(documentationName, "created_at"),
					resource.TestCheckResourceAttrWith(documentationName, "id", func(v string) error {
						firstID = v
						return nil
					}),
					api.checkDocumentation(1, 1),
				),
			},
			{
				// Processing results are refreshed without a plan or a retry.
				PreConfig: func() { api.failDocumentation(firstID, "Not an OpenAPI document") },
				Config:    config("https://app.example.com/openapi.json"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "status", "failed"),
					resource.TestCheckResourceAttr(documentationName, "error_message", "Not an OpenAPI document"),
					api.checkDocumentation(1, 1),
				),
			},
			{
				// Changing the URL replaces the documentation.
				Config: config("https://app.example.com/v2/openapi.json"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(documentationName, plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "url", "https://app.example.com/v2/openapi.json"),
					resource.TestCheckResourceAttr(documentationName, "status", "pending"),
					api.checkDocumentation(1, 2),
				),
			},
			{
				ResourceName:      documentationName,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: documentationImportID,
			},
		},
		CheckDestroy: api.checkDocumentation(0, 2),
	})
}

func TestApplicationDocumentationResource_file(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	dir := t.TempDir()
	first, second := filepath.Join(dir, "api.yaml"), filepath.Join(dir, "renamed.yaml")
	v1, v2 := "openapi: 3.1.0\ninfo: {title: v1}\n", "openapi: 3.1.0\ninfo: {title: v2}\n"
	config := func(file string) string {
		return api.providerConfig() + fmt.Sprintf(`
resource "heist_application_documentation" "test" {
  application_id = %q
  file           = %q
}
`, app.Id, file)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				PreConfig: func() { writeTestFile(t, first, v1) },
				Config:    config(first),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "documentation_type", "file"),
					resource.TestCheckResourceAttr(documentationName, "status", "pending"),
					resource.TestCheckResourceAttr(documentationName, "file_sha256", sha256Hex(v1)),
					resource.TestCheckNoResourceAttr(documentationName, "url"),
					api.checkDocumentation(1, 1),
					api.checkUploads(v1),
				),
			},
			{
				// An unchanged file converges without uploading again.
				Config: config(first),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					api.checkDocumentation(1, 1),
					api.checkUploads(v1),
				),
			},
			{
				// Moving the file without changing its content only updates state.
				PreConfig: func() { writeTestFile(t, second, v1) },
				Config:    config(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(documentationName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "file", second),
					api.checkDocumentation(1, 1),
					api.checkUploads(v1),
				),
			},
			{
				// Changing the content replaces the documentation.
				PreConfig: func() { writeTestFile(t, second, v2) },
				Config:    config(second),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(documentationName, plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "file_sha256", sha256Hex(v2)),
					api.checkDocumentation(1, 2),
					api.checkUploads(v1, v2),
				),
			},
			{
				// The API doesn't return the file, so import leaves it null.
				ResourceName:            documentationName,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateIdFunc:       documentationImportID,
				ImportStateVerifyIgnore: []string{"file", "file_sha256"},
			},
		},
		CheckDestroy: api.checkDocumentation(0, 2),
	})
}

// Imported file documentation adopts the configured file without uploading
// it again, then converges.
func TestApplicationDocumentationResource_importFile(t *testing.T) {
	api := newFakeAPI(t)
	app := api.addApplication(heist.Application{Url: "https://app.example.com/"})
	docID := api.seedFileDocumentation(app.Id)
	file := filepath.Join(t.TempDir(), "api.json")
	writeTestFile(t, file, `{"openapi":"3.1.0"}`)
	config := api.providerConfig() + fmt.Sprintf(`
resource "heist_application_documentation" "test" {
  application_id = %q
  file           = %q
}
`, app.Id, file)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config:             config,
				ResourceName:       documentationName,
				ImportState:        true,
				ImportStateId:      app.Id + "/" + docID,
				ImportStatePersist: true,
			},
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(documentationName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(documentationName, "id", docID),
					resource.TestCheckResourceAttr(documentationName, "file_sha256", sha256Hex(`{"openapi":"3.1.0"}`)),
					api.checkDocumentation(1, 0),
					api.checkUploads(),
				),
			},
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
		CheckDestroy: api.checkDocumentation(0, 0),
	})
}

func TestApplicationDocumentationResource_invalidConfig(t *testing.T) {
	api := newFakeAPI(t)
	for name, tc := range map[string]struct{ attrs, err string }{
		"url and file": {`url = "https://app.example.com/openapi.json"` + "\n" + `file = "api.yaml"`, `Exactly one of these attributes`},
		"neither":      {``, `Exactly one of these attributes`},
		"missing file": {`file = "does-not-exist.yaml"`, `Unable to read documentation file`},
	} {
		t.Run(name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(),
				Steps: []resource.TestStep{{
					Config: api.providerConfig() + fmt.Sprintf(`
resource "heist_application_documentation" "test" {
  application_id = %q
  %s
}
`, uuid.NewString(), tc.attrs),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(tc.err),
				}},
			})
		})
	}
}

func documentationImportID(s *terraform.State) (string, error) {
	rs, ok := s.RootModule().Resources[documentationName]
	if !ok {
		return "", fmt.Errorf("%s not in state", documentationName)
	}
	return rs.Primary.Attributes["application_id"] + "/" + rs.Primary.ID, nil
}

// checkDocumentation checks how many documentation entries exist and how
// many were ever added, since adding one starts a Heist workflow.
func (f *fakeAPI) checkDocumentation(count, adds int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.docs) != count || f.documentationAdds != adds {
			return fmt.Errorf("got %d documentation entries and %d adds, want %d and %d", len(f.docs), f.documentationAdds, count, adds)
		}
		return nil
	}
}

// checkUploads checks the content of every file uploaded, in any order.
func (f *fakeAPI) checkUploads(want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		got := map[string]int{}
		for _, content := range f.uploads {
			got[string(content)]++
		}
		for _, w := range want {
			got[w]--
		}
		for content, n := range got {
			if n != 0 {
				return fmt.Errorf("uploads differ from %q at %q", want, content)
			}
		}
		return nil
	}
}

func (f *fakeAPI) failDocumentation(id, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs[id].Status = heist.ApplicationDocumentationStatusFailed
	f.docs[id].ErrorMessage = &message
}

// seedFileDocumentation adds completed file documentation, as if it were
// uploaded outside Terraform, and returns its ID.
func (f *fakeAPI) seedFileDocumentation(appID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc := &heist.ApplicationDocumentation{
		Id: uuid.NewString(), ApplicationId: appID,
		DocumentationType: heist.ApplicationDocumentationDocumentationTypeFile,
		Status:            heist.ApplicationDocumentationStatusCompleted,
		CreatedAt:         "2026-11-23T00:00:00Z", UpdatedAt: "2026-11-23T00:00:00Z",
	}
	f.docs[doc.Id] = doc
	return doc.Id
}

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
