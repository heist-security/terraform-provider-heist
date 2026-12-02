# The repository must be visible through a git provider connected in Heist.
resource "heist_code_review_repository" "platform" {
  git_provider            = "github"
  owner                   = "example-org"
  name                    = "platform"
  review_include_patterns = ["services/", "*.go"]
  review_exclude_patterns = ["*_test.go", "vendor/"]
}
