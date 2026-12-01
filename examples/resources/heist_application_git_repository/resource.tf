# The repository must be visible through a git provider connected in Heist.
resource "heist_application_git_repository" "app" {
  application_id = heist_application.app.id
  git_provider   = "github"
  owner          = "example-org"
  name           = "platform"
  sub_path       = "services/web"
}
