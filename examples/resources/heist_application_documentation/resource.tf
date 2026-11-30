# Heist only accepts documentation for an application with credentials, so
# depend on the heist_application_credentials resource that links them.
resource "heist_application_documentation" "public_api" {
  application_id = heist_application.app.id
  url            = "https://app.example.com/openapi.json"
  context        = "Public REST API. Admin routes need the admin tenant."

  depends_on = [heist_application_credentials.app]
}

# Upload a local JSON or YAML file. Changing its content replaces the
# documentation.
resource "heist_application_documentation" "internal_api" {
  application_id = heist_application.app.id
  file           = "${path.module}/internal-api.yaml"

  depends_on = [heist_application_credentials.app]
}
