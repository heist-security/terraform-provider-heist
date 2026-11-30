# Fail plans while the application has a route reachable without
# authentication that has high or critical findings.
data "heist_application" "app" {
  url = "https://app.example.com"
}

data "heist_routes" "severe" {
  application_id = data.heist_application.app.id
  severities     = ["HIGH", "CRITICAL"]

  lifecycle {
    postcondition {
      condition     = alltrue([for r in self.routes : r.access_level != "public"])
      error_message = "Public routes with high or critical findings: ${join(", ", [for r in self.routes : r.url if r.access_level == "public"])}"
    }
  }
}
