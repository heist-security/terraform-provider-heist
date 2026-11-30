data "heist_domain" "example" {
  domain = "example.com"
}

resource "heist_domain_settings" "example" {
  domain_id    = data.heist_domain.example.id
  auto_include = true
}
