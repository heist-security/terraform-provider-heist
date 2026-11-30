data "heist_domain" "example" {
  domain = "example.com"
}

output "example_domain" {
  value = {
    id           = data.heist_domain.example.id
    verified     = data.heist_domain.example.verified
    auto_include = data.heist_domain.example.auto_include
  }
}
