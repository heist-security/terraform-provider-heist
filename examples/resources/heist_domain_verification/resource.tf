data "heist_domain" "example" {
  domain = "example.com"
}

resource "heist_domain_verification" "example" {
  domain_id = data.heist_domain.example.id
}

# Publish the challenge with Google Cloud DNS. Cloud DNS names end with a dot
# and TXT values are quoted.
resource "google_dns_record_set" "heist_challenge" {
  managed_zone = "example-com"
  name         = "${heist_domain_verification.example.record_name}."
  type         = heist_domain_verification.example.record_type
  ttl          = 300
  rrdatas      = ["\"${heist_domain_verification.example.record_value}\""]
}

# Or publish it with Amazon Route 53.
resource "aws_route53_record" "heist_challenge" {
  zone_id = "Z0123456789EXAMPLE"
  name    = heist_domain_verification.example.record_name
  type    = heist_domain_verification.example.record_type
  ttl     = 300
  records = [heist_domain_verification.example.record_value]
}
