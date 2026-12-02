terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "< 5.0"
    }
  }
}

resource "cloudflare_zone" "z" {
  account_id = "f037e56e89293a057740de681ac9abbe"
  zone       = "example-c.com"
  lifecycle {
    prevent_destroy = true
  }
}
