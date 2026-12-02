terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

resource "cloudflare_zone" "z" {
  account_id = "f037e56e89293a057740de681ac9abbe"
  zone       = "example-b.com"
  lifecycle {
    prevent_destroy = true
  }
}
