# A commented-out constraint is not a constraint:
# required_providers { cloudflare = { version = "< 0.0.1" } }

resource "cloudflare_zone" "z" {
  account = { id = "f037e56e89293a057740de681ac9abbe" }
  name    = "example.org"
  invented_argument = true
  lifecycle {
    prevent_destroy = true
  }
}
