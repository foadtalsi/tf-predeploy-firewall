terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.0"
    }
  }
}

# Valid in both majors: nothing to judge, so nothing was dropped.
resource "cloudflare_workers_kv_namespace" "kv" {
  account_id = "f037e56e89293a057740de681ac9abbe"
  title      = "sessions"
  lifecycle {
    prevent_destroy = true
  }
}
