# Positives: SSL off or flexible, and TLS 1.0 or 1.1 accepted.
resource "cloudflare_zone_setting" "shop_ssl" {
  zone_id    = "0da42c8d2132a9ddaf714f9e7c920711"
  setting_id = "ssl"
  value      = "flexible"
}

resource "cloudflare_zone_setting" "blog_ssl" {
  zone_id    = "1b5f6e9a07c3d2e8f4a1b0c9d8e7f6a5"
  setting_id = "ssl"
  value      = "off"
}

resource "cloudflare_zone_setting" "api_ssl" {
  zone_id    = var.api_zone_id
  setting_id = "ssl"
  value      = "flexible"
}

resource "cloudflare_zone_setting" "legacy_ssl" {
  zone_id    = cloudflare_zone.legacy.id
  setting_id = "ssl"
  value      = "off"
}

resource "cloudflare_zone_setting" "docs_ssl" {
  zone_id    = local.docs_zone_id
  setting_id = "ssl"
  value      = "flexible"
}

resource "cloudflare_zone_setting" "shop_tls" {
  zone_id    = "0da42c8d2132a9ddaf714f9e7c920711"
  setting_id = "min_tls_version"
  value      = "1.0"
}

resource "cloudflare_zone_setting" "blog_tls" {
  zone_id    = "1b5f6e9a07c3d2e8f4a1b0c9d8e7f6a5"
  setting_id = "min_tls_version"
  value      = "1.1"
}

resource "cloudflare_zone_setting" "api_tls" {
  zone_id    = var.api_zone_id
  setting_id = "min_tls_version"
  value      = "1.0"
}

resource "cloudflare_zone_setting" "legacy_tls" {
  zone_id    = cloudflare_zone.legacy.id
  setting_id = "min_tls_version"
  value      = "1.1"
}

resource "cloudflare_zone_setting" "docs_tls" {
  zone_id    = local.docs_zone_id
  setting_id = "min_tls_version"
  value      = "1.0"
}

# Positives: R2 buckets served on their public r2.dev URL.
resource "cloudflare_r2_managed_domain" "assets" {
  account_id  = "f037e56e89293a057740de681ac9abbe"
  bucket_name = "assets"
  enabled     = true
}

resource "cloudflare_r2_managed_domain" "exports" {
  account_id  = var.account_id
  bucket_name = "customer-exports"
  enabled     = true
}

resource "cloudflare_r2_managed_domain" "backups" {
  account_id  = var.account_id
  bucket_name = cloudflare_r2_bucket.backups.name
  enabled     = true
}

resource "cloudflare_r2_managed_domain" "uploads" {
  account_id  = var.account_id
  bucket_name = "user-uploads"
  enabled     = true
}

resource "cloudflare_r2_managed_domain" "logs" {
  account_id  = var.account_id
  bucket_name = "access-logs"
  enabled     = true
}

# Positives: Access policies that bypass authentication, standalone and inline.
resource "cloudflare_zero_trust_access_policy" "health" {
  account_id = var.account_id
  name       = "Health checks"
  decision   = "bypass"
  include = [{
    everyone = {}
  }]
}

resource "cloudflare_zero_trust_access_policy" "office_ips" {
  account_id = var.account_id
  name       = "Office network"
  decision   = "bypass"
  include = [{
    ip = { ip = "203.0.113.0/24" }
  }]
}

resource "cloudflare_zero_trust_access_policy" "everyone" {
  account_id = var.account_id
  name       = "Public"
  decision   = "bypass"
  include = [{
    everyone = {}
  }]
}

resource "cloudflare_zero_trust_access_application" "admin" {
  account_id = var.account_id
  name       = "Admin panel"
  domain     = "admin.example.com"
  type       = "self_hosted"
  policies = [{
    name     = "Bypass for monitoring"
    decision = "bypass"
    include  = [{ everyone = {} }]
  }]
}

resource "cloudflare_zero_trust_access_application" "grafana" {
  account_id = var.account_id
  name       = "Grafana"
  domain     = "grafana.example.com"
  type       = "self_hosted"
  policies = [
    {
      name     = "Staff"
      decision = "allow"
      include  = [{ email_domain = { domain = "example.com" } }]
    },
    {
      name     = "Everyone else"
      decision = "bypass"
      include  = [{ everyone = {} }]
    },
  ]
}

# Near misses: strict SSL, modern TLS, other settings set to off, private buckets, custom
# domains, and Access policies that allow or deny.
resource "cloudflare_zone_setting" "strict_ssl" {
  zone_id    = var.zone_id
  setting_id = "ssl"
  value      = "strict"
}

resource "cloudflare_zone_setting" "always_online_off" {
  zone_id    = var.zone_id
  setting_id = "always_online"
  value      = "off"
}

resource "cloudflare_zone_setting" "ssl_from_variable" {
  zone_id    = var.zone_id
  setting_id = "ssl"
  value      = var.ssl_mode
}

resource "cloudflare_zone_setting" "modern_tls" {
  zone_id    = var.zone_id
  setting_id = "min_tls_version"
  value      = "1.2"
}

resource "cloudflare_zone_setting" "tls_1_3" {
  zone_id    = var.zone_id
  setting_id = "tls_1_3"
  value      = "on"
}

resource "cloudflare_r2_managed_domain" "private" {
  account_id  = var.account_id
  bucket_name = "internal-reports"
  enabled     = false
}

resource "cloudflare_r2_managed_domain" "from_variable" {
  account_id  = var.account_id
  bucket_name = "configurable"
  enabled     = var.public_dev_url
}

resource "cloudflare_r2_custom_domain" "cdn" {
  account_id  = var.account_id
  bucket_name = "assets"
  domain      = "cdn.example.com"
  zone_id     = var.zone_id
  enabled     = true
}

resource "cloudflare_zero_trust_access_policy" "staff" {
  account_id = var.account_id
  name       = "Staff"
  decision   = "allow"
  include = [{
    email_domain = { domain = "example.com" }
  }]
}

resource "cloudflare_zero_trust_access_policy" "blocked" {
  account_id = var.account_id
  name       = "Blocked countries"
  decision   = "deny"
  include = [{
    geo = { country_code = "KP" }
  }]
}

resource "cloudflare_zero_trust_access_application" "wiki" {
  account_id = var.account_id
  name       = "Wiki"
  domain     = "wiki.example.com"
  type       = "self_hosted"
  policies = [{
    name     = "Staff"
    decision = "allow"
    include  = [{ email_domain = { domain = "example.com" } }]
  }]
}
