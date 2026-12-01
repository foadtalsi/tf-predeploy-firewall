# Positives: deleting these deletes what they hold.
resource "kubernetes_namespace_v1" "payments" {
  metadata {
    name = "payments"
  }
}

resource "kubernetes_namespace" "legacy" {
  metadata {
    name = "legacy"
  }
}

resource "kubernetes_persistent_volume_claim_v1" "postgres_data" {
  metadata {
    name      = "postgres-data"
    namespace = "payments"
  }
  spec {
    access_modes       = ["ReadWriteOnce"]
    storage_class_name = "gp3"
    resources {
      requests = { storage = "200Gi" }
    }
  }
}

resource "kubernetes_persistent_volume_v1" "archive" {
  metadata {
    name = "archive"
  }
  spec {
    capacity                         = { storage = "1Ti" }
    access_modes                     = ["ReadWriteMany"]
    persistent_volume_reclaim_policy = "Delete"
    persistent_volume_source {
      nfs {
        server = "nfs.internal.example.com"
        path   = "/exports/archive"
      }
    }
  }
}

resource "cloudflare_zone" "main" {
  account = { id = var.account_id }
  name    = "example.com"
  type    = "full"
}

resource "cloudflare_r2_bucket" "uploads" {
  account_id = var.account_id
  name       = "user-uploads"
  location   = "weur"
}

resource "cloudflare_workers_kv_namespace" "sessions" {
  account_id = var.account_id
  title      = "sessions"
}

resource "cloudflare_d1_database" "app" {
  account_id = var.account_id
  name       = "app"
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "office" {
  account_id = var.account_id
  name       = "office"
  config_src = "cloudflare"
}

resource "cloudflare_zone_dnssec" "main" {
  zone_id = cloudflare_zone.main.id
  status  = "active"
}

# Near misses: protected stateful resources, and resources recreated from configuration.
resource "kubernetes_namespace_v1" "protected" {
  metadata {
    name = "ledger"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    selector {
      match_labels = { app = "web" }
    }
    template {
      metadata {
        labels = { app = "web" }
      }
      spec {
        container {
          name  = "web"
          image = "nginx:1.27"
        }
      }
    }
  }
}

resource "kubernetes_config_map_v1" "settings" {
  metadata {
    name = "settings"
  }
  data = {
    LOG_LEVEL = "info"
  }
}

resource "helm_release" "ingress" {
  name       = "ingress-nginx"
  repository = "https://kubernetes.github.io/ingress-nginx"
  chart      = "ingress-nginx"
  version    = "4.11.3"
}

resource "cloudflare_r2_bucket" "protected" {
  account_id = var.account_id
  name       = "ledger-exports"
  lifecycle {
    prevent_destroy = true
  }
}

resource "cloudflare_dns_record" "www" {
  zone_id = cloudflare_zone.main.id
  name    = "www"
  type    = "CNAME"
  content = "example.com"
  ttl     = 1
  proxied = true
}

resource "cloudflare_ruleset" "waf" {
  zone_id = cloudflare_zone.main.id
  name    = "Custom WAF"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    action      = "block"
    expression  = "(ip.src.country eq \"KP\")"
    description = "Block traffic from KP"
  }]
}

resource "cloudflare_workers_script" "api" {
  account_id  = var.account_id
  script_name = "api"
  content     = file("${path.module}/dist/worker.js")
}
