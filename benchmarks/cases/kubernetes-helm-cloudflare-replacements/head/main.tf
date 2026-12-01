resource "kubernetes_namespace_v1" "payments" {
  metadata {
    name = "payments-v2"
  }
}

resource "kubernetes_persistent_volume_claim_v1" "data" {
  metadata {
    name      = "data"
    namespace = "payments"
  }
  spec {
    access_modes       = ["ReadWriteOnce"]
    storage_class_name = "gp3"
    resources {
      requests = { storage = "100Gi" }
    }
  }
}

resource "kubernetes_stateful_set_v1" "queue" {
  metadata {
    name = "queue"
  }
  spec {
    service_name = "queue-headless"
    replicas     = 3
    selector {
      match_labels = { app = "queue" }
    }
    template {
      metadata {
        labels = { app = "queue" }
      }
      spec {
        container {
          name  = "rabbitmq"
          image = "rabbitmq:3.13"
        }
      }
    }
  }
}

resource "helm_release" "monitoring" {
  name       = "kube-prometheus-stack"
  repository = "https://prometheus-community.github.io/helm-charts"
  chart      = "kube-prometheus-stack"
  version    = "65.1.0"
  namespace  = "monitoring"
}

resource "cloudflare_zone" "main" {
  account = { id = var.account_id }
  name    = "example.org"
}

resource "cloudflare_r2_bucket" "media" {
  account_id = var.account_id
  name       = "media"
  location   = "weur"
}

resource "cloudflare_dns_record" "api" {
  zone_id = var.zone_id
  name    = "api"
  type    = "CNAME"
  content = "api.backend.example.net"
  ttl     = 1
  proxied = true
}

resource "cloudflare_ruleset" "waf" {
  zone_id = var.zone_id
  name    = "Custom rules"
  kind    = "zone"
  phase   = "http_ratelimit"
  rules = [{
    action     = "block"
    expression = "(ip.src.country eq \"KP\")"
  }]
}

# In-place updates.
resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    replicas = 4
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

resource "kubernetes_namespace_v1" "labelled" {
  metadata {
    name   = "billing"
    labels = { team = "billing" }
  }
}

resource "helm_release" "ingress" {
  name       = "ingress-nginx"
  repository = "https://kubernetes.github.io/ingress-nginx"
  chart      = "ingress-nginx"
  version    = "4.11.3"
}

resource "cloudflare_dns_record" "www" {
  zone_id = var.zone_id
  name    = "www"
  type    = "A"
  content = "192.0.2.21"
  ttl     = 1
  proxied = true
}

resource "cloudflare_zone_setting" "ssl" {
  zone_id    = var.zone_id
  setting_id = "ssl"
  value      = "strict"
}

resource "cloudflare_r2_bucket" "brand_new" {
  account_id = var.account_id
  name       = "reports"
  location   = "weur"
}
