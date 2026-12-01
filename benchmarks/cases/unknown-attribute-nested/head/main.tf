# Positives.
resource "kubernetes_deployment_v1" "camel_case" {
  metadata {
    name = "api"
  }
  spec {
    selector {
      match_labels = { app = "api" }
    }
    template {
      metadata {
        labels = { app = "api" }
      }
      spec {
        container {
          name            = "api"
          image           = "registry.example.com/api:3.1.0"
          imagePullPolicy = "Always"
        }
      }
    }
  }
}

resource "kubernetes_service_v1" "misplaced" {
  metadata {
    name = "api"
  }
  spec {
    selector = { app = "api" }
    port {
      port        = 80
      target_port = 8080
      replicas    = 2
    }
  }
}

resource "kubernetes_namespace_v1" "typo" {
  metadata {
    name   = "payments"
    lables = { team = "payments" }
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "helm_release" "values_files" {
  name         = "web"
  repository   = "https://charts.example.com"
  chart        = "web"
  version      = "1.2.3"
  values_files = ["values.yaml"]
}

resource "cloudflare_ruleset" "typo_in_rule" {
  zone_id = var.zone_id
  name    = "Custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    actoin     = "block"
    expression = "(cf.threat_score gt 50)"
  }]
}

resource "cloudflare_dns_record" "v4_argument" {
  zone_id = var.zone_id
  name    = "www"
  type    = "A"
  value   = "192.0.2.10"
  ttl     = 1
}

resource "cloudflare_zone" "v4_arguments" {
  account_id = var.account_id
  zone       = "example.com"
  lifecycle {
    prevent_destroy = true
  }
}

resource "cloudflare_load_balancer" "nested_override" {
  zone_id          = var.zone_id
  name             = "lb.example.com"
  default_pools    = [var.pool_id]
  fallback_pool    = var.pool_id
  rules = [{
    name      = "testing"
    condition = "http.request.uri.path contains \"/testing\""
    overrides = {
      pool_default_weight = 0.2
    }
  }]
}

# Near misses.
resource "kubernetes_deployment_v1" "valid" {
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
          name              = "web"
          image             = "nginx:1.27"
          image_pull_policy = "IfNotPresent"
          port {
            container_port = 80
          }
        }
      }
    }
  }
}

resource "kubernetes_config_map_v1" "arbitrary_keys" {
  metadata {
    name = "settings"
  }
  data = {
    LOG_LEVEL   = "info"
    feature_x   = "on"
    "app.yaml"  = "port: 8080"
  }
}

resource "kubernetes_deployment_v1" "dynamic_env" {
  metadata {
    name = "worker"
  }
  spec {
    selector {
      match_labels = { app = "worker" }
    }
    template {
      metadata {
        labels = { app = "worker" }
      }
      spec {
        container {
          name  = "worker"
          image = "registry.example.com/worker:1.0.0"
          dynamic "env" {
            for_each = var.environment
            content {
              name  = env.key
              value = env.value
            }
          }
        }
      }
    }
  }
}

resource "helm_release" "valid" {
  name       = "web"
  repository = "https://charts.example.com"
  chart      = "web"
  version    = "1.2.3"
  values     = [file("values.yaml")]
  set = [{
    name  = "replicaCount"
    value = "2"
  }]
}

resource "cloudflare_ruleset" "valid" {
  zone_id = var.zone_id
  name    = "Custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    action      = "block"
    expression  = "(cf.threat_score gt 50)"
    description = "Block bad actors"
    enabled     = true
  }]
}

resource "cloudflare_load_balancer" "valid" {
  zone_id       = var.zone_id
  name          = "lb.example.com"
  default_pools = [var.pool_id]
  fallback_pool = var.pool_id
  rules = [{
    name      = "testing"
    condition = "http.request.uri.path contains \"/testing\""
    overrides = {
      session_affinity = "cookie"
      steering_policy  = "random"
    }
  }]
}

resource "cloudflare_ruleset" "computed_key" {
  zone_id = var.zone_id
  name    = "Computed"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    (var.action_key) = "block"
    expression       = "true"
  }]
}
