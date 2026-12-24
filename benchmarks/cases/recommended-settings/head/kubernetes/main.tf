resource "kubernetes_deployment" "bare" {
  metadata {
    name      = "bare"
    namespace = "shop"
  }
  spec {
    template {
      metadata {
        labels = { app = "bare" }
      }
      spec {
        container {
          name  = "web"
          image = "shop/web:1.4.2"
        }
      }
    }
  }
}

resource "kubernetes_deployment" "careful" {
  metadata {
    name      = "careful"
    namespace = "shop"
  }
  spec {
    template {
      metadata {
        labels = { app = "careful" }
      }
      spec {
        container {
          name  = "web"
          image = "shop/web:1.4.2"
          resources {
            limits = {
              memory = "512Mi"
            }
          }
          liveness_probe {
            http_get {
              path = "/health"
              port = 8080
            }
          }
        }
      }
    }
  }
}

variable "probe" {
  type = any
}

resource "kubernetes_deployment" "decided_by_caller" {
  metadata {
    name      = "decided"
    namespace = "shop"
  }
  spec {
    template {
      metadata {
        labels = { app = "decided" }
      }
      spec {
        container {
          name  = "web"
          image = "shop/web:1.4.2"
          dynamic "liveness_probe" {
            for_each = var.probe
            content {
              period_seconds = liveness_probe.value
            }
          }
        }
      }
    }
  }
}
