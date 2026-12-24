resource "kubernetes_service" "public" {
  metadata {
    name      = "public"
    namespace = "shop"
  }
  spec {
    type = "LoadBalancer"
    port {
      port = 443
    }
  }
}

resource "kubernetes_service" "internal" {
  metadata {
    name      = "internal"
    namespace = "shop"
    annotations = {
      "service.beta.kubernetes.io/aws-load-balancer-scheme" = "internal"
    }
  }
  spec {
    type = "LoadBalancer"
    port {
      port = 443
    }
  }
}

resource "kubernetes_config_map" "refused_label" {
  metadata {
    name      = "refused"
    namespace = "shop"
    labels = {
      owner = "platform team"
    }
  }
}

resource "kubernetes_config_map" "accepted_label" {
  metadata {
    name      = "accepted"
    namespace = "shop"
    labels = {
      owner = "platform-team"
      empty = ""
    }
  }
}
