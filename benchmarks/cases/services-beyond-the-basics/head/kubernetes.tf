resource "kubernetes_pod_v1" "open" {
  metadata {
    name = "open"
  }
  spec {
    container {
      name  = "tiller"
      image = "ghcr.io/helm/tiller:v2.17.0"
    }
  }
}

resource "kubernetes_pod_v1" "safe" {
  metadata {
    name = "safe"
  }
  spec {
    container {
      name  = "shop"
      image = "registry.orders-shop.com/shop@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    }
  }
}
