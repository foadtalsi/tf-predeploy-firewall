resource "kubernetes_namespace" "open" {
  metadata {
    name = "open"
  }
}

resource "kubernetes_namespace" "isolated" {
  metadata {
    name = "isolated"
  }
}

resource "kubernetes_network_policy" "isolated" {
  metadata {
    name      = "default-deny"
    namespace = kubernetes_namespace.isolated.metadata[0].name
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_cluster_role" "reads_secrets" {
  metadata {
    name = "reads-secrets"
  }
  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_role" "reads_one_secret" {
  metadata {
    name      = "reads-one-secret"
    namespace = "shop"
  }
  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["shop-api"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role" "reads_pods" {
  metadata {
    name      = "reads-pods"
    namespace = "shop"
  }
  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
}
