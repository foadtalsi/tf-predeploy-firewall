resource "kubernetes_cluster_role_binding_v1" "default_admin" {
  metadata {
    name = "default-admin"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "default"
    namespace = "shop"
  }
}

resource "kubernetes_cluster_role_binding_v1" "operator_admin" {
  metadata {
    name = "operator-admin"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "operator"
    namespace = "shop"
  }
}

resource "kubernetes_cluster_role_binding_v1" "default_viewer" {
  metadata {
    name = "default-viewer"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "default"
    namespace = "shop"
  }
}

resource "kubernetes_network_policy_v1" "everyone" {
  metadata {
    name      = "everyone"
    namespace = "shop"
  }
  spec {
    pod_selector {}
    ingress {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy_v1" "nobody" {
  metadata {
    name      = "nobody"
    namespace = "shop"
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}
