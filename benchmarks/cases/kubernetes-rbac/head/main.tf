# Positives: bindings to groups that hold every caller.
resource "kubernetes_cluster_role_binding_v1" "anonymous_admin" {
  metadata {
    name = "anonymous-admin"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "User"
    name      = "system:anonymous"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_cluster_role_binding" "unauthenticated_view" {
  metadata {
    name = "public-view"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }
  subject {
    kind      = "Group"
    name      = "system:unauthenticated"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_role_binding_v1" "authenticated_edit" {
  metadata {
    name      = "everyone-edit"
    namespace = "shared"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "edit"
  }
  subject {
    kind      = "Group"
    name      = "system:authenticated"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_role_binding" "anonymous_reader" {
  metadata {
    name      = "status-reader"
    namespace = "status"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = "status-reader"
  }
  subject {
    kind      = "User"
    name      = "system:anonymous"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_cluster_role_binding_v1" "mixed_subjects" {
  metadata {
    name = "ops-and-everyone"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "ops"
  }
  subject {
    kind      = "Group"
    name      = "ops@acme.example"
    api_group = "rbac.authorization.k8s.io"
  }
  subject {
    kind      = "Group"
    name      = "system:authenticated"
    api_group = "rbac.authorization.k8s.io"
  }
}

# Positives: wildcard verbs or resources.
resource "kubernetes_cluster_role_v1" "superuser" {
  metadata {
    name = "superuser"
  }
  rule {
    api_groups = ["*"]
    resources  = ["*"]
    verbs      = ["*"]
  }
}

resource "kubernetes_cluster_role_v1" "all_resources" {
  metadata {
    name = "read-everything"
  }
  rule {
    api_groups = [""]
    resources  = ["*"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_role_v1" "namespace_admin" {
  metadata {
    name      = "namespace-admin"
    namespace = "team-a"
  }
  rule {
    api_groups = ["apps"]
    resources  = ["deployments"]
    verbs      = ["*"]
  }
}

resource "kubernetes_role" "ci_deployer" {
  metadata {
    name      = "ci-deployer"
    namespace = "apps"
  }
  rule {
    api_groups = ["", "apps"]
    resources  = ["deployments", "*"]
    verbs      = ["get", "update", "patch"]
  }
}

resource "kubernetes_cluster_role" "operator" {
  metadata {
    name = "operator"
  }
  rule {
    api_groups = ["example.com"]
    resources  = ["widgets"]
    verbs      = ["get", "*"]
  }
}

# Near misses: named groups and service accounts, a group named like a system one, roles
# that list what they need, and values from variables.
resource "kubernetes_cluster_role_binding_v1" "platform_team" {
  metadata {
    name = "platform-admin"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "Group"
    name      = "platform@acme.example"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_role_binding_v1" "service_account" {
  metadata {
    name      = "deployer"
    namespace = "apps"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = "deployer"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "deployer"
    namespace = "apps"
  }
}

resource "kubernetes_cluster_role_binding_v1" "system_masters_lookalike" {
  metadata {
    name = "authenticated-users-team"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }
  subject {
    kind      = "Group"
    name      = "system:authenticated-users-team"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_cluster_role_v1" "reader" {
  metadata {
    name = "pod-reader"
  }
  rule {
    api_groups = [""]
    resources  = ["pods", "pods/log"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_role_v1" "all_api_groups" {
  metadata {
    name      = "config-reader"
    namespace = "apps"
  }
  rule {
    api_groups = ["*"]
    resources  = ["configmaps"]
    verbs      = ["get"]
  }
}

resource "kubernetes_role_v1" "from_variable" {
  metadata {
    name      = "configurable"
    namespace = "apps"
  }
  rule {
    api_groups = [""]
    resources  = var.resources
    verbs      = var.verbs
  }
}
