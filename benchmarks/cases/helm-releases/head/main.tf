# Positives: charts downloaded over plain HTTP.
resource "helm_release" "ingress" {
  name       = "ingress-nginx"
  repository = "http://charts.internal.example.com/stable"
  chart      = "ingress-nginx"
  version    = "4.11.3"
}

resource "helm_release" "internal_chart" {
  name       = "billing"
  repository = "http://chartmuseum.tools.svc.cluster.local:8080"
  chart      = "billing"
  version    = "2.3.0"
}

# Positives that also write credentials into chart values.
resource "helm_release" "postgres" {
  name       = "postgres"
  repository = "http://charts.example.com/bitnami"
  chart      = "postgresql"
  version    = "15.5.20"

  set {
    name  = "auth.postgresPassword"
    value = "Pr0d-Postgres-2024!"
  }
  set {
    name  = "primary.persistence.size"
    value = "50Gi"
  }
}

resource "helm_release" "cache" {
  name       = "redis"
  repository = "http://mirror.example.com/charts"
  chart      = "redis"
  version    = "20.1.4"

  set = [
    {
      name  = "auth.password"
      value = "r3dis-s3cret-value"
    },
    {
      name  = "replica.replicaCount"
      value = "3"
    },
  ]
}

resource "helm_release" "dashboards" {
  name       = "grafana"
  repository = "http://grafana.github.io/helm-charts"
  chart      = "grafana"
  version    = "8.5.1"

  set = [{
    name  = "adminPassword"
    value = "Grafana-Admin-77"
  }]
}

resource "helm_release" "registry" {
  name       = "harbor"
  repository = "https://helm.goharbor.io"
  chart      = "harbor"
  version    = "1.15.1"

  set {
    name  = "secretKey"
    value = "k8sHarborSecretKey16"
  }
}

resource "helm_release" "argocd" {
  name       = "argo-cd"
  repository = "https://argoproj.github.io/argo-helm"
  chart      = "argo-cd"
  version    = "7.6.12"

  set = [
    {
      name  = "configs.secret.githubSecret"
      value = "a9f3c2e1b8d74f60"
    },
  ]
}

# Near misses: HTTPS, OCI and local charts; credentials through set_sensitive or a
# variable; and settings whose names mention tokens without holding one.
resource "helm_release" "cert_manager" {
  name       = "cert-manager"
  repository = "https://charts.jetstack.io"
  chart      = "cert-manager"
  version    = "v1.16.1"

  set {
    name  = "crds.enabled"
    value = "true"
  }
}

resource "helm_release" "oci_chart" {
  name       = "podinfo"
  repository = "oci://ghcr.io/stefanprodan/charts"
  chart      = "podinfo"
  version    = "6.7.1"
}

resource "helm_release" "local_chart" {
  name  = "platform"
  chart = "./charts/platform"
}

resource "helm_release" "sensitive" {
  name       = "keycloak"
  repository = "https://charts.bitnami.com/bitnami"
  chart      = "keycloak"
  version    = "24.0.4"

  set_sensitive {
    name  = "auth.adminPassword"
    value = var.keycloak_admin_password
  }
}

resource "helm_release" "from_variable" {
  name       = "mysql"
  repository = "https://charts.bitnami.com/bitnami"
  chart      = "mysql"
  version    = "11.1.19"

  set = [
    {
      name  = "auth.rootPassword"
      value = var.mysql_root_password
    },
  ]
}

resource "helm_release" "token_settings" {
  name       = "vault"
  repository = "https://helm.releases.hashicorp.com"
  chart      = "vault"
  version    = "0.28.1"

  set = [
    {
      name  = "server.serviceAccount.create"
      value = "true"
    },
    {
      name  = "injector.authPath"
      value = "auth/kubernetes"
    },
  ]
}
