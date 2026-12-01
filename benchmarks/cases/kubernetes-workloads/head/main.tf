# Positives.
resource "kubernetes_deployment_v1" "privileged_agent" {
  metadata {
    name      = "agent"
    namespace = "monitoring"
  }
  spec {
    selector {
      match_labels = { app = "agent" }
    }
    template {
      metadata {
        labels = { app = "agent" }
      }
      spec {
        container {
          name  = "agent"
          image = "registry.example.com/agent:1.4.2"
          security_context {
            privileged                 = true
            allow_privilege_escalation = true
          }
        }
      }
    }
  }
}

resource "kubernetes_daemon_set_v1" "node_exporter" {
  metadata {
    name      = "node-exporter"
    namespace = "monitoring"
  }
  spec {
    selector {
      match_labels = { app = "node-exporter" }
    }
    template {
      metadata {
        labels = { app = "node-exporter" }
      }
      spec {
        host_network = true
        host_pid     = true
        container {
          name  = "node-exporter"
          image = "quay.io/prometheus/node-exporter:v1.8.2"
          security_context {
            privileged                 = true
            allow_privilege_escalation = false
          }
          volume_mount {
            name       = "root"
            mount_path = "/host"
          }
        }
        volume {
          name = "root"
          host_path {
            path = "/"
          }
        }
      }
    }
  }
}

resource "kubernetes_pod_v1" "debug" {
  metadata {
    name = "debug"
  }
  spec {
    host_pid = true
    container {
      name  = "shell"
      image = "busybox:1.36"
      security_context {
        privileged                 = true
        allow_privilege_escalation = true
      }
    }
    volume {
      name = "host"
      host_path {
        path = "/var/lib/kubelet"
      }
    }
  }
}

resource "kubernetes_stateful_set" "legacy_db" {
  metadata {
    name = "legacy-db"
  }
  spec {
    service_name = "legacy-db"
    selector {
      match_labels = { app = "legacy-db" }
    }
    template {
      metadata {
        labels = { app = "legacy-db" }
      }
      spec {
        host_ipc = true
        container {
          name  = "db"
          image = "postgres:16"
          security_context {
            privileged = true
          }
        }
      }
    }
  }
}

resource "kubernetes_job_v1" "migration" {
  metadata {
    name = "migration"
  }
  spec {
    template {
      metadata {}
      spec {
        container {
          name  = "migrate"
          image = "registry.example.com/migrate:2.0.0"
          security_context {
            privileged                 = true
            allow_privilege_escalation = true
          }
        }
        restart_policy = "Never"
      }
    }
  }
}

resource "kubernetes_deployment" "api" {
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
        host_network = false
        container {
          name  = "api"
          image = "registry.example.com/api:3.1.0"
          security_context {
            privileged                 = false
            allow_privilege_escalation = true
          }
        }
      }
    }
  }
}

resource "kubernetes_cron_job_v1" "report" {
  metadata {
    name = "report"
  }
  spec {
    schedule = "0 6 * * *"
    job_template {
      metadata {}
      spec {
        template {
          metadata {}
          spec {
            container {
              name  = "report"
              image = "registry.example.com/report:1.0.0"
              security_context {
                allow_privilege_escalation = true
              }
            }
            volume {
              name = "logs"
              host_path {
                path = "/var/log"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment_v1" "dns_proxy" {
  metadata {
    name = "dns-proxy"
  }
  spec {
    selector {
      match_labels = { app = "dns-proxy" }
    }
    template {
      metadata {
        labels = { app = "dns-proxy" }
      }
      spec {
        host_network = true
        container {
          name  = "proxy"
          image = "coredns/coredns:1.11.3"
        }
      }
    }
  }
}

resource "kubernetes_daemonset" "log_shipper" {
  metadata {
    name = "log-shipper"
  }
  spec {
    selector {
      match_labels = { app = "log-shipper" }
    }
    template {
      metadata {
        labels = { app = "log-shipper" }
      }
      spec {
        host_network = true
        container {
          name  = "shipper"
          image = "fluent/fluent-bit:3.1"
        }
        volume {
          name = "varlog"
          host_path {
            path = "/var/log/containers"
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment" "docker_socket" {
  metadata {
    name = "builder"
  }
  spec {
    selector {
      match_labels = { app = "builder" }
    }
    template {
      metadata {
        labels = { app = "builder" }
      }
      spec {
        container {
          name  = "builder"
          image = "docker:27-cli"
        }
        volume {
          name = "docker"
          host_path {
            path = "/var/run/docker.sock"
            type = "Socket"
          }
        }
      }
    }
  }
}

# Near misses: hardened settings, values from variables, and a persistent volume backed
# by a node directory, which is how local volumes are declared rather than a pod mount.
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
        host_network = false
        host_pid     = false
        container {
          name  = "web"
          image = "nginx:1.27"
          security_context {
            privileged                 = false
            allow_privilege_escalation = false
            run_as_non_root            = true
          }
        }
        volume {
          name = "cache"
          empty_dir {}
        }
      }
    }
  }
}

resource "kubernetes_deployment_v1" "from_variable" {
  metadata {
    name = "configurable"
  }
  spec {
    selector {
      match_labels = { app = "configurable" }
    }
    template {
      metadata {
        labels = { app = "configurable" }
      }
      spec {
        host_network = var.host_network
        container {
          name  = "app"
          image = "registry.example.com/app:1.0.0"
          security_context {
            privileged                 = var.privileged
            allow_privilege_escalation = var.allow_escalation
          }
        }
        volume {
          name = "data"
          host_path {
            path = var.host_directory
          }
        }
      }
    }
  }
}

resource "kubernetes_persistent_volume_v1" "local" {
  metadata {
    name = "local-ssd"
  }
  spec {
    capacity = { storage = "100Gi" }
    access_modes = ["ReadWriteOnce"]
    persistent_volume_source {
      host_path {
        path = "/mnt/disks/ssd1"
      }
    }
  }
}
