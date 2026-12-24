resource "google_dns_managed_zone" "open" {
  name     = "open"
  dns_name = "orders-shop.com."
  dnssec_config {
    state = "on"
    default_key_specs {
      algorithm = "rsasha1"
      key_type  = "keySigning"
    }
  }
}

resource "google_dns_managed_zone" "safe" {
  name     = "safe"
  dns_name = "orders-shop.net."
  dnssec_config {
    state = "on"
    default_key_specs {
      algorithm = "ecdsap256sha256"
      key_type  = "keySigning"
    }
  }
}

resource "google_dns_policy" "open" {
  name = "open"
}

resource "google_dns_policy" "safe" {
  name           = "safe"
  enable_logging = true
}

resource "google_cloud_run_v2_service_iam_member" "open" {
  name   = "orders"
  role   = "roles/run.invoker"
  member = "allUsers"
}

resource "google_cloud_run_v2_service_iam_member" "safe" {
  name   = "orders"
  role   = "roles/run.invoker"
  member = "serviceAccount:caller@orders.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "open" {
  project = "orders"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:482915637204-compute@developer.gserviceaccount.com"
}

resource "google_project_iam_member" "safe" {
  project = "orders"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:reader@orders.iam.gserviceaccount.com"
}

resource "google_storage_bucket" "open" {
  name     = "orders-open"
  location = "EU"
  logging {
    log_bucket = "orders-open"
  }
}

resource "google_storage_bucket" "safe" {
  name     = "orders-safe"
  location = "EU"
  logging {
    log_bucket = "orders-access-logs"
  }
}

resource "google_compute_vpn_tunnel" "open" {
  name        = "open"
  ike_version = 1
}

resource "google_compute_vpn_tunnel" "safe" {
  name        = "safe"
  ike_version = 2
}

resource "google_container_cluster" "open" {
  name = "open"
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}

resource "google_container_cluster" "safe" {
  name = "safe"
  authenticator_groups_config {
    security_group = "gke-security-groups@orders-shop.com"
  }
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}

resource "google_data_fusion_instance" "open" {
  name = "open"
  type = "BASIC"
}

resource "google_data_fusion_instance" "safe" {
  name                       = "safe"
  type                       = "BASIC"
  enable_stackdriver_logging = true
}
