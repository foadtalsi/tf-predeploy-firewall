resource "google_bigquery_dataset" "open" {
  dataset_id = "open"
  location   = "EU"
  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
}

resource "google_bigquery_dataset" "team" {
  dataset_id = "team"
  location   = "EU"
  access {
    role          = "OWNER"
    special_group = "projectOwners"
  }
}

resource "google_compute_instance" "default_account" {
  name         = "default-account"
  machine_type = "e2-small"
  zone         = "europe-west1-b"
  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }
  network_interface {
    subnetwork = "private"
  }
  service_account {
    scopes = ["cloud-platform"]
  }
}

resource "google_compute_instance" "own_account" {
  name         = "own-account"
  machine_type = "e2-small"
  zone         = "europe-west1-b"
  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }
  network_interface {
    subnetwork = "private"
  }
  service_account {
    email  = "orders@acme-shop.iam.gserviceaccount.com"
    scopes = ["cloud-platform"]
  }
}

resource "google_service_account_key" "orders" {
  service_account_id = "orders@acme-shop.iam.gserviceaccount.com"
}
