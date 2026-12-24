resource "google_logging_metric" "unwatched" {
  name   = "owner-changes"
  filter = "protoPayload.serviceData.policyDelta.bindingDeltas.role=\"roles/owner\""
}

resource "google_logging_metric" "watched" {
  name   = "role-changes"
  filter = "resource.type=\"iam_role\""
}

resource "google_monitoring_alert_policy" "role_changes" {
  display_name          = "Role changes"
  combiner              = "OR"
  notification_channels = ["projects/acme/notificationChannels/1234567890"]
  conditions {
    display_name = "Any change"
    condition_threshold {
      filter     = "metric.type=\"logging.googleapis.com/user/role-changes\""
      comparison = "COMPARISON_GT"
      duration   = "0s"
    }
  }
}

resource "google_monitoring_alert_policy" "silent" {
  display_name = "Errors"
  combiner     = "OR"
  conditions {
    display_name = "Any error"
    condition_threshold {
      filter     = "metric.type=\"logging.googleapis.com/log_entry_count\""
      comparison = "COMPARISON_GT"
      duration   = "0s"
    }
  }
}

resource "google_compute_network" "automatic" {
  name = "automatic"
}

resource "google_compute_network" "chosen" {
  name                    = "chosen"
  auto_create_subnetworks = false
}
