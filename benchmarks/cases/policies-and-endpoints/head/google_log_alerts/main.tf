resource "google_monitoring_alert_policy" "sql_changes" {
  display_name          = "SQL changes"
  combiner              = "OR"
  notification_channels = ["projects/acme/notificationChannels/1"]
  conditions {
    display_name = "change"
    condition_matched_log {
      filter = "protoPayload.methodName=\"cloudsql.instances.update\""
    }
  }
}

resource "google_logging_metric" "firewall_changes" {
  name   = "firewall_changes"
  filter = "resource.type=\"gce_firewall_rule\" AND protoPayload.methodName:\"compute.firewalls\""
}
