resource "google_logging_metric" "refused_calls" {
  name   = "refused-calls"
  filter = "severity=ERROR"
}

resource "google_monitoring_alert_policy" "unknown_metric" {
  display_name          = "unknown metric"
  combiner              = "OR"
  notification_channels = ["projects/acme/notificationChannels/1"]
  conditions {
    display_name = "count"
    condition_threshold {
      filter     = "metric.type=\"logging.googleapis.com/user/refused-cals\" AND resource.type=\"global\""
      duration   = "0s"
      comparison = "COMPARISON_GT"
    }
  }
}

resource "google_sql_database_instance" "no_user_options" {
  name             = "reports"
  database_version = "SQLSERVER_2022_STANDARD"
  region           = "europe-west1"
  settings {
    tier = "db-custom-2-7680"
    database_flags {
      name  = "user options"
      value = "0"
    }
  }
}

resource "google_sql_database_instance" "user_options" {
  name             = "sales"
  database_version = "SQLSERVER_2022_STANDARD"
  region           = "europe-west1"
  settings {
    tier = "db-custom-2-7680"
    database_flags {
      name  = "user options"
      value = "200"
    }
  }
}
