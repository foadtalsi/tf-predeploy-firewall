resource "google_logging_metric" "labels" {
  name   = "labels"
  filter = "protoPayload.methodName=\"SetLabels\""
}
