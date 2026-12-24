resource "google_project_service" "some" {
  for_each = toset(["compute.googleapis.com", "pubsub.googleapis.com"])
  service  = each.value
}
