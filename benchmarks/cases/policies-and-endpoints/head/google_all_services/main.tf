resource "google_project_service" "chosen_by_caller" {
  for_each = toset(var.services)
  service  = each.value
}

variable "services" {
  type = list(string)
}
