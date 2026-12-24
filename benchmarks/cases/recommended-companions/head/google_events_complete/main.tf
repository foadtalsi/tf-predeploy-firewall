resource "google_logging_metric" "project_owner_changes" {
  name   = "project_owner_changes"
  filter = "(protoPayload.serviceName=\"cloudresourcemanager.googleapis.com\") AND ((protoPayload.serviceData.policyDelta.bindingDeltas.action=\"ADD\" AND protoPayload.serviceData.policyDelta.bindingDeltas.role=\"roles/owner\") OR (protoPayload.serviceData.policyDelta.bindingDeltas.action=\"REMOVE\" AND protoPayload.serviceData.policyDelta.bindingDeltas.role=\"roles/owner\"))"
}

resource "google_logging_metric" "audit_settings_changes" {
  name   = "audit_settings_changes"
  filter = "protoPayload.methodName=\"SetIamPolicy\" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*"
}

resource "google_logging_metric" "custom_role_changes" {
  name   = "custom_role_changes"
  filter = "resource.type=\"iam_role\" AND (protoPayload.methodName=\"google.iam.admin.v1.CreateRole\" OR protoPayload.methodName=\"google.iam.admin.v1.UpdateRole\" OR protoPayload.methodName=\"google.iam.admin.v1.DeleteRole\" OR protoPayload.methodName=\"google.iam.admin.v1.UndeleteRole\")"
}

resource "google_logging_metric" "firewall_changes" {
  name   = "firewall_changes"
  filter = "resource.type=\"gce_firewall_rule\" AND protoPayload.methodName:\"compute.firewalls.insert\""
}

resource "google_logging_metric" "network_route_changes" {
  name   = "network_route_changes"
  filter = "resource.type=\"gce_route\" AND protoPayload.methodName:\"compute.routes.insert\""
}

resource "google_logging_metric" "network_changes" {
  name   = "network_changes"
  filter = "resource.type=\"gce_network\" AND protoPayload.methodName:\"compute.networks.insert\""
}

resource "google_logging_metric" "bucket_rights_changes" {
  name   = "bucket_rights_changes"
  filter = "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.setIamPermissions\""
}

resource "google_logging_metric" "sql_changes" {
  name   = "sql_changes"
  filter = "protoPayload.methodName=\"cloudsql.instances.update\""
}
