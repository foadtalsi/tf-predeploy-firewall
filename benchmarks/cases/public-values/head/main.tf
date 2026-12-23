# --- values that are public, or only name something

resource "google_firebase_android_app" "app" {
  provider      = google-beta
  display_name  = "Orders"
  package_name  = "com.acme.orders"
  sha1_hashes   = ["2145bdf698b8715039bd0e83f2069bed435ac21c"]
  sha256_hashes = ["2145bdf698b8715039bd0e83f2069bed435ac21ca1b2c3d4e5f6123456789abc"]
}

resource "azurerm_automation_python3_package" "requests" {
  name                    = "requests"
  resource_group_name     = "automation"
  automation_account_name = "orders"
  content_uri             = "https://pypi.org/packages/requests.whl"
  hash_algorithm          = "sha256"
  hash_value              = "942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1"
}

resource "google_firebase_app_check_recaptcha_enterprise_config" "web" {
  app_id   = "1:123456789:web:orders"
  site_key = "6LdpMXIpAAAAANkwWQPgEdjEhal7ugkH9RK9ytuw"
}

resource "google_apihub_api_hub_instance" "hub" {
  location = "us-central1"
  config {
    cmek_key_name = "projects/acme-prod/locations/us-central1/keyRings/apihub/cryptoKeys/apihub-key"
  }
}

resource "google_compute_project_metadata" "keys" {
  metadata = {
    ssh-keys = <<EOF
      dev:ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDPT5lQZ0oN3mC8xVb1TqXw7sYkLrH2eUfJ9aGdKiMnOpRt4vWzBcDx6yEhFgIjSlNu dev
    EOF
  }
}

resource "azurerm_management_group_template_deployment" "policy" {
  name                = "policy"
  location            = "West Europe"
  management_group_id = "/providers/Microsoft.Management/managementGroups/platform"
  parameters_content = <<PARAMS
{
  "policyDefinitionID": {
    "value": "/providers/Microsoft.Authorization/policyDefinitions/0a914e76-4921-4c19-b460-a2d36003525a"
  }
}
PARAMS
}

resource "aws_codebuild_source_credential" "github" {
  auth_type   = "CODECONNECTIONS"
  server_type = "GITHUB"
  token       = "arn:aws:codeconnections:us-east-1:210987654321:connection/orders"
}

resource "azurerm_data_factory_linked_service_sql_server" "integrated" {
  name              = "orders"
  data_factory_id   = "orders"
  connection_string = "Integrated Security=True;Data Source=sql01;Initial Catalog=orders;"
}

resource "azurerm_vpn_server_configuration" "test" {
  name                     = "example-config"
  resource_group_name      = "network"
  location                 = "West Europe"
  vpn_authentication_types = ["Certificate"]

  client_root_certificate {
    name             = "DigiCert-Federated-ID-Root-CA"
    public_cert_data = <<EOF
MIIDuzCCAqOgAwIBAgIQCHTZWCM+IlfFIRXIvyKSrjANBgkqhkiG9w0BAQsFADBn
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSYwJAYDVQQDEx1EaWdpQ2VydCBGZWRlcmF0ZWQgSUQg
Um9vdCBDQTAeFw0xMzAxMTUxMjAwMDBaFw0zMzAxMTUxMjAwMDBaMGcxCzAJBgNV
BAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdp
Y2VydC5jb20xJjAkBgNVBAMTHURpZ2lDZXJ0IEZlZGVyYXRlZCBJRCBSb290IENB
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvAEB4pcCqnNNOWE6Ur5j
QPUH+1y1F9KdHTRSza6k5iDlXq1kGS1qAkuKtw9JsiNRrjltmFnzMZRBbX8Tlfl8
zAhBmb6dDduDGED01kBsTkgywYPxXVTKec0WxYEEF0oMn4wSYNl0lt2eJAKHXjNf
GTwiibdP8CUR2ghSM2sUTI8Nt1Omfc4SMHhGhYD64uJMbX98THQ/4LMGuYegou+d
GTiahfHtjn7AboSEknwAMJHCh5RlYZZ6B1O4QbKJ+34Q0eKgnI3X6Vc9u0zf6DH8
Dk+4zQDYRRTqTnVO3VT8jzqDlCRuNtq6YvryOWN74/dq8LQhUnXHvFyrsdMaE1X2
DwIDAQABo2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNV
HQ4EFgQUGRdkFnbGt1EWjKwbUne+5OaZvRYwHwYDVR0jBBgwFoAUGRdkFnbGt1EW
jKwbUne+5OaZvRYwDQYJKoZIhvcNAQELBQADggEBAHcqsHkrjpESqfuVTRiptJfP
9JbdtWqRTmOf6uJi2c8YVqI6XlKXsD8C1dUUaaHKLUJzvKiazibVuBwMIT84AyqR
QELn3e0BtgEymEygMU569b01ZPxoFSnNXc7qDZBDef8WfqAV/sxkTi8L9BkmFYfL
uGLOhRJOFprPdoDIUBB+tmCl3oDcBy3vnUeOEioz8zAkprcb3GHwHAK+vHmmfgcn
WsfMLH4JCLa/tRYL+Rw/N3ybCkDp00s0WUZ+AoDywSl0Q/ZEnNY0MsFiw6LyIdbq
M/s/1JRtO3bDSzD9TazRVzn2oBqzSa8VgIo5C1nOnoAKJTlsClJKvIhnRlaLQqk=
EOF
  }
}

# --- policies that limit what others grant

resource "aws_vpc_endpoint" "s3" {
  vpc_id       = "vpc-0a1b2c3d4e5f60718"
  service_name = "com.amazonaws.eu-west-3.s3"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
    }]
  })
}

data "aws_iam_policy_document" "every_service" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_organizations_policy" "every_service" {
  name    = "every-service"
  content = data.aws_iam_policy_document.every_service.json
}

# --- the same shapes, holding or granting something

data "aws_iam_policy_document" "shared" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_organizations_policy" "shared" {
  name    = "shared"
  content = data.aws_iam_policy_document.shared.json
}

resource "aws_iam_policy" "shared" {
  name   = "shared"
  policy = data.aws_iam_policy_document.shared.json
}

resource "azurerm_data_factory_linked_service_sql_server" "with_password" {
  name              = "orders"
  data_factory_id   = "orders"
  connection_string = "Data Source=sql01;Initial Catalog=orders;User ID=app;Password=Tr0ub4dour-Horse;"
}

resource "aws_dx_macsec_key_association" "link" {
  connection_id = "dxcon-fg1234ab"
  cak           = "7c1e9a4f03b8d652e7f0a1c95d3b8e2476ab10cd9f5e384201b7c6d8e9fa3b54"
  ckn           = "19d4c7a2e85b306f9e1d2c3b4a5968770f1e2d3c4b5a69788796a5b4c3d2e1f0"
}
