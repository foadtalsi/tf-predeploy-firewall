# Policies kept in a local, which grant exactly what the same policy written in place grants.

locals {
  admin_document = {
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  }
  admin_statements = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  admin_json = jsonencode({
    Version   = "2012-10-17"
    Statement = local.admin_statements
  })
  guardrail_document = {
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  }
  logs_document = {
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:PutLogEvents"], Resource = "*" }]
  }
}

resource "aws_iam_policy" "document_in_local" {
  name   = "document-in-local"
  policy = jsonencode(local.admin_document)
}

resource "aws_iam_policy" "statements_in_local" {
  name   = "statements-in-local"
  policy = jsonencode({ Version = "2012-10-17", Statement = local.admin_statements })
}

resource "aws_iam_policy" "json_in_local" {
  name   = "json-in-local"
  policy = local.admin_json
}

resource "aws_iam_policy" "guardrail_in_local" {
  name   = "guardrail-in-local"
  policy = jsonencode(local.guardrail_document)
}

resource "aws_iam_policy" "logs_in_local" {
  name   = "logs-in-local"
  policy = jsonencode(local.logs_document)
}
