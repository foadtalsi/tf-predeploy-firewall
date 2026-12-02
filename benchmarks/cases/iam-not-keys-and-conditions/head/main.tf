# Positives.
resource "aws_iam_policy" "not_action" {
  name = "almost-everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      NotAction = ["iam:*"]
      Resource  = ["arn:aws:s3:::data/*"]
    }]
  })
}

resource "aws_iam_policy" "not_action_not_resource" {
  name = "admin-in-disguise"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect      = "Allow"
      NotAction   = ["organizations:*"]
      NotResource = ["arn:aws:s3:::audit-logs/*"]
    }]
  })
}

resource "aws_s3_bucket_policy" "not_principal" {
  bucket = "acme-public"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect       = "Allow"
      NotPrincipal = { AWS = "arn:aws:iam::123456789012:root" }
      Action       = "s3:GetObject"
      Resource     = "arn:aws:s3:::acme-public/*"
    }]
  })
}

# Cannot be evaluated (a variable), so it is read as text: the Condition belongs to the other
# statement and must not clear the public one.
resource "aws_s3_bucket_policy" "condition_elsewhere" {
  bucket = var.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "s3:GetObject"
        Resource  = "${var.bucket_arn}/*"
      },
      {
        Effect    = "Allow"
        Principal = { AWS = var.reader_arn }
        Action    = "s3:ListBucket"
        Resource  = var.bucket_arn
        Condition = { Bool = { "aws:SecureTransport" = "true" } }
      },
    ]
  })
}

resource "aws_iam_policy" "not_action_from_variable" {
  name = "everything-but"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      NotAction = var.excluded_actions
      Resource  = "*"
    }]
  })
}

# Near misses.
resource "aws_iam_policy" "deny_not_action" {
  name = "deny-outside-region"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      NotAction = ["iam:*", "sts:*"]
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = "eu-west-3" } }
    }]
  })
}

resource "aws_s3_bucket_policy" "deny_not_principal" {
  bucket = "acme-private"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect       = "Deny"
      NotPrincipal = { AWS = "arn:aws:iam::123456789012:role/reader" }
      Action       = "s3:*"
      Resource     = "arn:aws:s3:::acme-private/*"
    }]
  })
}

resource "aws_s3_bucket_policy" "conditioned_public" {
  bucket = "acme-org"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::acme-org/*"
      Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-example" } }
    }]
  })
}

resource "aws_s3_bucket_policy" "conditioned_from_variable" {
  bucket = var.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${var.bucket_arn}/*"
      Condition = { StringEquals = { "aws:PrincipalOrgID" = var.org_id } }
    }]
  })
}
