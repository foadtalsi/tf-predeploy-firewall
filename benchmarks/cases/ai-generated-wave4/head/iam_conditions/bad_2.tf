resource "aws_organizations_policy" "keep_public_access_blocked" {
  name = "keep-public-access-blocked"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "s3:PutAccountPublicAccessBlock"
      Resource = "*"
      Condition = {
        StringEquals = { "s3:PublicAccessBlockConfiguration.RestrictPublicBuckets" = "false" }
      }
    }]
  })
}
