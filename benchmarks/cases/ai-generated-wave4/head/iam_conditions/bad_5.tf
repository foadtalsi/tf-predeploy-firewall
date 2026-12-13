data "aws_iam_policy_document" "guard_bucket_settings" {
  statement {
    effect    = "Deny"
    actions   = ["s3:PutBucketPublicAccessBlock"]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "s3:PublicAccessBlockConfiguration.IgnorePublicAcls"
      values   = ["false"]
    }
  }
}
