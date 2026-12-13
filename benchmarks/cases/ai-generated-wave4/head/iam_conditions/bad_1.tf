data "aws_iam_policy_document" "deny_public_access_block_changes" {
  statement {
    effect    = "Deny"
    actions   = ["s3:PutBucketPublicAccessBlock"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "s3:PublicAccessBlockConfiguration.BlockPublicAcls"
      values   = ["false"]
    }
  }
}
