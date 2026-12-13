data "aws_iam_policy_document" "deny_public_access_block_changes_ok" {
  statement {
    effect    = "Deny"
    actions   = ["s3:PutBucketPublicAccessBlock", "s3:PutAccountPublicAccessBlock"]
    resources = ["*"]
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:role/break-glass"]
    }
  }
}
