resource "aws_ssoadmin_permission_set_inline_policy" "require_mfa" {
  instance_arn       = "arn:aws:sso:::instance/ssoins-123"
  permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-123/ps-123"
  inline_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
      Condition = {
        BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" }
      }
    }]
  })
}
