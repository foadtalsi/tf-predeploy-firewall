resource "aws_cloudwatch_log_metric_filter" "every_success" {
  name           = "failed_sign_ins"
  log_group_name = "trail"
  pattern        = "{ ($.eventName = ConsoleLogin) && ($.errorMessage != \"Failed authentication\") }"
  metric_transformation {
    name      = "failed_sign_ins"
    namespace = "Security"
    value     = "1"
  }
}
