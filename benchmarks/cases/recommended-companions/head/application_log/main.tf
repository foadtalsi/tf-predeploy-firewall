resource "aws_cloudwatch_log_metric_filter" "errors" {
  name           = "errors"
  log_group_name = "trail"
  pattern        = "ERROR"
  metric_transformation {
    name      = "errors"
    namespace = "Security"
    value     = "1"
  }
}
