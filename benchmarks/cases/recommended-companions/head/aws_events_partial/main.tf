resource "aws_cloudwatch_log_metric_filter" "tagging" {
  name           = "tagging"
  log_group_name = "trail"
  pattern        = "{ $.eventName = CreateTags }"
  metric_transformation {
    name      = "tagging"
    namespace = "Security"
    value     = "1"
  }
}
