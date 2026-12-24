resource "aws_cloudwatch_log_metric_filter" "some_trail_changes" {
  name           = "some_trail_changes"
  log_group_name = "trail"
  pattern        = "{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) }"
  metric_transformation {
    name      = "some_trail_changes"
    namespace = "Security"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "every_key_call" {
  name           = "every_key_call"
  log_group_name = "trail"
  pattern        = "{ $.eventSource = \"kms.amazonaws.com\" }"
  metric_transformation {
    name      = "every_key_call"
    namespace = "Security"
    value     = "1"
  }
}
