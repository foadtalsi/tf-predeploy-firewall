# hallucinated_exported_attribute

output "exp_bad_1" {
  value = aws_sqs_queue.jobs.queue_url
}

output "exp_bad_2" {
  value = aws_rds_cluster.main.writer_endpoint
}

output "exp_bad_3" {
  value = aws_s3_bucket.logs.name
}

output "exp_bad_4" {
  value = aws_securityhub_standards_subscription.cis.arn
}

output "exp_bad_5" {
  value = aws_api_gateway_rest_api.api.execute_api_url
}

output "exp_ok_1" {
  value = aws_sqs_queue.jobs_ok.url
}

output "exp_ok_2" {
  value = aws_rds_cluster.main_ok.endpoint
}

output "exp_ok_3" {
  value = aws_s3_bucket.logs_ok.bucket
}
