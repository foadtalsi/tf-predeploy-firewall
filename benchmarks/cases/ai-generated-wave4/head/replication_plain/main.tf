# A replication without any KMS key anywhere in the module needs no KMS criteria.

resource "aws_s3_bucket_replication_configuration" "repl_ok_3" {
  bucket = "source-plain"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-plain"
    }
  }
}
