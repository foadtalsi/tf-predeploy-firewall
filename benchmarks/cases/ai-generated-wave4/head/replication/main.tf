# s3_replication_missing_kms_criteria

resource "aws_s3_bucket_replication_configuration" "repl_bad_1" {
  bucket = "source-repl_bad_1"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-repl_bad_1"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_bad_2" {
  bucket = "source-repl_bad_2"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-repl_bad_2"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_bad_3" {
  bucket = "source-repl_bad_3"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-repl_bad_3"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_bad_4" {
  bucket = "source-repl_bad_4"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-repl_bad_4"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_bad_5" {
  bucket = "source-repl_bad_5"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::replica-repl_bad_5"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_ok_1" {
  bucket = "source-repl_ok_1"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }
    destination {
      bucket = "arn:aws:s3:::replica-repl_ok_1"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "repl_ok_2" {
  bucket = "source-repl_ok_2"
  role   = "arn:aws:iam::123456789012:role/replication"
  rule {
    id     = "all"
    status = "Enabled"
    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }
    destination {
      bucket = "arn:aws:s3:::replica-repl_ok_2"
      encryption_configuration {
        replica_kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/replica"
      }
    }
  }
}
