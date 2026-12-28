# In each pair, the first is refused and the second is valid.
resource "aws_iam_role" "machine" {
  name = "machine"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role" "function" {
  name = "function"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_lambda_function" "with_the_role_of_a_machine" {
  function_name = "with-the-role-of-a-machine"
  role          = aws_iam_role.machine.arn
  handler       = "main.handler"
  runtime       = "python3.13"
  filename      = "function.zip"
}

resource "aws_lambda_function" "valid" {
  function_name = "valid"
  role          = aws_iam_role.function.arn
  handler       = "main.handler"
  runtime       = "python3.13"
  filename      = "function.zip"
}

resource "aws_lb" "network" {
  name               = "network"
  load_balancer_type = "network"
  subnets            = ["subnet-0a1b2c3d4e5f60718", "subnet-0a1b2c3d4e5f60719"]
}

resource "aws_lb_target_group" "app" {
  name     = "app"
  port     = 80
  protocol = "TCP"
  vpc_id   = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_lb_listener" "of_another_type" {
  load_balancer_arn = aws_lb.network.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_lb_listener" "valid" {
  load_balancer_arn = aws_lb.network.arn
  port              = 81
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "google_compute_network" "app" {
  name                    = "app"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "app" {
  name          = "app"
  region        = "europe-west1"
  network       = google_compute_network.app.id
  ip_cidr_range = "10.0.0.0/24"
}

resource "google_compute_instance" "in_another_region" {
  name         = "in-another-region"
  machine_type = "e2-small"
  zone         = "us-central1-a"

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.app.id
  }
}

resource "google_compute_instance" "valid" {
  name         = "valid"
  machine_type = "e2-small"
  zone         = "europe-west1-b"

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.app.id
  }
}

resource "aws_s3_bucket" "without_policy" {
  bucket = "trail-without-policy"
}

resource "aws_cloudtrail" "without_policy" {
  name           = "without-policy"
  s3_bucket_name = aws_s3_bucket.without_policy.id
}

resource "aws_s3_bucket" "with_policy" {
  bucket = "trail-with-policy"
}

resource "aws_s3_bucket_policy" "with_policy" {
  bucket = aws_s3_bucket.with_policy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["s3:GetBucketAcl", "s3:PutObject"]
      Resource  = [aws_s3_bucket.with_policy.arn, "${aws_s3_bucket.with_policy.arn}/*"]
      Principal = { Service = "cloudtrail.amazonaws.com" }
    }]
  })
}

resource "aws_cloudtrail" "valid" {
  name           = "valid"
  s3_bucket_name = aws_s3_bucket.with_policy.id

  depends_on = [aws_s3_bucket_policy.with_policy]
}
