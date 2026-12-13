# static_name_with_create_before_destroy

resource "aws_security_group" "cbd_bad_1" {
  name   = "web"
  vpc_id = "vpc-123"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_target_group" "cbd_bad_2" {
  name     = "api"
  port     = 443
  protocol = "HTTPS"
  vpc_id   = "vpc-123"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_launch_template" "cbd_bad_3" {
  name          = "workers"
  image_id      = "ami-123"
  instance_type = "t3.small"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_db_parameter_group" "cbd_bad_4" {
  name   = "postgres16"
  family = "postgres16"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_autoscaling_group" "cbd_bad_5" {
  name     = "workers"
  min_size = 1
  max_size = 3
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group" "cbd_ok_1" {
  name_prefix = "web-"
  vpc_id      = "vpc-123"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_target_group" "cbd_ok_2" {
  name     = "api-ok"
  port     = 443
  protocol = "HTTPS"
  vpc_id   = "vpc-123"
}

resource "aws_launch_template" "cbd_ok_3" {
  name          = "workers-ok"
  image_id      = "ami-123"
  instance_type = "t3.small"
  lifecycle {
    create_before_destroy = false
  }
}
