resource "aws_lb_target_group" "this" {
  name     = "web"
  port     = 443
  protocol = "HTTPS"
  vpc_id   = "vpc-0a1"
}
