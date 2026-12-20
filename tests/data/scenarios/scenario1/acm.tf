# TLS certificate for the API domain.
#
# When route53_zone_id is set, the DNS validation record is created
# automatically. Otherwise, create the record from the
# `acm_validation_records` output (see DEPLOYMENT.md for the two-step apply).

resource "aws_acm_certificate" "api" {
  count = var.existing_certificate_arn == "" ? 1 : 0

  domain_name       = var.api_domain_name
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name = "${local.name_prefix}-api-cert"
  }
}

resource "aws_route53_record" "api_cert_validation" {
  for_each = var.existing_certificate_arn == "" && var.route53_zone_id != "" ? {
    for dvo in try(aws_acm_certificate.api[0].domain_validation_options, []) : dvo.domain_name => {
      name   = dvo.resource_record_name
      record = dvo.resource_record_value
      type   = dvo.resource_record_type
    }
  } : {}

  allow_overwrite = true
  name            = each.value.name
  records         = [each.value.record]
  ttl             = 60
  type            = each.value.type
  zone_id         = var.route53_zone_id
}

resource "aws_acm_certificate_validation" "api" {
  count = var.existing_certificate_arn == "" ? 1 : 0

  certificate_arn         = aws_acm_certificate.api[0].arn
  validation_record_fqdns = var.route53_zone_id != "" ? [for record in aws_route53_record.api_cert_validation : record.fqdn] : null
}

locals {
  api_certificate_arn = coalesce(
    var.existing_certificate_arn,
    try(aws_acm_certificate_validation.api[0].certificate_arn, ""),
  )

  acm_validation_records = flatten([
    for certificate in aws_acm_certificate.api : [
      for dvo in certificate.domain_validation_options : {
        domain = dvo.domain_name
        name   = dvo.resource_record_name
        type   = dvo.resource_record_type
        value  = dvo.resource_record_value
      }
    ]
  ])
}

# Alias record pointing the API domain at the load balancer.
resource "aws_route53_record" "api" {
  count = var.route53_zone_id != "" ? 1 : 0

  allow_overwrite = true
  zone_id         = var.route53_zone_id
  name            = var.api_domain_name
  type            = "A"

  alias {
    name                   = aws_lb.api.dns_name
    zone_id                = aws_lb.api.zone_id
    evaluate_target_health = true
  }
}
