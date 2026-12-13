# vpc_endpoint_service_missing_type

data "aws_vpc_endpoint_service" "vpce_bad_1" {
  service = "s3"
}

data "aws_vpc_endpoint_service" "vpce_bad_2" {
  service = "dynamodb"
}

data "aws_vpc_endpoint_service" "vpce_bad_3" {
  service = "ecr.api"
}

data "aws_vpc_endpoint_service" "vpce_bad_4" {
  service = "sqs"
}

data "aws_vpc_endpoint_service" "vpce_bad_5" {
  service = "secretsmanager"
}

data "aws_vpc_endpoint_service" "vpce_ok_1" {
  service      = "s3"
  service_type = "Gateway"
}

data "aws_vpc_endpoint_service" "vpce_ok_2" {
  service = "s3"
  filter {
    name   = "service-type"
    values = ["Interface"]
  }
}

data "aws_vpc_endpoint_service" "vpce_ok_3" {
  service_name = "com.amazonaws.eu-west-3.s3"
}
