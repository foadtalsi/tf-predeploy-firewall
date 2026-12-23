resource "aws_ecs_task_definition" "no_such_size" {
  family                   = "api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 4096
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "bridge" {
  family                   = "api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "bridge"
  cpu                      = 256
  memory                   = 512
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "no_size" {
  family                   = "api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "small" {
  family                   = "api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "largest" {
  family                   = "api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 32768
  memory                   = 249856
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "on_ec2" {
  family                   = "api"
  requires_compatibilities = ["EC2"]
  network_mode             = "bridge"
  container_definitions = jsonencode([{
    name                   = "api"
    image                  = "acme/api:4.2.0"
    user                   = "1000"
    readonlyRootFilesystem = true
  }])
}

resource "aws_lb_target_group" "instances" {
  name     = "api-instances"
  port     = 8080
  protocol = "HTTP"
  vpc_id   = "vpc-0a1b2c3d"
}

resource "aws_lb_target_group" "addresses" {
  name        = "api-addresses"
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = "vpc-0a1b2c3d"
  target_type = "ip"
}

resource "aws_ecs_service" "instance_targets" {
  name            = "api"
  task_definition = aws_ecs_task_definition.small.arn
  network_configuration {
    subnets = ["subnet-0a1b2c3d"]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.instances.arn
    container_name   = "api"
    container_port   = 8080
  }
}

resource "aws_ecs_service" "unknown_container" {
  name            = "api"
  task_definition = aws_ecs_task_definition.small.arn
  network_configuration {
    subnets = ["subnet-0a1b2c3d"]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.addresses.arn
    container_name   = "web"
    container_port   = 8080
  }
}

resource "aws_ecs_service" "address_targets" {
  name            = "api"
  task_definition = aws_ecs_task_definition.small.arn
  network_configuration {
    subnets = ["subnet-0a1b2c3d"]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.addresses.arn
    container_name   = "api"
    container_port   = 8080
  }
}

resource "aws_ecs_service" "ec2_instances" {
  name            = "api"
  task_definition = aws_ecs_task_definition.on_ec2.arn
  load_balancer {
    target_group_arn = aws_lb_target_group.instances.arn
    container_name   = "api"
    container_port   = 8080
  }
}

resource "aws_kms_key" "nobody_administers" {
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { Service = "logs.amazonaws.com" }, Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = "*" },
    ]
  })
}

resource "aws_kms_key" "root_administers" {
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { AWS = "arn:aws:iam::493827165034:root" }, Action = "kms:*", Resource = "*" },
      { Effect = "Allow", Principal = { Service = "logs.amazonaws.com" }, Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = "*" },
    ]
  })
}

resource "aws_kms_key" "computed_policy" {
  enable_key_rotation = true
  policy              = var.key_policy
}

resource "aws_kms_key" "document" {
  enable_key_rotation = true
  policy              = data.aws_iam_policy_document.use_only.json
}

data "aws_iam_policy_document" "use_only" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "bucket_only" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = "arn:aws:s3:::acme-invoices" }]
  })
}

resource "aws_iam_policy" "bucket_reference" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:PutObject", Resource = aws_s3_bucket.invoices.arn }]
  })
}

resource "aws_iam_policy" "bucket_and_objects" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = ["arn:aws:s3:::acme-invoices", "arn:aws:s3:::acme-invoices/*"] }]
  })
}

resource "aws_iam_policy" "object_reference" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.invoices.arn}/*" }]
  })
}

resource "aws_iam_policy" "listing" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:ListBucket", Resource = "arn:aws:s3:::acme-invoices" }]
  })
}

resource "aws_s3_bucket" "invoices" {
  bucket = "acme-invoices"
}

resource "aws_iam_role" "logs_only" {
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "logs_only" {
  role       = aws_iam_role.logs_only.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role" "vpc_access" {
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "vpc_access" {
  role       = aws_iam_role.vpc_access.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_iam_role" "other_policy" {
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "other_policy" {
  role       = aws_iam_role.other_policy.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaMSKExecutionRole"
}

resource "aws_lambda_function" "refused" {
  function_name = "api"
  role          = aws_iam_role.logs_only.arn
  runtime       = "python3.13"
  handler       = "api.handler"
  filename      = "api.zip"
  vpc_config {
    subnet_ids         = ["subnet-0a1b2c3d"]
    security_group_ids = ["sg-0a1b2c3d"]
  }
}

resource "aws_lambda_function" "allowed" {
  function_name = "api"
  role          = aws_iam_role.vpc_access.arn
  runtime       = "python3.13"
  handler       = "api.handler"
  filename      = "api.zip"
  vpc_config {
    subnet_ids         = ["subnet-0a1b2c3d"]
    security_group_ids = ["sg-0a1b2c3d"]
  }
}

resource "aws_lambda_function" "unknown_policy" {
  function_name = "api"
  role          = aws_iam_role.other_policy.arn
  runtime       = "python3.13"
  handler       = "api.handler"
  filename      = "api.zip"
  vpc_config {
    subnet_ids         = ["subnet-0a1b2c3d"]
    security_group_ids = ["sg-0a1b2c3d"]
  }
}

resource "aws_lambda_function" "no_vpc" {
  function_name = "api"
  role          = aws_iam_role.logs_only.arn
  runtime       = "python3.13"
  handler       = "api.handler"
  filename      = "api.zip"
}

resource "aws_lambda_function" "optional_vpc" {
  function_name = "api"
  role          = aws_iam_role.logs_only.arn
  runtime       = "python3.13"
  handler       = "api.handler"
  filename      = "api.zip"
  vpc_config {
    subnet_ids         = var.subnet_ids
    security_group_ids = ["sg-0a1b2c3d"]
  }
}

resource "kubernetes_deployment" "other_label" {
  metadata {
    name = "api"
  }
  spec {
    replicas = 2
    selector {
      match_labels = { app = "api" }
    }
    template {
      metadata {
        labels = { app = "web", tier = "web" }
      }
      spec {
        container {
          name  = "api"
          image = "acme/api:4.2.0"
          resources {
            requests = { cpu = "250m", memory = "256Mi" }
            limits   = { cpu = "1", memory = "0.5Gi" }
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment" "request_above_limit" {
  metadata {
    name = "api"
  }
  spec {
    replicas = 2
    selector {
      match_labels = { app = "api" }
    }
    template {
      metadata {
        labels = { app = "api", tier = "web" }
      }
      spec {
        container {
          name  = "api"
          image = "acme/api:4.2.0"
          resources {
            requests = { cpu = "1500m", memory = "256Mi" }
            limits   = { cpu = "1", memory = "0.5Gi" }
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment" "consistent" {
  metadata {
    name = "api"
  }
  spec {
    replicas = 2
    selector {
      match_labels = { app = "api" }
    }
    template {
      metadata {
        labels = { app = "api", tier = "web" }
      }
      spec {
        container {
          name  = "api"
          image = "acme/api:4.2.0"
          resources {
            requests = { cpu = "1000m", memory = "256Mi" }
            limits   = { cpu = "1", memory = "0.5Gi" }
          }
        }
      }
    }
  }
}

data "aws_ami" "intel" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }
}

data "aws_ami" "arm" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023*-arm64"]
  }
}

data "aws_ami" "unsaid" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["acme-base-*"]
  }
}

resource "aws_instance" "intel_image_on_graviton" {
  ami           = data.aws_ami.intel.id
  instance_type = "t4g.small"
}

resource "aws_instance" "arm_image_on_intel" {
  ami           = data.aws_ami.arm.id
  instance_type = "m7i.large"
}

resource "aws_instance" "arm_image_on_graviton" {
  ami           = data.aws_ami.arm.id
  instance_type = "c7gn.large"
}

resource "aws_instance" "intel_image_on_gpu" {
  ami           = data.aws_ami.intel.id
  instance_type = "g5.xlarge"
}

resource "aws_instance" "unsaid_image" {
  ami           = data.aws_ami.unsaid.id
  instance_type = "t4g.small"
}

resource "google_project_iam_policy" "whole_project" {
  project     = "acme"
  policy_data = var.key_policy
}

resource "google_project_iam_member" "one_grant" {
  project = "acme"
  role    = "roles/viewer"
  member  = "user:jane@acme.io"
}

variable "subnet_ids" {
  type    = list(string)
  default = []
}

variable "key_policy" {
  type = string
}
