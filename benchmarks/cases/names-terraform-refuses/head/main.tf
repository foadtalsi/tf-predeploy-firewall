variable "names" {
  type    = list(string)
  default = ["orders", "invoices"]
}

variable "vpc_id" {
  type = string
}

locals {
  prefix = "shop"
}

# --- required arguments
resource "aws_subnet" "no_vpc" {
  cidr_block = "10.0.1.0/24"
}

resource "aws_eks_cluster" "no_network" {
  name     = "shop"
  role_arn = "arn:aws:iam::172025368201:role/eks"
}

resource "aws_iam_role" "no_trust" {
  name = "shop"
}

resource "aws_subnet" "complete" {
  vpc_id     = var.vpc_id
  cidr_block = "10.0.2.0/24"
}

resource "aws_kms_alias" "by_prefix" {
  name_prefix   = "alias/shop"
  target_key_id = "b7c1f0de"
}

# --- attributes the provider computes
resource "aws_sqs_queue" "writes_arn" {
  name = "writes-arn"
  arn = "arn:aws:sqs:eu-west-3:172025368201:orders"
}

resource "aws_sqs_queue" "writes_url" {
  name = "writes-url"
  url = "https://sqs.eu-west-3.amazonaws.com/172025368201/orders"
}

resource "aws_instance" "writes_state" {
  ami            = "ami-0c02fb55956c7d316"
  instance_type  = "t3.micro"
  instance_state = "running"
}

resource "aws_subnet" "writes_arn" {
  vpc_id     = var.vpc_id
  cidr_block = "10.0.3.0/24"
  arn        = "arn:aws:ec2:eu-west-3:172025368201:subnet/subnet-1"
}

resource "aws_instance" "sets_private_ip" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "t3.micro"
  private_ip    = "10.0.2.10"
}

output "queue_arn" {
  value = aws_sqs_queue.plain.arn
}

# --- blocks a type does not have
resource "aws_instance" "disk_block" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "t3.micro"
  root_volume {
    volume_size = 20
  }
}

resource "aws_security_group" "rule_block" {
  name   = "shop"
  vpc_id = var.vpc_id
  inbound {
    from_port = 443
  }
}

resource "aws_s3_bucket" "policy_block" {
  bucket = "shop-reports-9f2"
  public_access_block {
    block_public_acls = true
  }
}

resource "aws_lambda_function" "env_block" {
  function_name = "shop"
  role          = "arn:aws:iam::172025368201:role/shop"
  handler       = "app.handler"
  runtime       = "python3.13"
  filename      = "${path.module}/app.zip"
  env {
    variables = {}
  }
}

resource "aws_instance" "known_blocks" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "t3.micro"
  root_block_device {
    volume_size = 20
  }
  timeouts {
    create = "10m"
  }
}

resource "aws_security_group" "dynamic_block" {
  name   = "shop-dynamic"
  vpc_id = var.vpc_id
  dynamic "ingress" {
    for_each = [443]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["10.0.0.0/8"]
    }
  }
}

# --- values of the wrong type
resource "aws_sqs_queue" "delay_in_words" {
  name = "delay-in-words"
  delay_seconds = "one minute"
}

resource "aws_sqs_queue" "fifo_in_words" {
  name = "fifo-in-words"
  fifo_queue = "yes"
}

resource "aws_lambda_function" "memory_with_unit" {
  function_name = "shop-memory"
  role          = "arn:aws:iam::172025368201:role/shop"
  handler       = "app.handler"
  runtime       = "python3.13"
  filename      = "${path.module}/app.zip"
  memory_size   = "512MB"
}

resource "aws_sqs_queue" "numbers_as_text" {
  name = "numbers-as-text"
  delay_seconds = "60"
}

resource "aws_sqs_queue" "bool_as_text" {
  name = "bool-as-text"
  fifo_queue = "false"
}

resource "aws_sqs_queue" "plain" {
  name = "plain"
}

# --- functions
resource "aws_sqs_queue" "two_words" {
  name = "two-words"
  tags = {
    Name = concatenate("a", "b")
  }
}

resource "aws_sqs_queue" "missing_argument" {
  name = "missing-argument"
  tags = {
    Shop = contains(var.names)
  }
}

resource "aws_sqs_queue" "old_function" {
  name = "old-function"
  tags = map("Name", "orders")
}

resource "aws_sqs_queue" "invented" {
  name = "invented"
  tags = {
    Name = capitalize("orders")
  }
}

resource "aws_sqs_queue" "javascript" {
  name = "javascript"
  tags = {
    Name = toLowerCase("ORDERS")
  }
}

resource "aws_sqs_queue" "real_functions" {
  name = "real-functions"
  tags = {
    Name = title(lower("ORDERS"))
  }
}

resource "aws_sqs_queue" "variadic" {
  name = "variadic"
  tags = merge({ Name = "a" }, { Shop = "b" }, { Team = "c" })
}

resource "aws_sqs_queue" "provider_function" {
  name = "provider-function"
  tags = {
    Account = provider::aws::arn_parse("arn:aws:sqs:eu-west-3:172025368201:orders").account_id
  }
}

# --- names that are not declared
resource "aws_sqs_queue" "unknown_variable" {
  name = "unknown-variable"
  tags = {
    Name = var.queue_name
  }
}

resource "aws_sqs_queue" "unknown_local" {
  name = "unknown-local"
  tags = {
    Name = local.suffix
  }
}

resource "aws_sqs_queue" "unknown_data" {
  name = "unknown-data"
  tags = {
    Account = data.aws_caller_identity.current.account_id
  }
}

resource "aws_sqs_queue" "known_names" {
  name = "known-names"
  tags = {
    Name = "${local.prefix}-${var.names[0]}"
  }
}

resource "aws_sqs_queue" "loop_names" {
  name = "loop-names"
  tags = { for index, name in var.names : name => index }
}

