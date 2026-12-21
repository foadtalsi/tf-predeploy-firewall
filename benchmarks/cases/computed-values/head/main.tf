variable "restricted" {
  type = bool
}

variable "office_range" {
  type = string
}

variable "database_password" {
  type      = string
  sensitive = true
}

locals {
  open_rules    = { ssh = { port = 22, sources = ["0.0.0.0/0"] } }
  private_rules = { ssh = { port = 22, sources = ["10.0.0.0/8"] } }
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

# Positives.
resource "aws_security_group" "mixed" {
  name   = "mixed"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0", aws_vpc.main.cidr_block]
  }
}

resource "aws_security_group" "concatenated" {
  name   = "concatenated"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = concat(["10.0.0.0/8"], ["0.0.0.0/0"])
  }
}

resource "aws_security_group" "halves" {
  name   = "halves"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]
  }
}

resource "aws_security_group" "generated" {
  name   = "generated"
  vpc_id = "vpc-0123456789abcdef0"

  dynamic "ingress" {
    for_each = local.open_rules
    content {
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      protocol    = "tcp"
      cidr_blocks = ingress.value.sources
    }
  }
}

resource "aws_security_group" "conditional" {
  name   = "conditional"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.restricted ? ["10.0.0.0/8"] : ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "each" {
  for_each          = { anywhere = "0.0.0.0/0" }
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = [each.value]
  security_group_id = aws_security_group.mixed.id
}

resource "aws_instance" "script_key" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  user_data     = <<-EOT
    #!/bin/bash
    export BUCKET=${aws_vpc.main.id}
    export AWS_ACCESS_KEY_ID=AKIAQWERTYUIOPASDFGH
  EOT
}

resource "aws_instance" "script_password" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  user_data     = <<-EOT
    #!/bin/bash
    export VPC=${aws_vpc.main.id}
    export DB_PASSWORD=Tr0ub4dor-9-Horse
  EOT
}

resource "aws_lambda_function" "url" {
  function_name = "orders"
  role          = "arn:aws:iam::111122223333:role/orders"
  environment {
    variables = {
      DATABASE_URL = "postgres://orders:Tr0ub4dor9@db.internal:5432/orders"
    }
  }
}

resource "aws_lambda_function" "token" {
  function_name = "alerts"
  role          = "arn:aws:iam::111122223333:role/alerts"
  environment {
    variables = {
      NOTIFY = join("", ["xox", "b-123456789012-abcdefABCDEF123456"])
    }
  }
}

resource "aws_db_instance" "formatted" {
  identifier     = "ledger"
  engine         = "postgres"
  instance_class = "db.t4g.micro"
  password       = format("%s-%s", "Tr0ub4dor", "9Horse")
}

# Near misses.
resource "aws_security_group" "mixed_private" {
  name   = "mixed_private"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.1.0.0/16", aws_vpc.main.cidr_block]
  }
}

resource "aws_security_group" "half" {
  name   = "half"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }
}

resource "aws_security_group" "generated_private" {
  name   = "generated_private"
  vpc_id = "vpc-0123456789abcdef0"

  dynamic "ingress" {
    for_each = local.private_rules
    content {
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      protocol    = "tcp"
      cidr_blocks = ingress.value.sources
    }
  }
}

resource "aws_security_group" "conditional_private" {
  name   = "conditional_private"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.restricted ? ["10.0.0.0/8"] : ["10.1.0.0/16"]
  }
}

resource "aws_security_group_rule" "each_private" {
  for_each          = { office = "10.2.0.0/16" }
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = [each.value]
  security_group_id = aws_security_group.mixed.id
}

resource "aws_instance" "script_reference" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  user_data     = <<-EOT
    #!/bin/bash
    export DB_PASSWORD=${var.database_password}
    export API_TOKEN=$(aws secretsmanager get-secret-value --secret-id api)
  EOT
}

resource "aws_lambda_function" "url_reference" {
  function_name = "orders-reference"
  role          = "arn:aws:iam::111122223333:role/orders"
  environment {
    variables = {
      DATABASE_URL = "postgres://orders:${var.database_password}@db.internal:5432/orders"
    }
  }
}

resource "aws_lambda_function" "url_local" {
  function_name = "orders-local"
  role          = "arn:aws:iam::111122223333:role/orders"
  environment {
    variables = {
      DATABASE_URL = "postgres://orders:orders-dev@localhost:5432/orders"
    }
  }
}

resource "aws_lambda_function" "test_token" {
  function_name = "payments"
  role          = "arn:aws:iam::111122223333:role/payments"
  environment {
    variables = {
      STRIPE_MODE = "sk_test_mode_is_selected_at_run_time"
    }
  }
}

resource "aws_s3_bucket" "commit_tag" {
  bucket = "acme-artifacts"
  tags = {
    git_commit = "d68d2897add9bc2203a5ed0632a5cdd8ff8cefb0"
  }
}
