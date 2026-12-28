# Positives.
resource "aws_lambda_function" "no_role" {
  function_name = "orders"
  filename      = "orders.zip"
}

resource "aws_subnet" "no_vpc" {
  cidr_block = "10.0.1.0/24"
}

resource "aws_sqs_queue" "sets_arn" {
  name = "orders"
  arn  = "arn:aws:sqs:eu-west-1:111122223333:orders"
}

resource "aws_instance" "misspelled" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  root_block_devise {
    encrypted = true
  }
}

resource "aws_db_instance" "wrong_types" {
  identifier        = "orders"
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  allocated_storage = "plenty"
  multi_az          = "maybe"
}

resource "aws_sqs_queue" "twice" {
  name = "one"
}

resource "aws_sqs_queue" "twice" {
  name = "two"
}

resource "aws_sqs_queue" "reads_missing" {
  name              = var.queue_nmae
  kms_master_key_id = aws_kms_key.missing.id
  tags              = { Queue = aws_sqs_queue.valid.arnn }
}

module "queue" {
  source   = "./modules/queue"
  delays   = 5
}

output "queue_url" {
  value = module.queue.url
}

# Near misses.
variable "queue_name" {
  type = object({ name = string })
}

resource "aws_sqs_queue" "valid" {
  name = var.queue_name.name
}

resource "aws_instance" "valid" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  dynamic "ebs_block_device" {
    for_each = toset(["/dev/sdf"])
    iterator = volume_name
    content {
      device_name = volume_name.value
      encrypted   = true
    }
  }
  lifecycle {
    ignore_changes = [user_data]
  }
}

resource "aws_dynamodb_table" "generated_block" {
  name         = "sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  dynamic "attribute" {
    for_each = ["id"]
    content {
      name = attribute.value
      type = "S"
    }
  }
}

resource "aws_db_instance" "quoted" {
  identifier        = "ledger"
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  allocated_storage = "20"
  multi_az          = "true"
}

module "valid" {
  source = "./modules/queue"
  name   = "events"
}

output "events_arn" {
  value = module.valid.arn
}
