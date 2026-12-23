resource "aws_instance" "password_in_script" {
  ami           = "ami-0a1b2c3d4e5f60718"
  instance_type = "t3.small"
  user_data     = file("${path.module}/scripts/password.sh")
}

resource "aws_instance" "mysql_command" {
  ami           = "ami-0a1b2c3d4e5f60718"
  instance_type = "t3.small"
  user_data     = templatefile("${path.module}/scripts/mysql.sh", {})
}

resource "aws_instance" "reads_a_secret" {
  ami           = "ami-0a1b2c3d4e5f60718"
  instance_type = "t3.small"
  user_data     = templatefile("${path.module}/scripts/secret_manager.sh", { api_token = var.api_token })
}

resource "aws_instance" "missing_file" {
  ami           = "ami-0a1b2c3d4e5f60718"
  instance_type = "t3.small"
  user_data     = file("${path.module}/scripts/absent.sh")
}

resource "aws_launch_template" "encoded_script" {
  image_id  = "ami-0a1b2c3d4e5f60718"
  user_data = base64encode(file("${path.module}/scripts/password.sh"))
}

variable "api_token" {
  type      = string
  sensitive = true
}

data "aws_ami" "any_account" {
  most_recent = true
  filter {
    name   = "name"
    values = ["ubuntu/images/*"]
  }
}

data "aws_ami" "canonical" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/*"]
  }
}

data "aws_ami" "filtered_owner" {
  most_recent = true
  filter {
    name   = "name"
    values = ["ubuntu/images/*"]
  }
  filter {
    name   = "owner-id"
    values = ["099720109477"]
  }
}

data "aws_ami" "own_tag" {
  most_recent = true
  filter {
    name   = "name"
    values = ["ubuntu/images/*"]
  }
  filter {
    name   = "tag:Release"
    values = ["stable"]
  }
}
