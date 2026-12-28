# Refused.
resource "random_password" "wrong_value" {
  length = 0
}

resource "kubernetes_namespace_v1" "two_names" {
  metadata {
    name          = "orders"
    generate_name = "orders-"
  }
}

resource "aws_instance" "twice" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }

  root_block_device {
    volume_size = 20
  }
}

# Valid, and alike.
resource "random_password" "valid" {
  length = 1
}

resource "kubernetes_namespace_v1" "valid" {
  metadata {
    generate_name = "orders-"
  }
}

resource "aws_instance" "valid" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 20
  }

  ebs_block_device {
    device_name = "/dev/sdg"
    volume_size = 20
  }
}
