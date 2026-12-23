resource "aws_opensearch_domain" "public" {
  domain_name     = "search"
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "es:*", Resource = "*" }]
  })
}

resource "aws_opensearch_domain" "in_a_vpc" {
  domain_name     = "search"
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "es:*", Resource = "*" }]
  })
  encrypt_at_rest {
    enabled = true
  }
  vpc_options {
    subnet_ids = ["subnet-0a1b2c3d"]
  }
}

resource "aws_opensearch_domain" "with_login" {
  domain_name     = "search"
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "es:*", Resource = "*" }]
  })
  encrypt_at_rest {
    enabled = true
  }
  advanced_security_options {
    enabled = true
  }
}

resource "aws_opensearch_domain" "one_role" {
  domain_name     = "search"
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::493827165034:role/search" }, Action = "es:*", Resource = "*" }]
  })
  encrypt_at_rest {
    enabled = true
  }
}

resource "aws_elasticsearch_domain" "logs" {
  domain_name = "logs"
  encrypt_at_rest {
    enabled = true
  }
}

resource "aws_elasticsearch_domain_policy" "public" {
  domain_name     = aws_elasticsearch_domain.logs.domain_name
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "es:*", Resource = "*" }]
  })
}

resource "aws_elasticsearch_domain_policy" "unknown_domain" {
  domain_name     = var.domain_name
  access_policies = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "es:*", Resource = "*" }]
  })
}

variable "domain_name" {
  type = string
}

resource "azurerm_kubernetes_cluster" "public" {
  name                = "apps"
  location            = "westeurope"
  resource_group_name = "apps"
}

resource "azurerm_kubernetes_cluster" "listed_ranges" {
  name                = "apps"
  location            = "westeurope"
  resource_group_name = "apps"
  api_server_access_profile {
    authorized_ip_ranges = ["203.0.113.0/24"]
  }
}

resource "azurerm_kubernetes_cluster" "chosen_elsewhere" {
  name                = "apps"
  location            = "westeurope"
  resource_group_name = "apps"
  private_cluster_enabled = var.private_cluster
}

variable "private_cluster" {
  type = bool
}

resource "google_container_cluster" "public" {
  name = "apps"
}

resource "google_container_cluster" "private" {
  name = "apps"
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}

resource "aws_instance" "public" {
  ami                         = "ami-0a1b2c3d4e5f60718"
  instance_type               = "t3.small"
  associate_public_ip_address = true
}

resource "google_compute_instance" "public" {
  name         = "worker"
  machine_type = "e2-small"
  network_interface {
    network = "main"
    access_config {}
  }
}

resource "aws_instance" "private" {
  ami                         = "ami-0a1b2c3d4e5f60718"
  instance_type               = "t3.small"
  associate_public_ip_address = false
}

resource "google_compute_instance" "private" {
  name         = "worker"
  machine_type = "e2-small"
  network_interface {
    network = "main"
  }
}

resource "azurerm_public_ip" "worker" {
  name                = "worker"
  location            = "westeurope"
  resource_group_name = "apps"
  allocation_method   = "Static"
}

resource "azurerm_network_interface" "public" {
  name                = "worker"
  location            = "westeurope"
  resource_group_name = "apps"
  ip_configuration {
    name                          = "internal"
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.worker.id
  }
}

resource "azurerm_network_interface" "optional" {
  name                = "worker"
  location            = "westeurope"
  resource_group_name = "apps"
  ip_configuration {
    name                          = "internal"
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = var.public_ip_address_id
  }
}

variable "public_ip_address_id" {
  type    = string
  default = null
}

module "clear_volume" {
  source  = "terraform-aws-modules/ec2-instance/aws"
  version = "6.0.2"
  root_block_device = {
    volume_size = 50
  }
}

module "encrypted_volume" {
  source  = "terraform-aws-modules/ec2-instance/aws"
  version = "6.0.2"
  root_block_device = {
    volume_size = 50
    encrypted   = true
  }
}

resource "azurerm_network_security_rule" "any_spelling" {
  name                        = "ssh"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "1.1.1.1/0"
  destination_address_prefix  = "*"
  resource_group_name         = "apps"
  network_security_group_name = "apps"
}
