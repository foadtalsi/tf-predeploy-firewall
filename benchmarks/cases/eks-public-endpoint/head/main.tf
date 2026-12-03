variable "public_access_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

variable "endpoint_public_access" {
  type    = bool
  default = false
}

variable "admin_cidrs" {
  type = list(string)
}

locals {
  everyone = ["0.0.0.0/0"]
}

resource "aws_eks_cluster" "inline_open" {
  name     = "inline-open"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "open_by_variable_default" {
  name     = "open-by-variable-default"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = var.public_access_cidrs
  }
}

resource "aws_eks_cluster" "open_by_local" {
  name     = "open-by-local"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = local.everyone
  }
}

resource "aws_eks_cluster" "office_and_everyone" {
  name     = "office-and-everyone"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = ["203.0.113.0/24", "0.0.0.0/0"]
  }
}

# endpoint_public_access is not written: the provider's default is true.
resource "aws_eks_cluster" "public_by_default" {
  name     = "public-by-default"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids              = ["subnet-0123456789abcdef0"]
    endpoint_private_access = true
    public_access_cidrs     = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "private_endpoint" {
  name     = "private-endpoint"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids              = ["subnet-0123456789abcdef0"]
    endpoint_private_access = true
    endpoint_public_access  = false
    public_access_cidrs     = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "office_only" {
  name     = "office-only"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = ["203.0.113.0/24", "198.51.100.17/32"]
  }
}

resource "aws_eks_cluster" "turned_off_by_variable" {
  name     = "turned-off-by-variable"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = var.endpoint_public_access
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "cidrs_from_the_caller" {
  name     = "cidrs-from-the-caller"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = var.admin_cidrs
  }
}
