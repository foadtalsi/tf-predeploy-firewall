module "open_queue" {
  source              = "terraform-aws-modules/sqs/aws"
  version             = "5.0.0"
  name                = "orders"
  create_queue_policy = true
  queue_policy_statements = {
    anyone = {
      actions    = ["sqs:SendMessage"]
      principals = [{ type = "AWS", identifiers = ["*"] }]
    }
  }
}

module "organization_queue" {
  source              = "terraform-aws-modules/sqs/aws"
  version             = "5.0.0"
  name                = "invoices"
  create_queue_policy = true
  queue_policy_statements = {
    organization = {
      actions    = ["sqs:SendMessage"]
      principals = [{ type = "AWS", identifiers = ["*"] }]
      condition = [{
        test     = "StringEquals"
        variable = "aws:PrincipalOrgID"
        values   = ["o-a1b2c3d4e5"]
      }]
    }
  }
}

module "administered_from_anywhere" {
  source                       = "terraform-aws-modules/vpc/aws"
  version                      = "5.8.1"
  name                         = "main"
  cidr                         = "10.0.0.0/16"
  public_dedicated_network_acl = true
  public_inbound_acl_rules = [
    {
      rule_number = 100
      rule_action = "allow"
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_block  = "0.0.0.0/0"
    },
  ]
}

module "web_only" {
  source                       = "terraform-aws-modules/vpc/aws"
  version                      = "5.8.1"
  name                         = "web"
  cidr                         = "10.1.0.0/16"
  public_dedicated_network_acl = true
  public_inbound_acl_rules = [
    {
      rule_number = 100
      rule_action = "allow"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_block  = "0.0.0.0/0"
    },
  ]
}

module "exposed_machine" {
  source                      = "terraform-aws-modules/ec2-instance/aws"
  version                     = "5.6.1"
  name                        = "exposed"
  associate_public_ip_address = true
  metadata_options            = { http_tokens = "optional" }
}

module "private_machine" {
  source           = "terraform-aws-modules/ec2-instance/aws"
  version          = "5.6.1"
  name             = "private"
  metadata_options = { http_tokens = "required" }
}
