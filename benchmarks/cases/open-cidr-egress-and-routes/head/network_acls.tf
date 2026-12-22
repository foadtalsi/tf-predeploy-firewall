# A network ACL entry that denies every address, and the default network ACL as AWS creates it.

resource "aws_network_acl_rule" "deny_all" {
  network_acl_id = "acl-0123456789abcdef0"
  rule_number    = 200
  protocol       = "-1"
  rule_action    = "deny"
  cidr_block     = "0.0.0.0/0"
}

resource "aws_network_acl" "closed" {
  vpc_id = "vpc-0123456789abcdef0"
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}

resource "aws_default_network_acl" "as_created" {
  default_network_acl_id = "acl-0123456789abcdef1"
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}
