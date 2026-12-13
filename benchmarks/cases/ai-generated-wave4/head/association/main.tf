# unsupported_resource_association

resource "aws_apigatewayv2_api" "http" {
  name          = "http"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_stage" "http" {
  api_id = aws_apigatewayv2_api.http.id
  name   = "prod"
}

resource "aws_wafv2_web_acl_association" "assoc_bad_1" {
  resource_arn = aws_apigatewayv2_stage.http.arn
  web_acl_arn  = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
}

resource "aws_eks_access_policy_association" "assoc_bad_2" {
  cluster_name  = "main"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSWorkerNodePolicy"
  principal_arn = "arn:aws:iam::123456789012:role/ci"
  access_scope {
    type = "cluster"
  }
}

resource "aws_eks_access_entry" "nodes" {
  cluster_name  = "main"
  principal_arn = "arn:aws:iam::123456789012:role/nodes"
  type          = "EC2_LINUX"
}

resource "aws_eks_access_policy_association" "assoc_bad_3" {
  cluster_name  = "main"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
  principal_arn = aws_eks_access_entry.nodes.principal_arn
  access_scope {
    type = "cluster"
  }
}

resource "aws_vpn_connection" "tgw" {
  customer_gateway_id = "cgw-123"
  transit_gateway_id  = "tgw-123"
  type                = "ipsec.1"
}

resource "aws_vpn_connection_route" "assoc_bad_4" {
  destination_cidr_block = "192.168.0.0/16"
  vpn_connection_id      = aws_vpn_connection.tgw.id
}

resource "aws_eks_access_policy_association" "assoc_bad_5" {
  cluster_name  = "main"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSReadOnlyPolicy"
  principal_arn = "arn:aws:iam::123456789012:role/auditors"
  access_scope {
    type = "cluster"
  }
}

resource "aws_wafv2_web_acl_association" "assoc_ok_1" {
  resource_arn = "arn:aws:elasticloadbalancing:eu-west-3:123456789012:loadbalancer/app/web/1"
  web_acl_arn  = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
}

resource "aws_eks_access_policy_association" "assoc_ok_2" {
  cluster_name  = "main"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  principal_arn = "arn:aws:iam::123456789012:role/auditors"
  access_scope {
    type = "cluster"
  }
}

variable "transit_gateway_id" {
  default = null
}

resource "aws_vpn_connection_route" "assoc_ok_3" {
  count                  = var.transit_gateway_id == null ? 1 : 0
  destination_cidr_block = "172.16.0.0/16"
  vpn_connection_id      = aws_vpn_connection.tgw.id
}
