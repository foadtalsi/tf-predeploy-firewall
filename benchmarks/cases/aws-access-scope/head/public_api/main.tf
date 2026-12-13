# A public API with no authentication anywhere in the module: its open routes are intended.

resource "aws_apigatewayv2_api" "status" {
  name          = "status"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_route" "rt_ok_public_module" {
  api_id    = aws_apigatewayv2_api.status.id
  route_key = "POST /feedback"
  target    = "integrations/xyz"
}
