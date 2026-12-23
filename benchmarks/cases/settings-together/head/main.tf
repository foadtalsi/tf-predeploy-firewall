resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "private" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_nat_gateway" "nat_loop" {
  allocation_id = "eipalloc-1"
  subnet_id     = aws_subnet.private.id
}
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat_loop.id
  }
}
resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}
resource "aws_ebs_volume" "gp2_iops" {
  availability_zone = "eu-west-1a"
  size              = 100
  type              = "gp2"
  iops              = 3000
}
resource "aws_ebs_volume" "io2_no_iops" {
  availability_zone = "eu-west-1a"
  size              = 100
  type              = "io2"
}
resource "aws_security_group" "all_protocols_ports" {
  vpc_id = aws_vpc.main.id
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}
resource "aws_lambda_function" "worker" {
  function_name = "worker"
  role          = "arn:aws:iam::493827165034:role/worker"
  handler       = "index.handler"
  runtime       = "python3.13"
  filename      = "worker.zip"
  timeout       = 300
}
resource "aws_lambda_event_source_mapping" "visibility" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = aws_lambda_function.worker.arn
}
resource "aws_db_instance" "small_storage" {
  identifier          = "orders2"
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 10
  storage_type        = "gp3"
  skip_final_snapshot = true
}
resource "aws_s3_bucket" "b" { bucket = "acme-reports" }
resource "aws_s3_bucket_acl" "acl_without_ownership" {
  bucket = aws_s3_bucket.b.id
  acl    = "private"
}
resource "aws_lb_listener" "https_no_cert" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:493827165034:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  default_action {
    type             = "forward"
    target_group_arn = "arn"
  }
}
resource "aws_ecs_service" "fargate_no_network" {
  name            = "api"
  launch_type     = "FARGATE"
  task_definition = "api:1"
}
resource "azurerm_linux_virtual_machine" "admin_name" {
  name                  = "vm"
  resource_group_name   = "rg"
  location              = "westeurope"
  size                  = "Standard_B2s"
  admin_username        = "admin"
  network_interface_ids = ["x"]
  admin_ssh_key {
    username   = "admin"
    public_key = file("key.pub")
  }
}
resource "azurerm_linux_virtual_machine" "no_login" {
  name                  = "vm2"
  resource_group_name   = "rg"
  location              = "westeurope"
  size                  = "Standard_B2s"
  admin_username        = "ops"
  network_interface_ids = ["x"]
}
resource "kubernetes_deployment_v1" "api" {
  metadata { name = "api" }
  spec {
    selector { match_labels = { app = "api" } }
    template {
      metadata { labels = { app = "api" } }
      spec {
        container {
          name  = "api"
          image = "acme/api:1.2.3"
          port { container_port = 8080 }
        }
      }
    }
  }
}
resource "kubernetes_service_v1" "selector" {
  metadata { name = "api" }
  spec {
    selector = { app = "backend" }
    port {
      port        = 80
      target_port = 8080
    }
  }
}
resource "kubernetes_service_v1" "node_port" {
  metadata { name = "web" }
  spec {
    type     = "NodePort"
    selector = { app = "api" }
    port {
      port      = 80
      node_port = 8080
    }
  }
}
resource "kubernetes_horizontal_pod_autoscaler_v2" "hpa" {
  metadata { name = "api" }
  spec {
    min_replicas = 10
    max_replicas = 3
    scale_target_ref {
      kind = "Deployment"
      name = "api"
    }
  }
}
resource "aws_lb_target_group" "lambda" {
  name     = "tg"
  port     = 80
  protocol = "HTTP"
}
resource "aws_db_instance" "max_below" {
  identifier            = "orders3"
  engine                = "postgres"
  instance_class        = "db.t4g.micro"
  allocated_storage     = 100
  max_allocated_storage = 50
  skip_final_snapshot   = true
}

resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.2.0/24"
}
resource "aws_nat_gateway" "public" {
  allocation_id = "eipalloc-2"
  subnet_id     = aws_subnet.public.id
}
resource "aws_ebs_volume" "gp3_iops" {
  availability_zone = "eu-west-1a"
  size              = 100
  type              = "gp3"
  iops              = 6000
}
resource "aws_security_group" "all_protocols" {
  vpc_id = aws_vpc.main.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_sqs_queue" "patient" {
  name                       = "patient"
  visibility_timeout_seconds = 1800
}
resource "aws_lambda_event_source_mapping" "patient" {
  event_source_arn = aws_sqs_queue.patient.arn
  function_name    = aws_lambda_function.worker.arn
}
resource "aws_lb_listener" "http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:493827165034:loadbalancer/app/a/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
resource "aws_lb_target_group" "function" {
  name        = "function"
  target_type = "lambda"
}
resource "azurerm_linux_virtual_machine" "password" {
  name                            = "vm3"
  resource_group_name             = "rg"
  location                        = "westeurope"
  size                            = "Standard_B2s"
  admin_username                  = "ops"
  admin_password                  = var.admin_password
  disable_password_authentication = false
  network_interface_ids           = ["x"]
}
resource "kubernetes_service_v1" "elsewhere" {
  metadata { name = "metrics" }
  spec {
    selector = { app = "installed-by-helm" }
    port { port = 80 }
  }
}
resource "aws_db_instance" "growing" {
  identifier            = "orders4"
  engine                = "postgres"
  instance_class        = "db.t4g.micro"
  allocated_storage     = 20
  max_allocated_storage = 100
  storage_type          = "gp3"
}
variable "admin_password" {
  type      = string
  sensitive = true
}
