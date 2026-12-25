# --- 1. nonsensitive_on_secret (5 positives + 3 near misses) ---

resource "null_resource" "ns_pos_1" {
  triggers = { pw = nonsensitive(random_password.a.result) }
}
resource "null_resource" "ns_pos_2" {
  triggers = { sec = nonsensitive(aws_secretsmanager_secret_version.a.secret_string) }
}
resource "null_resource" "ns_pos_3" {
  triggers = { ssm = nonsensitive(aws_ssm_parameter.db.value) }
}
resource "null_resource" "ns_pos_4" {
  triggers = { key = nonsensitive(tls_private_key.k.private_key_pem) }
}
resource "null_resource" "ns_pos_5" {
  triggers = { tok = nonsensitive(var.api_key) }
}

resource "null_resource" "ns_ok_1" {
  triggers = { region = nonsensitive(var.aws_region) }
}
resource "null_resource" "ns_ok_2" {
  triggers = { id = random_password.a.id }
}
resource "null_resource" "ns_ok_3" {
  triggers = { name = nonsensitive(local.project_name) }
}

# --- 2. rds_storage_not_encrypted (5 positives + 3 near misses) ---

resource "aws_db_instance" "rds_unenc_1" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
}
resource "aws_db_instance" "rds_unenc_2" {
  engine         = "mysql"
  instance_class = "db.t3.small"
}
resource "aws_db_instance" "rds_unenc_3" {
  engine         = "mariadb"
  instance_class = "db.m5.large"
}
resource "aws_rds_cluster" "rds_unenc_4" {
  engine = "aurora-postgresql"
}
resource "aws_rds_cluster" "rds_unenc_5" {
  engine = "aurora-mysql"
}

resource "aws_db_instance" "rds_ok_1" {
  engine            = "postgres"
  storage_encrypted = true
}
resource "aws_db_instance" "rds_ok_2" {
  engine     = "postgres"
  kms_key_id = aws_kms_key.db.arn
}
resource "aws_db_instance" "rds_ok_3" {
  engine              = "postgres"
  snapshot_identifier = "snap-123456"
}

# --- 3. sg_egress_dropped (5 positives + 3 near misses) ---

resource "aws_security_group" "sg_missing_out_1" {
  name = "app-task"
  ingress {
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_missing_out_2" {
  name = "worker"
  ingress {
    from_port   = 9000
    to_port     = 9000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_missing_out_3" {
  name = "api-svc"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_missing_out_4" {
  name = "web-tier"
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_missing_out_5" {
  name = "proxy"
  ingress {
    from_port   = 3128
    to_port     = 3128
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_security_group" "sg_ok_1" {
  name = "app-with-egress"
  ingress {
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_ok_db" {
  name = "postgres-db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_security_group" "sg_ok_standalone" {
  name = "app-standalone"
  ingress {
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_vpc_security_group_egress_rule" "sg_ok_standalone_out" {
  security_group_id = aws_security_group.sg_ok_standalone.id
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# --- 4. duplicate_sid_in_for_loop (5 positives + 3 near misses) ---

resource "aws_kms_key" "dup_sid_1" {
  policy = jsonencode({
    Statement = [for id in local.ids : { Sid = "AllowKeyUse", Effect = "Allow", Action = "kms:Decrypt", Resource = "arn:aws:kms:eu-west-3:123456789012:key/1" }]
  })
}
resource "aws_kms_key" "dup_sid_2" {
  policy = jsonencode({
    Statement = [for t in local.tenants : { Sid = "TenantAccess", Effect = "Allow", Action = "kms:Encrypt", Resource = "arn:aws:kms:eu-west-3:123456789012:key/2" }]
  })
}
resource "aws_iam_policy" "dup_sid_3" {
  policy = jsonencode({
    Statement = [for b in local.buckets : { Sid = "ReadBucket", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${b}/*" }]
  })
}
resource "aws_iam_policy" "dup_sid_4" {
  policy = jsonencode({
    Statement = [for k, v in local.apps : { Sid = "AppSecretRead", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:${k}-*" }]
  })
}
resource "aws_s3_bucket_policy" "dup_sid_5" {
  bucket = "b"
  policy = jsonencode({
    Statement = [for r in local.roles : { Sid = "AllowRole", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }]
  })
}

resource "aws_kms_key" "sid_ok_1" {
  policy = jsonencode({
    Statement = [for id in local.ids : { Sid = "AllowKeyUse${id}", Effect = "Allow", Action = "kms:Decrypt", Resource = "arn:aws:kms:eu-west-3:123456789012:key/1" }]
  })
}
resource "aws_iam_policy" "sid_ok_2" {
  policy = jsonencode({
    Statement = [for b in local.buckets : { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${b}/*" }]
  })
}
resource "aws_iam_policy" "sid_ok_3" {
  policy = jsonencode({
    Statement = [{ Sid = "SingleStaticSid", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }]
  })
}

# --- 5. secretsmanager_wildcard_without_dash (5 positives + 3 near misses) ---

resource "aws_iam_policy" "sm_bad_1" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:/app/db/${each.key}*" }] })
}
resource "aws_iam_policy" "sm_bad_2" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api*" }] })
}
resource "aws_iam_policy" "sm_bad_3" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:tenant_acme*" }] })
}
resource "aws_iam_policy" "sm_bad_4" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:DescribeSecret", Resource = "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:db/master*" }] })
}
resource "aws_iam_policy" "sm_bad_5" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:ap-south-1:123456789012:secret:svc/jwt*" }] })
}

resource "aws_iam_policy" "sm_ok_1" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:/app/db/${each.key}-*" }] })
}
resource "aws_iam_policy" "sm_ok_2" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:prod/*" }] })
}
resource "aws_iam_policy" "sm_ok_3" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:prod/db-Ab12Cd" }] })
}

# --- 6. invalid_public_ecr_url (5 positives + 3 near misses) ---

resource "aws_ecs_task_definition" "ecr_bad_1" {
  family                = "a"
  container_definitions = jsonencode([{ name = "a", image = "public.ecr.eu-west-3.amazonaws.com/org/app:1.0" }])
}
resource "aws_ecs_task_definition" "ecr_bad_2" {
  family                = "b"
  container_definitions = jsonencode([{ name = "b", image = "public.ecr.us-east-1.amazonaws.com/org/app:1.0" }])
}
resource "aws_ecs_task_definition" "ecr_bad_3" {
  family                = "c"
  container_definitions = jsonencode([{ name = "c", image = "public.ecr.us-west-2.amazonaws.com/org/app:2.0" }])
}
resource "aws_ecs_task_definition" "ecr_bad_4" {
  family                = "d"
  container_definitions = jsonencode([{ name = "d", image = "public.ecr.ap-southeast-1.amazonaws.com/org/app:1.2" }])
}
resource "aws_ecs_task_definition" "ecr_bad_5" {
  family                = "e"
  container_definitions = jsonencode([{ name = "e", image = "public.ecr.eu-central-1.amazonaws.com/org/app:3.0" }])
}

resource "aws_ecs_task_definition" "ecr_ok_1" {
  family                = "ok1"
  container_definitions = jsonencode([{ name = "a", image = "public.ecr.aws/org/app:1.0" }])
}
resource "aws_ecs_task_definition" "ecr_ok_2" {
  family                = "ok2"
  container_definitions = jsonencode([{ name = "b", image = "123456789012.dkr.ecr.eu-west-3.amazonaws.com/app:1.0" }])
}
resource "aws_ecs_task_definition" "ecr_ok_3" {
  family                = "ok3"
  container_definitions = jsonencode([{ name = "c", image = "ghcr.io/org/app:1.0" }])
}

# --- 7. container_image_latest_tag (5 positives + 3 near misses) ---

resource "aws_ecs_task_definition" "latest_1" {
  family                = "l1"
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/app:latest" }])
}
resource "aws_ecs_task_definition" "latest_2" {
  family                = "l2"
  container_definitions = jsonencode([{ name = "a", image = "public.ecr.aws/org/web:latest" }])
}
resource "aws_ecs_task_definition" "latest_3" {
  family                = "l3"
  container_definitions = jsonencode([{ name = "a", image = "123456789012.dkr.ecr.eu-west-3.amazonaws.com/api:latest" }])
}
resource "kubernetes_pod" "latest_4" {
  spec {
    container {
      name  = "app"
      image = "nginx:latest"
    }
  }
}
resource "kubernetes_pod" "latest_5" {
  spec {
    container {
      name  = "worker"
      image = "redis:latest"
    }
  }
}

resource "aws_ecs_task_definition" "pinned_1" {
  family                = "p1"
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/app:1.2.3" }])
}
resource "aws_ecs_task_definition" "pinned_2" {
  family                = "p2"
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/app@sha256:abcdef0123456789" }])
}
resource "kubernetes_pod" "pinned_3" {
  spec {
    container {
      name  = "app"
      image = "nginx:1.27-alpine"
    }
  }
}

# --- 8. unsafe_zero_index_on_conditional (5 positives + 3 near misses) ---

resource "aws_s3_bucket" "cond_bucket" {
  count  = var.enable_shared ? 1 : 0
  bucket = "cond-bucket-xyz"
}

resource "aws_db_instance" "other_shared" {
  count             = var.enable_shared ? 1 : 0
  instance_class    = "db.t3.micro"
  storage_encrypted = true
}

resource "aws_ssm_parameter" "idx_bad_1" {
  name  = "/app/bucket1"
  type  = "String"
  value = aws_s3_bucket.cond_bucket[0].id
}
resource "aws_ssm_parameter" "idx_bad_2" {
  name  = "/app/bucket2"
  type  = "String"
  value = aws_s3_bucket.cond_bucket[0].arn
}
output "idx_bad_3" {
  value = aws_s3_bucket.cond_bucket[0].id
}
output "idx_bad_4" {
  value = aws_s3_bucket.cond_bucket[0].arn
}
output "idx_bad_5" {
  value = aws_db_instance.other_shared[0].endpoint
}

resource "aws_ssm_parameter" "idx_ok_1" {
  name  = "/app/ok1"
  type  = "String"
  value = try(aws_s3_bucket.cond_bucket[0].id, "")
}
resource "aws_sqs_queue" "per_zone" {
  count = length(var.zones)
}
output "idx_ok_4" {
  value = aws_sqs_queue.per_zone[0].arn
}
output "idx_ok_2" {
  value = one(aws_s3_bucket.cond_bucket[*].id)
}
output "idx_ok_3" {
  value = var.enable_shared ? aws_s3_bucket.cond_bucket[0].id : null
}

# --- 9. relative_file_path_without_path_module (5 positives + 3 near misses) ---

resource "aws_s3_object" "rel_1" {
  bucket  = "b"
  key     = "a"
  content = file("tenants.yaml")
}
resource "aws_s3_object" "rel_2" {
  bucket  = "b"
  key     = "b"
  content = file("policies/iam.json")
}
resource "aws_s3_object" "rel_3" {
  bucket  = "b"
  key     = "c"
  content = templatefile("templates/init.sh.tpl", { x = 1 })
}
resource "aws_s3_object" "rel_4" {
  bucket  = "b"
  key     = "d"
  content = file("./config.json")
}
resource "aws_s3_object" "rel_5" {
  bucket  = "b"
  key     = "e"
  content = join(",", fileset("files/", "*.json"))
}

resource "aws_s3_object" "rel_ok_1" {
  bucket  = "b"
  key     = "ok1"
  content = file("${path.module}/tenants.yaml")
}
resource "aws_s3_object" "rel_ok_2" {
  bucket  = "b"
  key     = "ok2"
  content = templatefile("${path.root}/templates/init.sh.tpl", { x = 1 })
}
resource "aws_s3_object" "rel_ok_3" {
  bucket  = "b"
  key     = "ok3"
  content = file("/etc/hosts")
}

# --- 10. local_exec_db_or_secret (5 positives + 3 near misses) ---

resource "null_resource" "le_bad_1" {
  provisioner "local-exec" {
    command = "psql -h $PGHOST -c 'CREATE SCHEMA foo'"
  }
}
resource "null_resource" "le_bad_2" {
  provisioner "local-exec" {
    command = "mysql -u admin -e 'CREATE DATABASE app'"
  }
}
resource "null_resource" "le_bad_3" {
  provisioner "local-exec" {
    command = "mongosh --eval 'db.createUser({})'"
  }
}
resource "null_resource" "le_bad_4" {
  provisioner "local-exec" {
    command = "echo CREATE USER app WITH PASSWORD '$TENANT_PASSWORD'"
  }
}
resource "terraform_data" "le_bad_5" {
  provisioner "local-exec" {
    command = "sqlcmd -S $HOST -Q 'SELECT 1'"
  }
}

resource "null_resource" "le_ok_1" {
  provisioner "local-exec" {
    command = "go build -o ./build/bootstrap ./cmd/api"
  }
}
resource "null_resource" "le_ok_2" {
  provisioner "local-exec" {
    command = "./scripts/package.sh"
  }
}
resource "terraform_data" "le_ok_3" {
  provisioner "local-exec" {
    command = "npm run build"
  }
}
