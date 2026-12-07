# --- Shared supporting resources for cross-resource graph tests ---

resource "aws_iam_role" "exec_missing" {
  name               = "exec-missing"
  assume_role_policy = "{}"
}
resource "aws_iam_role_policy_attachment" "exec_missing_base" {
  role       = aws_iam_role.exec_missing.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "exec_ok_inline" {
  name               = "exec-ok-inline"
  assume_role_policy = "{}"
}
resource "aws_iam_role_policy" "exec_ok_inline_secrets" {
  role   = aws_iam_role.exec_ok_inline.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:app-*" }] })
}

resource "aws_iam_role" "exec_ok_attached" {
  name               = "exec-ok-attached"
  assume_role_policy = "{}"
}
resource "aws_iam_policy" "read_secrets" {
  name   = "read-secrets"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = "arn:aws:secretsmanager:eu-west-3:123456789012:secret:app-*" }] })
}
resource "aws_iam_role_policy_attachment" "exec_ok_attached_pol" {
  role       = aws_iam_role.exec_ok_attached.name
  policy_arn = aws_iam_policy.read_secrets.arn
}

resource "aws_secretsmanager_secret" "json_sec" {
  name = "/app/db"
}
resource "aws_secretsmanager_secret_version" "json_sec_ver" {
  secret_id     = aws_secretsmanager_secret.json_sec.id
  secret_string = jsonencode({ username = "app", password = var.db_pw })
}

resource "aws_secretsmanager_secret" "plain_sec" {
  name = "/app/token"
}
resource "aws_secretsmanager_secret_version" "plain_sec_ver" {
  secret_id     = aws_secretsmanager_secret.plain_sec.id
  secret_string = var.api_token
}

resource "aws_lb_target_group" "app_tg" {
  name = "app-tg"
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app_tg.arn
  }
}
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

# --- 1. ecs_execution_role_missing_secrets_access (5 positives + 3 near misses) ---

resource "aws_ecs_task_definition" "exec_bad_1" {
  family                = "eb1"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "TOK", valueFrom = aws_secretsmanager_secret.plain_sec.arn }] }])
}
resource "aws_ecs_task_definition" "exec_bad_2" {
  family                = "eb2"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "PW", valueFrom = "${aws_secretsmanager_secret.json_sec.arn}:password::" }] }])
}
resource "aws_ecs_task_definition" "exec_bad_3" {
  family                = "eb3"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "SSM", valueFrom = "arn:aws:ssm:eu-west-3:123456789012:parameter/app/key" }] }])
}
resource "aws_ecs_task_definition" "exec_bad_4" {
  family                = "eb4"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "K", valueFrom = aws_secretsmanager_secret.plain_sec.arn }] }])
}
resource "aws_ecs_task_definition" "exec_bad_5" {
  family                = "eb5"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "K2", valueFrom = aws_secretsmanager_secret.plain_sec.arn }] }])
}

resource "aws_ecs_task_definition" "exec_ok_1" {
  family                = "eo1"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "PW", valueFrom = "${aws_secretsmanager_secret.json_sec.arn}:password::" }] }])
}
resource "aws_ecs_task_definition" "exec_ok_2" {
  family                = "eo2"
  execution_role_arn    = aws_iam_role.exec_ok_attached.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "TOK", valueFrom = aws_secretsmanager_secret.plain_sec.arn }] }])
}
resource "aws_ecs_task_definition" "exec_ok_3" {
  family                = "eo3"
  execution_role_arn    = aws_iam_role.exec_missing.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1" }])
}

# --- 2. ecs_secret_valuefrom_missing_json_key (5 positives + 3 near misses) ---

resource "aws_ecs_task_definition" "vf_bad_1" {
  family                = "vb1"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "DB_PW", valueFrom = aws_secretsmanager_secret.json_sec.arn }] }])
}
resource "aws_ecs_task_definition" "vf_bad_2" {
  family                = "vb2"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "DB_USER", valueFrom = aws_secretsmanager_secret.json_sec.arn }] }])
}
resource "aws_ecs_task_definition" "vf_bad_3" {
  family                = "vb3"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "DB_PASS", valueFrom = aws_secretsmanager_secret.json_sec[each.key].arn }] }])
}
resource "aws_ecs_task_definition" "vf_bad_4" {
  family                = "vb4"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "DB_CREDS", valueFrom = aws_secretsmanager_secret.json_sec.arn }] }])
}
resource "aws_ecs_task_definition" "vf_bad_5" {
  family                = "vb5"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "SECRET", valueFrom = aws_secretsmanager_secret.json_sec.arn }] }])
}

resource "aws_ecs_task_definition" "vf_ok_1" {
  family                = "vo1"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "DB_PW", valueFrom = "${aws_secretsmanager_secret.json_sec.arn}:password::" }] }])
}
resource "aws_ecs_task_definition" "vf_ok_2" {
  family                = "vo2"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1", secrets = [{ name = "TOK", valueFrom = aws_secretsmanager_secret.plain_sec.arn }] }])
}
resource "aws_ecs_task_definition" "vf_ok_3" {
  family                = "vo3"
  execution_role_arn    = aws_iam_role.exec_ok_inline.arn
  container_definitions = jsonencode([{ name = "a", image = "ghcr.io/org/a:1" }])
}

# --- 3. ecs_service_missing_listener_depends_on (5 positives + 3 near misses) ---

resource "aws_ecs_service" "svc_bad_1" {
  name = "sb1"
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_bad_2" {
  name = "sb2"
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_bad_3" {
  name = "sb3"
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_bad_4" {
  name = "sb4"
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_bad_5" {
  name = "sb5"
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}

resource "aws_ecs_service" "svc_ok_1" {
  name       = "so1"
  depends_on = [aws_lb_listener.https]
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_ok_2" {
  name       = "so2"
  depends_on = [aws_lb_listener_rule.tenant]
  load_balancer { target_group_arn = aws_lb_target_group.app_tg.arn }
}
resource "aws_ecs_service" "svc_ok_3" {
  name = "worker-no-lb"
}

# --- 4. kms_policy_hardcoded_role_arn (5 positives + 3 near misses) ---

resource "aws_kms_key" "kms_bad_1" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:role/app-task" }, Action = "kms:Decrypt", Resource = "*" }] })
}
resource "aws_kms_key" "kms_bad_2" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.project}-task" }, Action = "kms:Decrypt", Resource = "*" }] })
}
resource "aws_kms_key" "kms_bad_3" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:role/worker" }, Action = "kms:Encrypt", Resource = "*" }] })
}
resource "aws_kms_key" "kms_bad_4" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws-us-gov:iam::123456789012:role/db-role" }, Action = "kms:Decrypt", Resource = "*" }] })
}
resource "aws_kms_key" "kms_bad_5" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:role/ecs-exec" }, Action = "kms:Decrypt", Resource = "*" }] })
}

resource "aws_kms_key" "kms_ok_1" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_role.exec_ok_inline.arn }, Action = "kms:Decrypt", Resource = "*" }] })
}
resource "aws_kms_key" "kms_ok_2" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "kms:*", Resource = "*" }] })
}
resource "aws_kms_key" "kms_ok_3" {
  description = "default key policy"
}

# --- 5. lb_listener_rule_unstable_priority (5 positives + 3 near misses) ---

resource "aws_lb_listener_rule" "prio_bad_1" {
  priority = 100 + index(sort(keys(local.tenants)), each.key)
}
resource "aws_lb_listener_rule" "prio_bad_2" {
  priority = 1 + index(local.names, each.key)
}
resource "aws_lb_listener_rule" "prio_bad_3" {
  priority = index(local.list, each.value) + 10
}
resource "aws_lb_listener_rule" "prio_bad_4" {
  priority = 200 + index(local.apps, each.key)
}
resource "aws_lb_listener_rule" "prio_bad_5" {
  priority = 50 + index(sort(local.hosts), each.key)
}

resource "aws_lb_listener_rule" "prio_ok_1" {
  priority = 100
}
resource "aws_lb_listener_rule" "prio_ok_2" {
  priority = each.value.priority
}
resource "aws_lb_listener_rule" "prio_ok_3" {
  priority = var.rule_priority
}

# --- 6. s3_kms_missing_bucket_key (5 positives + 3 near misses) ---

resource "aws_s3_bucket_server_side_encryption_configuration" "bk_bad_1" {
  bucket = "b1"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_bad_2" {
  bucket = "b2"
  rule {
    bucket_key_enabled = false
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_bad_3" {
  bucket = "b3"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms:dsse" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_bad_4" {
  bucket = "b4"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_bad_5" {
  bucket = "b5"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "bk_ok_1" {
  bucket = "ok1"
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_ok_2" {
  bucket = "ok2"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "bk_ok_3" {
  bucket = "ok3"
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms:dsse" }
  }
}

# --- 7. nat_gateway_missing_igw_depends_on (5 positives + 3 near misses) ---

resource "aws_nat_gateway" "nat_bad_1" {
  allocation_id = aws_eip.nat1.id
  subnet_id     = aws_subnet.pub1.id
}
resource "aws_nat_gateway" "nat_bad_2" {
  allocation_id = aws_eip.nat2.id
  subnet_id     = aws_subnet.pub2.id
}
resource "aws_nat_gateway" "nat_bad_3" {
  allocation_id = aws_eip.nat3.id
  subnet_id     = aws_subnet.pub3.id
}
resource "aws_nat_gateway" "nat_bad_4" {
  allocation_id     = aws_eip.nat4.id
  subnet_id         = aws_subnet.pub4.id
  connectivity_type = "public"
}
resource "aws_nat_gateway" "nat_bad_5" {
  allocation_id = aws_eip.nat5.id
  subnet_id     = aws_subnet.pub5.id
}

resource "aws_nat_gateway" "nat_ok_1" {
  allocation_id = aws_eip.nat_ok1.id
  subnet_id     = aws_subnet.pub1.id
  depends_on    = [aws_internet_gateway.main]
}
resource "aws_nat_gateway" "nat_ok_2" {
  connectivity_type = "private"
  subnet_id         = aws_subnet.priv1.id
}
resource "aws_nat_gateway" "nat_ok_3" {
  allocation_id = aws_eip.nat_ok3.id
  subnet_id     = aws_subnet.pub3.id
  depends_on    = [aws_internet_gateway.main, aws_eip.nat_ok3]
}
