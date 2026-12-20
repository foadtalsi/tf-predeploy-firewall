# ---------------------------------------------------------------------------
# Encryption key for the database storage and its credentials secret
# ---------------------------------------------------------------------------

resource "aws_kms_key" "data" {
  description             = "${local.name_prefix} database and secret encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "data" {
  name          = "alias/${local.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

# ---------------------------------------------------------------------------
# PostgreSQL for orders
# ---------------------------------------------------------------------------

resource "aws_db_subnet_group" "orders" {
  name       = "${local.name_prefix}-orders"
  subnet_ids = aws_subnet.private[*].id

  tags = {
    Name = "${local.name_prefix}-orders"
  }
}

resource "aws_db_parameter_group" "orders" {
  name   = "${local.name_prefix}-orders"
  family = "postgres${split(".", var.db_engine_version)[0]}"

  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  tags = {
    Name = "${local.name_prefix}-orders"
  }
}

resource "aws_db_instance" "orders" {
  identifier     = "${local.name_prefix}-orders"
  engine         = "postgres"
  engine_version = var.db_engine_version
  instance_class = var.db_instance_class

  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = var.db_max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.data.arn

  db_name  = var.db_name
  username = var.db_username
  password = random_password.db.result
  port     = 5432

  db_subnet_group_name   = aws_db_subnet_group.orders.name
  vpc_security_group_ids = [aws_security_group.rds.id]
  parameter_group_name   = aws_db_parameter_group.orders.name
  publicly_accessible    = false
  multi_az               = var.db_multi_az

  backup_retention_period = var.db_backup_retention_period
  backup_window           = "03:00-04:00"
  maintenance_window      = "sun:04:30-sun:05:30"

  auto_minor_version_upgrade = true
  allow_major_version_upgrade = false
  apply_immediately           = false

  deletion_protection = var.enable_deletion_protection
  skip_final_snapshot = false

  final_snapshot_identifier = "${local.name_prefix}-orders-final"

  performance_insights_enabled          = true
  performance_insights_retention_period = 7

  monitoring_interval = 60
  monitoring_role_arn = aws_iam_role.rds_monitoring.arn

  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
  copy_tags_to_snapshot           = true

  tags = {
    Name = "${local.name_prefix}-orders"
  }
}

# ---------------------------------------------------------------------------
# Database credentials, injected into the API tasks by ECS
# ---------------------------------------------------------------------------

resource "aws_secretsmanager_secret" "db" {
  name                    = "${local.name_prefix}/rds/orders"
  description             = "Master credentials for the orders PostgreSQL database"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "db" {
  secret_id = aws_secretsmanager_secret.db.id

  secret_string = jsonencode({
    engine   = aws_db_instance.orders.engine
    host     = aws_db_instance.orders.address
    port     = aws_db_instance.orders.port
    dbname   = aws_db_instance.orders.db_name
    username = aws_db_instance.orders.username
    password = random_password.db.result
    sslmode  = "require"
  })
}
