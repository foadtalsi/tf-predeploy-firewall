resource "aws_rds_cluster_instance" "serverless" {
  cluster_identifier = "c"
  engine             = "aurora-postgresql"
  instance_class     = "db.serverless"
}
resource "aws_rds_cluster_instance" "r8g" {
  cluster_identifier = "c"
  engine             = "aurora-postgresql"
  instance_class     = "db.r8g.large"
}
resource "aws_db_instance" "r7i" {
  engine         = "postgres"
  instance_class = "db.r7i.large"
}
resource "aws_db_instance" "metal" {
  engine         = "postgres"
  instance_class = "db.r8g.metal-24xl"
}
resource "aws_db_instance" "oracle_tpc" {
  engine         = "oracle-ee"
  instance_class = "db.r5.large.tpc1.mem2x"
}
resource "aws_db_instance" "db2" {
  engine         = "db2-se"
  instance_class = "db.m7i.large"
}
resource "aws_eks_access_entry" "auto" {
  cluster_name  = "c"
  principal_arn = "arn:aws:iam::493827165034:role/node"
  type          = "EC2"
}
resource "aws_eks_access_policy_association" "auto" {
  cluster_name  = "c"
  principal_arn = aws_eks_access_entry.auto.principal_arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy"
  access_scope { type = "cluster" }
}
resource "aws_eks_access_policy_association" "secrets" {
  cluster_name  = "c"
  principal_arn = "arn:aws:iam::493827165034:role/ci"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSSecretReaderPolicy"
  access_scope { type = "cluster" }
}
resource "aws_db_instance" "later_generation" {
  engine         = "postgres"
  instance_class = "db.r10g.large"
}
resource "aws_db_instance" "no_such_size" {
  engine         = "postgres"
  instance_class = "db.r8g.huge"
}
resource "aws_db_instance" "no_such_family" {
  engine         = "postgres"
  instance_class = "db.r6z.large"
}
