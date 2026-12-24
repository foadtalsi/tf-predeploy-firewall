data "aws_iam_policy_document" "pass_any_role" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "pass_one_role" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::111122223333:role/web"]
  }
}

resource "aws_iam_policy" "pass_any_role" {
  name   = "pass-any-role"
  policy = data.aws_iam_policy_document.pass_any_role.json
}

resource "aws_iam_policy" "pass_one_role" {
  name   = "pass-one-role"
  policy = data.aws_iam_policy_document.pass_one_role.json
}

resource "aws_iam_group" "takes_over" {
  name = "takes-over"
}

resource "aws_iam_group_policy" "takes_over" {
  name  = "machines"
  group = aws_iam_group.takes_over.name
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["ec2:RunInstances"], Resource = "*" }]
  })
}

resource "aws_iam_group_policy_attachment" "takes_over" {
  group      = aws_iam_group.takes_over.name
  policy_arn = aws_iam_policy.pass_any_role.arn
}

resource "aws_iam_group" "limited" {
  name = "limited"
}

resource "aws_iam_group_policy" "limited" {
  name  = "machines"
  group = aws_iam_group.limited.name
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["ec2:RunInstances"], Resource = "*" }]
  })
}

resource "aws_iam_group_policy_attachment" "limited" {
  group      = aws_iam_group.limited.name
  policy_arn = aws_iam_policy.pass_one_role.arn
}

resource "aws_iam_group" "only_passes" {
  name = "only-passes"
}

resource "aws_iam_group_policy_attachment" "only_passes" {
  group      = aws_iam_group.only_passes.name
  policy_arn = aws_iam_policy.pass_any_role.arn
}

resource "aws_iam_policy" "written_as_text" {
  name   = "written-as-text"
  policy = <<EOF
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "ec2:RunInstances"],
      "Resource": ["*", "${aws_iam_group.limited.arn}"]
    }
  ]
}
EOF
}

resource "aws_iam_policy" "one_role_as_text" {
  name   = "one-role-as-text"
  policy = <<EOF
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "ec2:RunInstances"],
      "Resource": "${var.web_role_arn}"
    }
  ]
}
EOF
}

variable "web_role_arn" {
  type = string
}
