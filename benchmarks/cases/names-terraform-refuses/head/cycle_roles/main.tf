resource "aws_iam_role" "reader" {
  name               = "reader"
  description        = aws_iam_role.writer.name
  assume_role_policy = file("${path.module}/trust.json")
}

resource "aws_iam_role" "writer" {
  name               = "writer"
  description        = aws_iam_role.reader.name
  assume_role_policy = file("${path.module}/trust.json")
}

data "aws_subnet" "first" {
  id = data.aws_subnet.second.id
}

data "aws_subnet" "second" {
  id = data.aws_subnet.first.id
}
