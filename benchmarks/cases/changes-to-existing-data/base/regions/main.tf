provider "aws" {
  region = "eu-west-3"
}

provider "aws" {
  alias  = "paris"
  region = "eu-west-3"
}

provider "aws" {
  alias  = "virginia"
  region = "us-east-1"
}

provider "aws" {
  alias  = "also_paris"
  region = "eu-west-3"
}

resource "aws_dynamodb_table" "default_region" {
  name         = "default_region"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "other_alias" {
  name         = "other_alias"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  provider     = aws.paris
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "same_region" {
  name         = "same_region"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  provider     = aws.paris
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "own_region" {
  name         = "own_region"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  region       = "eu-west-3"
  attribute {
    name = "id"
    type = "S"
  }
}

